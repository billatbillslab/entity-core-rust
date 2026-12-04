//! The tree, as an evaluation that runs once per read-ahead pass reads and
//! writes it ([`crate::eval::TreeAccess`]).
//!
//! ⛔ **A tree read answers every pass what it answered the first, and a
//! `store` binds once.** The evaluator is synchronous; an awaited caller runs
//! it under `entity_store::read_ahead`, again after each pass that missed a
//! body. Read live, a lookup *ahead* of a `store` reads the store's own write
//! in the next pass, the program computes another value, and the store binds
//! a second time — a write the evaluation never made once. So each read is
//! answered by its place in the program (the n-th read of a path), each bind
//! the same (the n-th bind of a path to a hash), exactly as `DispatchMemo`
//! answers a dispatch.
//!
//! ⛔ **The bind goes through the write pipeline, awaited** (§3.5 SA-10): a
//! refusal is the `compute/error` the evaluation sees, and the cascade runs
//! before the next binding begins. A pipeline that answers at once (an
//! in-memory one) answers inside the pass; one that waits ends the pass's
//! effects, and the caller awaits it ([`TreeEffects::settle`]) and runs the
//! evaluation again — the K-66 rule for reads, applied to the write.

use std::collections::HashMap;
use std::sync::Mutex;

use entity_hash::Hash;
use entity_store::{CascadeResult, ExecutionContext, PipelineFuture, WritePipeline};

use crate::eval::TreeAccess;
use crate::types::{ComputeError, ComputeValue};

/// Which read: the path, and its place among the reads of that path.
type Read = (String, usize);
/// Which bind: the path, the hash, and its place among the same binds.
type Bind = (String, Hash, usize);

/// What one evaluation has read from and bound in the tree, across its passes.
pub(crate) struct TreeEffects<'p> {
    pipeline: &'p dyn WritePipeline,
    context: ExecutionContext,
    read: Mutex<HashMap<Read, Option<Hash>>>,
    bound: Mutex<HashMap<Bind, ComputeValue>>,
    waiting: Mutex<Option<(Bind, PipelineFuture<'p, CascadeResult>)>>,
}

impl<'p> TreeEffects<'p> {
    /// Binds through `pipeline`, attributed to `context`.
    pub(crate) fn new(pipeline: &'p dyn WritePipeline, context: ExecutionContext) -> Self {
        Self {
            pipeline,
            context,
            read: Mutex::default(),
            bound: Mutex::default(),
            waiting: Mutex::default(),
        }
    }

    /// One pass's view: its own count of the reads and binds it makes.
    pub(crate) fn pass(&self) -> TreePass<'_, 'p> {
        TreePass {
            effects: self,
            reads: Default::default(),
            binds: Default::default(),
        }
    }

    /// Await the bind a pass left waiting, if any, and keep its answer for
    /// the next pass: `true` when there was one, so the evaluation runs
    /// again. ⛔ Called after every pass, a failed one included: a write
    /// started is finished, never dropped where it waits.
    pub(crate) async fn settle(&self) -> bool {
        let Some((bind, write)) = lock(&self.waiting).take() else {
            return false;
        };
        let cascade = write.await;
        lock(&self.bound).insert(bind.clone(), answered(&cascade, &bind.0));
        true
    }
}

/// [`TreeEffects`] for one pass.
pub(crate) struct TreePass<'e, 'p> {
    effects: &'e TreeEffects<'p>,
    reads: std::cell::RefCell<HashMap<String, usize>>,
    binds: std::cell::RefCell<HashMap<(String, Hash), usize>>,
}

impl TreeAccess for TreePass<'_, '_> {
    // The evaluator stays synchronous (a trampoline under `stacker`): a read
    // not yet answered is the index's synchronous `get`.
    #[allow(clippy::disallowed_methods)]
    fn get(&self, path: &str, recordable: bool) -> Option<Hash> {
        let read = {
            let mut reads = self.reads.borrow_mut();
            let nth = reads.entry(path.to_string()).or_insert(0);
            *nth += 1;
            (path.to_string(), *nth)
        };
        if let Some(answered) = lock(&self.effects.read).get(&read) {
            return *answered;
        }
        let bound = self.effects.pipeline.get(path);
        // ⚠ Only a pass that has read everything so far is the last pass's
        // prefix: what a pass reads past a miss, or past a waiting bind, is
        // not kept.
        if recordable {
            lock(&self.effects.read).insert(read, bound);
        }
        bound
    }

    fn bind(&self, path: &str, hash: Hash) -> ComputeValue {
        let bind = {
            let mut binds = self.binds.borrow_mut();
            let nth = binds.entry((path.to_string(), hash)).or_insert(0);
            *nth += 1;
            (path.to_string(), hash, *nth)
        };
        if let Some(answered) = lock(&self.effects.bound).get(&bind) {
            return answered.clone();
        }
        let pipeline = self.effects.pipeline;
        let context = self.effects.context.clone();
        let at = path.to_string();
        let mut write: PipelineFuture<'_, CascadeResult> =
            Box::pin(async move { pipeline.set_async(&at, hash, context).await });
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match write.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(cascade) => {
                let answer = answered(&cascade, path);
                lock(&self.effects.bound).insert(bind, answer.clone());
                answer
            }
            std::task::Poll::Pending => {
                *lock(&self.effects.waiting) = Some((bind, write));
                ComputeError::InvalidExpression(
                    "store: the write is waiting on the store (the pass runs again)".into(),
                )
                .to_value()
            }
        }
    }

    fn waiting(&self) -> bool {
        lock(&self.effects.waiting).is_some()
    }
}

/// What `store` answers for a bind: `true` once it committed (a cascade that
/// halted after the bind is still a stored value), else the refusal — the
/// value a refused `system/tree:put` dispatch evaluates to (SA-10).
fn answered(cascade: &CascadeResult, path: &str) -> ComputeValue {
    match entity_handler::write_refusal_result(cascade, &format!("store: {path}")) {
        None => ComputeValue::Primitive(ciborium::Value::Bool(true)),
        Some(refused) => crate::unwrap_handler_result(&refused),
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

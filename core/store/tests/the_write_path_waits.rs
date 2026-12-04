//! Step 4 (`PLAN-2026-11-18-a`): the write path can wait. The awaited writes
//! run every Phase-1 consumer through its awaited form, in registration order,
//! with one halting and one set of pre-write refusals whether or not a
//! consumer waits, and the cascade depth belongs to the write, not to the
//! dispatcher.
#![cfg(not(target_arch = "wasm32"))]
// Rows read the index back with its synchronous reads, which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};

use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ExecutionContext, IndexFuture, LocationEntry, LocationIndex, MemoryLocationIndex,
    NotifyingLocationIndex, PipelineFuture, StoreError, SyncTreeHook, TreeChangeEvent,
    WritePipeline, CASCADE_DEPTH_EXCEEDED_STATUS, CASCADE_DEPTH_LIMIT, CODE_CASCADE_DEPTH_EXCEEDED,
};

const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn path(rest: &str) -> String {
    format!("/{PEER}/{rest}")
}

fn hash(v: &str) -> Hash {
    Hash::compute("t", v.as_bytes())
}

fn dispatcher(inner: Arc<dyn LocationIndex>) -> Arc<NotifyingLocationIndex> {
    Arc::new(NotifyingLocationIndex::new(inner, Arc::new(|_| {})))
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    futures::executor::block_on(f)
}

/// Yields once, so a second write can start while the first is suspended.
struct YieldOnce(bool);

impl std::future::Future for YieldOnce {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// Records the depth each event ran at; its awaited form yields before
/// recording, the way a consumer awaiting a disk read is suspended.
struct DepthRecorder {
    seen: Mutex<Vec<(String, u32)>>,
}

impl SyncTreeHook for DepthRecorder {
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            YieldOnce(false).await;
            self.seen
                .lock()
                .unwrap()
                .push((event.path.clone(), ctx.cascade_depth));
            Ok(())
        })
    }
    fn name(&self) -> &str {
        "test/depth"
    }
    fn handler_pattern(&self) -> &str {
        "test"
    }
}

/// ⛔ **Two awaited writes in flight together each run at depth 1.** With the
/// depth counted on the dispatcher, the second write starts while the first
/// is suspended in its consumer and reads depth 2, and 32 such writes refuse
/// each other `409` at depth 1.
#[test]
fn two_awaited_writes_in_flight_together_each_run_at_their_own_depth() {
    let index = dispatcher(Arc::new(MemoryLocationIndex::new()));
    let recorder = Arc::new(DepthRecorder {
        seen: Mutex::new(Vec::new()),
    });
    index.register_hook(recorder.clone());
    let (a, b) = (path("a"), path("b"));
    let (ra, rb) = block_on(futures::future::join(
        index.set_async(&a, hash("a"), ExecutionContext::default()),
        index.set_async(&b, hash("b"), ExecutionContext::default()),
    ));
    assert!(ra.is_complete() && rb.is_complete());
    let mut seen = recorder.seen.lock().unwrap().clone();
    seen.sort();
    assert_eq!(seen, vec![(a, 1), (b, 1)], "each write's own depth");
}

/// Writes `n+1` from the event for `n`, through the awaited write, forever:
/// the cascade only the depth bound stops.
struct Recurse {
    pipeline: Mutex<Option<Arc<NotifyingLocationIndex>>>,
    deepest: Mutex<u32>,
    refusal: Mutex<Option<(u32, String)>>,
}

impl SyncTreeHook for Recurse {
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            YieldOnce(false).await;
            {
                let mut deepest = self.deepest.lock().unwrap();
                *deepest = (*deepest).max(ctx.cascade_depth);
            }
            let pipeline = self.pipeline.lock().unwrap().clone().unwrap();
            let n: u32 = event.path.rsplit('/').next().unwrap().parse().unwrap();
            let next = path(&format!("n/{}", n + 1));
            let result = pipeline
                .set_async(&next, hash(&next), ExecutionContext::default())
                .await;
            if !result.binding_committed {
                let halt = &result.consumers_halted[0];
                *self.refusal.lock().unwrap() = Some((halt.error_code, halt.wire_code.clone()));
            }
            Ok(())
        })
    }
    fn name(&self) -> &str {
        "test/recurse"
    }
    fn handler_pattern(&self) -> &str {
        "test"
    }
}

/// ⛔ **The depth bound runs on the awaited road too** (*a step wired into one
/// road does not run on another*): a consumer that writes from its awaited
/// form nests one level per write, and the write past the limit is refused
/// `409 cascade_depth_exceeded`, binding nothing.
#[test]
fn an_awaited_cascade_nests_its_depth_and_is_refused_at_the_bound() {
    let index = dispatcher(Arc::new(MemoryLocationIndex::new()));
    let hook = Arc::new(Recurse {
        pipeline: Mutex::new(Some(index.clone())),
        deepest: Mutex::new(0),
        refusal: Mutex::new(None),
    });
    index.register_hook(hook.clone());
    let first = path("n/0");
    let result = block_on(index.set_async(&first, hash(&first), ExecutionContext::default()));
    assert!(result.is_complete());
    assert_eq!(*hook.deepest.lock().unwrap(), CASCADE_DEPTH_LIMIT);
    assert_eq!(
        hook.refusal.lock().unwrap().clone(),
        Some((
            CASCADE_DEPTH_EXCEEDED_STATUS,
            CODE_CASCADE_DEPTH_EXCEEDED.to_string()
        )),
        "the pair, not the status alone"
    );
    let refused = path(&format!("n/{}", CASCADE_DEPTH_LIMIT));
    assert!(
        index.get(&refused).is_none(),
        "the refused write bound nothing"
    );
    // Hooks ran at depths 1..=32, writing n/1..n/32; the 32nd write is refused.
    // Every depth was released: a write now runs at depth 1 again.
    *hook.pipeline.lock().unwrap() = None;
}

struct Named {
    name: &'static str,
    halt: bool,
    ran: Arc<Mutex<Vec<&'static str>>>,
    awaited: bool,
}

impl Named {
    fn run(&self) -> Result<(), CascadeHalt> {
        self.ran.lock().unwrap().push(self.name);
        if self.halt {
            return Err(CascadeHalt {
                consumer_name: self.name.to_string(),
                error_code: 500,
                wire_code: "storage_error".to_string(),
                error_message: "the consumer could not read what it acts on".to_string(),
                is_error: true,
            });
        }
        Ok(())
    }
}

impl SyncTreeHook for Named {
    fn on_tree_change_async<'a>(
        &'a self,
        _event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        if !self.awaited {
            return Box::pin(std::future::ready(self.run()));
        }
        Box::pin(async move {
            YieldOnce(false).await;
            self.run()
        })
    }
    fn name(&self) -> &str {
        self.name
    }
    fn handler_pattern(&self) -> &str {
        "test"
    }
}

/// ⛔ **A write halts the same whether or not its consumers wait**: the
/// consumers before the halt complete, the halting one is named with its
/// pair, the rest are skipped and named, and the binding stays (`207`, a halt
/// never reverses a binding). Driven with consumers that suspend and with
/// consumers that answer at once (step 5 deleted the synchronous road this
/// row compared against; a ready consumer is what that road ran).
#[test]
fn a_write_halts_with_one_result_whether_or_not_its_consumers_wait() {
    let run = |awaited: bool| {
        let index = dispatcher(Arc::new(MemoryLocationIndex::new()));
        let ran = Arc::new(Mutex::new(Vec::new()));
        for (name, halt) in [("first", false), ("halts", true), ("skipped", false)] {
            index.register_hook(Arc::new(Named {
                name,
                halt,
                ran: ran.clone(),
                awaited,
            }));
        }
        let p = path("x");
        let result = block_on(index.set_async(&p, hash("x"), ExecutionContext::default()));
        let halt = &result.consumers_errored[0];
        let observed = (
            result.binding_committed,
            index.get(&p),
            result.consumers_completed.clone(),
            (
                halt.consumer_name.clone(),
                halt.error_code,
                halt.wire_code.clone(),
            ),
            result.consumers_skipped.clone(),
            ran.lock().unwrap().clone(),
        );
        observed
    };
    let awaited = run(true);
    assert_eq!(
        awaited,
        run(false),
        "one result whether or not a consumer waits"
    );
    assert_eq!(
        awaited,
        (
            true,
            Some(hash("x")),
            vec!["first".to_string()],
            ("halts".to_string(), 500, "storage_error".to_string()),
            vec!["skipped".to_string()],
            vec!["first", "halts"],
        )
    );
}

/// An index whose waiting reads fail: a medium that cannot answer.
struct UnreadableIndex(MemoryLocationIndex);

impl LocationIndex for UnreadableIndex {
    fn set(&self, path: &str, hash: Hash) {
        self.0.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.0.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.0.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.0.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.0.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.0.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, _path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        entity_store::index_ready(Err(StoreError::Internal("the medium refused".into())))
    }
}

/// ⛔ **§6.7.6 item 3: a write whose precondition read failed does not
/// proceed.** The awaited bind reads the previous binding to say what it
/// replaces; when the index cannot say, the write is refused `500
/// storage_error` and binds nothing, rather than reporting `Created` over a
/// binding its consumers then never end.
#[test]
fn an_awaited_bind_over_an_unreadable_index_is_refused_and_binds_nothing() {
    let index = dispatcher(Arc::new(UnreadableIndex(MemoryLocationIndex::new())));
    let ran = Arc::new(Mutex::new(Vec::new()));
    index.register_hook(Arc::new(Named {
        name: "never",
        halt: false,
        ran: ran.clone(),
        awaited: true,
    }));
    let p = path("x");
    let result = block_on(index.set_async(&p, hash("x"), ExecutionContext::default()));
    assert!(!result.binding_committed);
    let halt = &result.consumers_halted[0];
    assert_eq!(
        (halt.error_code, halt.wire_code.as_str()),
        (500, "storage_error")
    );
    assert!(index.get(&p).is_none(), "nothing bound");
    assert!(ran.lock().unwrap().is_empty(), "no consumer ran");
}

/// An index whose previous-binding read waits (a medium off the thread).
struct WaitingLookupIndex(MemoryLocationIndex);

impl LocationIndex for WaitingLookupIndex {
    fn set(&self, path: &str, hash: Hash) {
        self.0.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.0.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.0.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.0.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.0.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.0.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        Box::pin(async move {
            YieldOnce(false).await;
            Ok(self.0.get(path))
        })
    }
}

/// ⛔ **A synchronous `set` binds even when its previous-binding read would
/// wait.** Polled as one write, the lookup's wait dropped the write before
/// the bind while the log said it was applied: the binding was silently lost.
#[test]
fn a_synchronous_set_whose_lookup_would_wait_still_binds() {
    let inner = Arc::new(WaitingLookupIndex(MemoryLocationIndex::new()));
    let index = dispatcher(inner.clone());
    let p = path("x");
    index.set(&p, hash("x"));
    assert_eq!(inner.get(&p), Some(hash("x")), "the binding was lost");
}

//! The write scope: **a write is kept before it is seen, and before anything
//! leaves the peer** (`docs/status/PLAN-2026-11-17-b` §1).
//!
//! A root dispatch runs inside [`run`]. Every synchronous write a store makes
//! while it is polled belongs to that scope:
//!
//! - **A store that commits inline** (memory) ignores the scope. Each write is
//!   kept when it returns, as before.
//! - **A store whose commit is deferred** (IndexedDB, OPFS, SQLite — one
//!   transaction per scope) holds the scope's writes pending. The scope reads them back and nobody else sees them. It registers
//!   itself here ([`enlist`]) and keeps them when the scope commits.
//!
//! A scope commits at the end of [`run`], before its output is handed back, and
//! wherever output would leave the peer from inside it ([`commit_now`]). A
//! commit that fails drops the scope's pending writes: **nothing landed**, and
//! the caller answers `507`/`500`.
//!
//! ⛔ **A scope opened inside a scope JOINS it.** A handler that writes and then
//! dispatches locally reads its own write, and only the outermost scope commits,
//! because only it hands output out of the peer.
//!
//! The scope is installed per poll, so it follows
//! the dispatch future onto whichever thread polls it, and never onto a task the
//! dispatch spawns. A spawned task opens its own scope or is **unscoped**: a
//! deferred store counts such writes ([`unscoped_writes`]), and a gate holds the
//! browser suite at zero.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::StoreError;

/// Which scope a pending write belongs to.
pub type ScopeId = u64;

/// What [`Deferred::commit`] returns: `Send` where a dispatch future must be.
#[cfg(not(target_arch = "wasm32"))]
pub type CommitFuture = Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send>>;
/// What [`Deferred::commit`] returns: `Send` where a dispatch future must be.
#[cfg(target_arch = "wasm32")]
pub type CommitFuture = Pin<Box<dyn Future<Output = Result<(), StoreError>>>>;

/// A store that holds a scope's writes until the scope commits.
pub trait Deferred: Send + Sync {
    /// Keep every write `scope` made to this store, atomically, then make them
    /// visible. `Err`: none of them landed, and none ever will.
    fn commit(&self, scope: ScopeId) -> CommitFuture;
    /// Drop `scope`'s pending writes: it ended without committing.
    fn discard(&self, scope: ScopeId);
    /// Resolve once every write this store took OUTSIDE any scope is kept.
    /// What [`commit_now`] waits for on an unscoped road.
    fn checkpoint(&self) -> CommitFuture {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Something to do once the scope's writes are kept, or never.
pub type AfterCommit = Box<dyn FnOnce() + Send>;

struct State {
    id: ScopeId,
    enlisted: Vec<Arc<dyn Deferred>>,
    /// Announcements of writes not yet kept: run on commit, dropped on failure.
    after: Vec<AfterCommit>,
}

type Shared = Arc<Mutex<State>>;

thread_local! {
    static CURRENT: RefCell<Option<Shared>> = const { RefCell::new(None) };
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Every deferred store opened on this thread, for [`commit_now`] on an
    /// unscoped road. Per thread: a deferred store is single-threaded (wasm32).
    static STORES: RefCell<Vec<std::sync::Weak<dyn Deferred>>> = const { RefCell::new(Vec::new()) };
}

/// A deferred store announces itself once, when it is opened.
pub fn register(store: &Arc<dyn Deferred>) {
    STORES.with(|s| {
        let mut stores = s.borrow_mut();
        stores.retain(|w| w.strong_count() > 0);
        stores.push(Arc::downgrade(store));
    });
}
static UNSCOPED: AtomicU64 = AtomicU64::new(0);

/// The scope being polled, if any.
pub fn current() -> Option<ScopeId> {
    CURRENT.with(|c| c.borrow().as_ref().map(|s| s.lock().unwrap().id))
}

/// Register `store` with the scope being polled: it holds writes of that scope,
/// and keeps them when the scope commits. A store already enlisted is not added
/// twice. Called by a deferred store on a scoped write.
pub fn enlist(store: &Arc<dyn Deferred>) {
    CURRENT.with(|c| {
        if let Some(s) = c.borrow().as_ref() {
            let mut s = s.lock().unwrap();
            if !s.enlisted.iter().any(|e| Arc::ptr_eq(e, store)) {
                s.enlisted.push(store.clone());
            }
        }
    });
}

/// ⛔ **Announce a write only once it is kept.** A change event (an SDK watch,
/// Godot, the worker bridge, local-files' reverse write) is output, and output
/// never overtakes the write it reports. With a deferred store enlisted in the
/// scope being polled, `f` runs when the scope commits and never if it fails.
/// Otherwise the write is already kept, and `f` runs now.
pub fn after_commit(f: AfterCommit) {
    let f = CURRENT.with(|c| match c.borrow().as_ref() {
        Some(s) => {
            let mut s = s.lock().unwrap();
            if s.enlisted.is_empty() {
                Some(f)
            } else {
                s.after.push(f);
                None
            }
        }
        None => Some(f),
    });
    if let Some(f) = f {
        f();
    }
}

/// A deferred store took a write outside any scope. Such a write is visible
/// before it is kept, so a gate holds this at zero.
pub fn note_unscoped_write() {
    UNSCOPED.fetch_add(1, Ordering::Relaxed);
    UNSCOPED_HERE.with(|n| n.set(n.get() + 1));
}

thread_local! {
    static UNSCOPED_HERE: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// [`unscoped_writes`], counted on this thread only: what a row can assert
/// exactly while other threads write (a deferred store is single-threaded).
pub fn unscoped_writes_on_this_thread() -> u64 {
    UNSCOPED_HERE.with(std::cell::Cell::get)
}

/// Writes a deferred store took outside any scope, since start.
pub fn unscoped_writes() -> u64 {
    UNSCOPED.load(Ordering::Relaxed)
}

/// Run `fut` in a write scope, then commit it. Returns `fut`'s output and
/// the commit's result. **On `Err` nothing `fut` wrote landed**, and its output
/// must not be handed out as a success.
///
/// Inside a scope already, this joins it and commits nothing: `Ok(())`.
pub async fn run<F: Future>(fut: F) -> (F::Output, Result<(), StoreError>) {
    if CURRENT.with(|c| c.borrow().is_some()) {
        return (fut.await, Ok(()));
    }
    let state: Shared = Arc::new(Mutex::new(State {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        enlisted: Vec::new(),
        after: Vec::new(),
    }));
    let mut guard = Guard {
        state: state.clone(),
        committed: false,
    };
    let out = Installed {
        state: state.clone(),
        fut,
    }
    .await;
    let res = commit_state(&state).await;
    guard.committed = true;
    (out, res)
}

/// Commit the scope being polled now, before output leaves the peer from
/// inside it. The scope goes on, with nothing pending.
///
/// ⛔ **Outside a scope, wait for every deferred store's unscoped writes to be
/// kept.** Such a road (a dial from the app, a spawned task) wrote visibly
/// before keeping, which is already counted (`unscoped_writes`). What it must
/// not do as well is send a frame that depends on a write that can still be
/// lost (-K: *recorded before it leaves*).
pub async fn commit_now() -> Result<(), StoreError> {
    let Some(state) = CURRENT.with(|c| c.borrow().clone()) else {
        let stores: Vec<Arc<dyn Deferred>> = STORES.with(|s| {
            s.borrow()
                .iter()
                .filter_map(std::sync::Weak::upgrade)
                .collect()
        });
        for store in stores {
            store.checkpoint().await?;
        }
        return Ok(());
    };
    commit_state(&state).await
}

async fn commit_state(state: &Shared) -> Result<(), StoreError> {
    let (id, enlisted, after) = {
        let mut s = state.lock().unwrap();
        (
            s.id,
            std::mem::take(&mut s.enlisted),
            std::mem::take(&mut s.after),
        )
    };
    let mut stores = enlisted.into_iter();
    while let Some(store) = stores.next() {
        if let Err(e) = store.commit(id).await {
            // One scope, one answer: what the others hold never lands either,
            // and nothing that would have announced it is said.
            for rest in stores {
                rest.discard(id);
            }
            return Err(e);
        }
    }
    for f in after {
        f();
    }
    Ok(())
}

/// Drops a scope's pending writes if [`run`] is cancelled before it commits.
struct Guard {
    state: Shared,
    committed: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let (id, enlisted) = {
            let mut s = self.state.lock().unwrap();
            s.after.clear();
            (s.id, std::mem::take(&mut s.enlisted))
        };
        for store in enlisted {
            store.discard(id);
        }
    }
}

/// `fut`, polled with `state` installed as the current scope.
struct Installed<F> {
    state: Shared,
    fut: F,
}

impl<F: Future> Future for Installed<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: `fut` is structurally pinned and never moved; `state` is not
        // pinned and is only cloned.
        let this = unsafe { self.get_unchecked_mut() };
        let prev = CURRENT.with(|c| c.borrow_mut().replace(this.state.clone()));
        let fut = unsafe { Pin::new_unchecked(&mut this.fut) };
        let out = fut.poll(cx);
        CURRENT.with(|c| *c.borrow_mut() = prev);
        out
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Probe {
        commits: AtomicUsize,
        discards: AtomicUsize,
        fail: std::sync::atomic::AtomicBool,
        seen: Mutex<Vec<ScopeId>>,
    }

    impl Deferred for Probe {
        fn commit(&self, scope: ScopeId) -> CommitFuture {
            self.commits.fetch_add(1, Ordering::Relaxed);
            self.seen.lock().unwrap().push(scope);
            let fail = self.fail.load(Ordering::Relaxed);
            Box::pin(async move {
                if fail {
                    Err(StoreError::Internal("refused by a test".into()))
                } else {
                    Ok(())
                }
            })
        }
        fn discard(&self, _scope: ScopeId) {
            self.discards.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        futures::executor::block_on(f)
    }

    #[test]
    fn a_scope_commits_what_enlisted_once_after_its_work() {
        let probe = Arc::new(Probe::default());
        let store: Arc<dyn Deferred> = probe.clone();
        let (out, res) = block_on(run(async {
            enlist(&store);
            enlist(&store);
            assert_eq!(
                probe.commits.load(Ordering::Relaxed),
                0,
                "nothing commits mid-work"
            );
            7
        }));
        assert_eq!((out, res.is_ok()), (7, true));
        assert_eq!(
            probe.commits.load(Ordering::Relaxed),
            1,
            "enlisted once, committed once"
        );
    }

    #[test]
    fn a_nested_scope_joins_and_only_the_outer_commits() {
        let probe = Arc::new(Probe::default());
        let store: Arc<dyn Deferred> = probe.clone();
        let (_, res) = block_on(run(async {
            let outer = current();
            let (inner, inner_res) = run(async {
                enlist(&store);
                current()
            })
            .await;
            assert_eq!(inner, outer, "the inner scope is the outer one");
            assert!(inner_res.is_ok());
            assert_eq!(
                probe.commits.load(Ordering::Relaxed),
                0,
                "the inner commits nothing"
            );
        }));
        assert!(res.is_ok());
        assert_eq!(probe.commits.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_failed_commit_is_the_scopes_answer() {
        let probe = Arc::new(Probe::default());
        probe.fail.store(true, Ordering::Relaxed);
        let store: Arc<dyn Deferred> = probe.clone();
        let (_, res) = block_on(run(async { enlist(&store) }));
        assert!(res.is_err(), "a refused commit is not a success");
    }

    #[test]
    fn commit_now_keeps_what_is_pending_and_the_scope_goes_on() {
        let probe = Arc::new(Probe::default());
        let store: Arc<dyn Deferred> = probe.clone();
        let (_, res) = block_on(run(async {
            enlist(&store);
            commit_now().await.unwrap();
            assert_eq!(probe.commits.load(Ordering::Relaxed), 1);
            enlist(&store);
        }));
        assert!(res.is_ok());
        assert_eq!(
            probe.commits.load(Ordering::Relaxed),
            2,
            "re-enlisted after the mid-scope commit"
        );
    }

    #[test]
    fn a_cancelled_scope_discards_what_it_held() {
        let probe = Arc::new(Probe::default());
        let store: Arc<dyn Deferred> = probe.clone();
        let mut fut = Box::pin(run(async {
            enlist(&store);
            futures::future::pending::<()>().await;
        }));
        let waker = futures::task::noop_waker();
        assert!(fut
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        drop(fut);
        assert_eq!(probe.discards.load(Ordering::Relaxed), 1);
        assert_eq!(probe.commits.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn an_announcement_waits_for_the_commit_and_is_dropped_if_it_fails() {
        for fail in [false, true] {
            let probe = Arc::new(Probe::default());
            probe.fail.store(fail, Ordering::Relaxed);
            let store: Arc<dyn Deferred> = probe.clone();
            let said = Arc::new(AtomicUsize::new(0));
            let s2 = said.clone();
            let (_, res) = block_on(run(async {
                enlist(&store);
                after_commit(Box::new(move || {
                    s2.fetch_add(1, Ordering::Relaxed);
                }));
                assert_eq!(said.load(Ordering::Relaxed), 0, "not before the commit");
            }));
            assert_eq!(res.is_err(), fail);
            assert_eq!(said.load(Ordering::Relaxed), usize::from(!fail));
        }
        // With nothing deferred in the scope, the write is already kept.
        let said = Arc::new(AtomicUsize::new(0));
        let s2 = said.clone();
        let (_, res) = block_on(run(async {
            after_commit(Box::new(move || {
                s2.fetch_add(1, Ordering::Relaxed);
            }));
            assert_eq!(said.load(Ordering::Relaxed), 1);
        }));
        assert!(res.is_ok());
    }

    #[test]
    fn outside_a_scope_there_is_no_scope() {
        assert_eq!(current(), None);
        assert!(block_on(commit_now()).is_ok());
    }
}

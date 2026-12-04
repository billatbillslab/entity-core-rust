//! Test doubles for the content store. Behind the `testing` feature; never in a
//! shipped build.

// Test doubles keep `ContentStore::get` until step 5 deletes it: each one
// implements the synchronous read it is a double for (PLAN-2026-11-18-a step 3).
#![allow(clippy::disallowed_methods)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use entity_entity::Entity;
use entity_hash::Hash;

use crate::{ContentStore, Header, LoadFuture, MemoryContentStore, StoreError, LARGE_BODY_BYTES};

/// A content store whose large bodies are **cold**: held, but not in memory.
///
/// What a cold-body store does to its synchronous callers
/// (`DESIGN-2026-11-15-b` §2), without IndexedDB: a body over
/// [`LARGE_BODY_BYTES`] is held, so `has` is true, but a synchronous `get` of it
/// returns `None` and counts a [`cold_misses`](Self::cold_misses). Its
/// `header` answers for every held entity, and `load` reads any held body
/// (counted in [`loads`](Self::loads)), as a cold-body store's do. Small bodies
/// answer as they do everywhere else.
///
/// Use it to prove a caller asks *is it held* with `has`, never with
/// `get(..).is_some()`, which cannot tell *not in memory* from *absent*.
///
/// A body is also cold when a test says so ([`make_cold`](Self::make_cold)),
/// whatever its size: the knob that outlives the size line (K-64). With
/// [`set_loads_wait_once`](Self::set_loads_wait_once) on, a cold body's `load`
/// **pends once** before it answers, as IndexedDB's does, so a native row can
/// see a caller that does not wait.
#[derive(Default)]
pub struct ColdBodiesStore {
    inner: MemoryContentStore,
    cold_misses: AtomicUsize,
    loads: AtomicUsize,
    waited: AtomicUsize,
    unreadable: Mutex<HashSet<Hash>>,
    cold: Mutex<HashSet<Hash>>,
    full: std::sync::atomic::AtomicBool,
    loads_wait_once: std::sync::atomic::AtomicBool,
}

impl ColdBodiesStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronous `get`s that asked for a held large body. A gate asserts 0.
    pub fn cold_misses(&self) -> usize {
        self.cold_misses.load(Ordering::Relaxed)
    }

    /// `load`s of a held large body: the reads a cold-body store does from disk.
    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::Relaxed)
    }

    /// Make `hash` **held and unreadable**, as a failed disk read or a
    /// quarantine leaves it: `has` and `header` still answer, a `get` is `None`,
    /// and `load` is `Err` — what a caller must not answer as a miss (K-41).
    pub fn make_unreadable(&self, hash: Hash) {
        self.unreadable.lock().unwrap().insert(hash);
    }

    /// Make `hash` **cold** whatever its size: held, `has` and `header`
    /// answer, a synchronous `get` misses (counted), and `load` reads it
    /// (counted, and waiting once if [`set_loads_wait_once`](Self::set_loads_wait_once)).
    pub fn make_cold(&self, hash: Hash) {
        self.cold.lock().unwrap().insert(hash);
    }

    /// While on, a `load` of a cold body returns `Pending` once (waking its
    /// task) before it answers, as a read from disk does. Off by default:
    /// a row that polls once must ask for it.
    pub fn set_loads_wait_once(&self, on: bool) {
        self.loads_wait_once.store(on, Ordering::Relaxed);
    }

    /// `load`s that pended before answering (see [`set_loads_wait_once`](Self::set_loads_wait_once)).
    pub fn waited(&self) -> usize {
        self.waited.load(Ordering::Relaxed)
    }

    /// Refuse every `put` of a hash not held as a full store does
    /// ([`StoreError::Full`], nothing written) until set back.
    pub fn set_full(&self, on: bool) {
        self.full.store(on, Ordering::Relaxed);
    }

    fn is_unreadable(&self, hash: &Hash) -> bool {
        self.unreadable.lock().unwrap().contains(hash)
    }

    fn is_cold(&self, entity: &Entity) -> bool {
        entity.data.len() > LARGE_BODY_BYTES
            || self.cold.lock().unwrap().contains(&entity.content_hash)
    }
}

/// A ready value that pends once first, waking its task, as a disk read does.
struct WaitOnce<T> {
    value: Option<T>,
    pended: bool,
}

impl<T: Unpin> std::future::Future for WaitOnce<T> {
    type Output = T;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<T> {
        if !self.pended {
            self.pended = true;
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(self.value.take().expect("polled after Ready"))
    }
}

impl ContentStore for ColdBodiesStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        if self.full.load(Ordering::Relaxed) && !self.inner.has(&entity.content_hash) {
            return Err(StoreError::Full(
                "storage_full: refused by a test".to_string(),
            ));
        }
        self.inner.put(entity)
    }

    fn get(&self, hash: &Hash) -> Option<Entity> {
        if self.is_unreadable(hash) {
            return None;
        }
        let entity = self.inner.get(hash)?;
        if self.is_cold(&entity) {
            self.cold_misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(entity)
    }

    fn has(&self, hash: &Hash) -> bool {
        self.inner.has(hash)
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        self.inner.header(hash)
    }

    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        if self.is_unreadable(hash) {
            return Box::pin(std::future::ready(Err(StoreError::Internal(format!(
                "storage_error: {hash} could not be read (made unreadable by a test)"
            )))));
        }
        let entity = self.inner.get(hash);
        if entity.as_ref().is_some_and(|e| self.is_cold(e)) {
            self.loads.fetch_add(1, Ordering::Relaxed);
            if self.loads_wait_once.load(Ordering::Relaxed) {
                self.waited.fetch_add(1, Ordering::Relaxed);
                return Box::pin(WaitOnce {
                    value: Some(Ok(entity)),
                    pended: false,
                });
            }
        }
        Box::pin(std::future::ready(Ok(entity)))
    }

    fn remove(&self, hash: &Hash) -> bool {
        self.inner.remove(hash)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

/// A location index that records **which write scope each binding write was
/// made in** (`crate::scope::current()`), `None` for a write made in none.
///
/// The instrument for an unscoped road on any target. `scope::unscoped_writes`
/// counts only what a deferred store takes, and no deferred store is built on
/// native, so a native row reading it reads 0 whether the road is scoped or
/// not. This probe sits at the bottom of the stack, under any notifying
/// wrapper: the context-carrying and CAS forms all reach `set` / `remove` here
/// through their defaults, so it sees every binding write.
#[derive(Default)]
pub struct ScopeProbe {
    inner: crate::MemoryLocationIndex,
    writes: Mutex<Vec<(String, Option<crate::scope::ScopeId>)>>,
}

impl ScopeProbe {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every `set` and `remove` so far, in order: the path and its scope.
    pub fn writes(&self) -> Vec<(String, Option<crate::scope::ScopeId>)> {
        self.writes.lock().unwrap().clone()
    }

    /// The paths written outside any scope. A scoped road's row asserts none.
    pub fn unscoped(&self) -> Vec<String> {
        self.writes()
            .into_iter()
            .filter(|(_, s)| s.is_none())
            .map(|(p, _)| p)
            .collect()
    }

    fn note(&self, path: &str) {
        self.writes
            .lock()
            .unwrap()
            .push((path.to_string(), crate::scope::current()));
    }
}

impl crate::LocationIndex for ScopeProbe {
    fn set(&self, path: &str, hash: Hash) {
        self.note(path);
        self.inner.set(path, hash);
    }

    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }

    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        self.note(path);
        self.inner.remove(path)
    }

    fn list(&self, prefix: &str) -> Vec<crate::LocationEntry> {
        self.inner.list(prefix)
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }

    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        self.inner.lookup(path)
    }

    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        self.inner.probe(path)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

/// A location index whose **waiting reads fail** for every path under
/// `unreadable` (`lookup`, `probe`, `scan`), while its synchronous reads still
/// answer from memory: a medium that cannot answer, seen by the form that can
/// say so. The instrument for §6.7.6 item 3 (*an actor that cannot establish a
/// fact does not act on either answer*) at a site that moved to the waiting
/// reads.
pub struct UnreadableUnder {
    inner: crate::MemoryLocationIndex,
    unreadable: String,
    armed: std::sync::atomic::AtomicBool,
}

impl UnreadableUnder {
    pub fn new(unreadable: impl Into<String>) -> Self {
        Self {
            inner: crate::MemoryLocationIndex::new(),
            unreadable: unreadable.into(),
            armed: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// Refuse (`true`, the default) or answer (`false`) the waiting reads
    /// under the prefix: so a row can boot a peer over a readable index and
    /// then make it fail, since a boot read that fails stops the start.
    pub fn set_armed(&self, on: bool) {
        self.armed.store(on, Ordering::Relaxed);
    }

    fn refuses(&self, path: &str) -> bool {
        self.armed.load(Ordering::Relaxed) && path.starts_with(&self.unreadable)
    }

    fn refusal<'a, T: Send + 'a>(&self) -> crate::IndexFuture<'a, T> {
        crate::index_ready(Err(StoreError::Internal(format!(
            "the index under {} could not be read (a test double)",
            self.unreadable
        ))))
    }
}

impl crate::LocationIndex for UnreadableUnder {
    fn set(&self, path: &str, hash: Hash) {
        self.inner.set(path, hash);
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.inner.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<crate::LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, Option<Hash>> {
        if self.refuses(path) {
            return self.refusal();
        }
        self.inner.lookup(path)
    }
    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        if self.refuses(path) {
            return self.refusal();
        }
        self.inner.probe(path)
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        if self.refuses(prefix) || self.unreadable.starts_with(prefix) {
            return self.refusal();
        }
        self.inner.scan(prefix, after, limit)
    }
}

/// A content store whose writes are **deferred and then refused**: each `put`
/// lands in memory and enlists the write scope it was made in, and that
/// scope's commit fails `StoreError::Full`. A store that holds a scope's writes
/// and cannot keep them, without IndexedDB: the instrument for a writer that
/// must answer a refused **commit**, not only a refused put.
///
/// ⚠ The bytes stay readable here after the refusal; a real deferred store
/// drops them. A row asserts what the writer ANSWERS, not what the store holds.
pub struct RefusesCommit {
    inner: MemoryContentStore,
    me: std::sync::OnceLock<std::sync::Weak<RefusesCommit>>,
    commits: AtomicUsize,
}

impl RefusesCommit {
    pub fn new() -> std::sync::Arc<Self> {
        let store = std::sync::Arc::new(Self {
            inner: MemoryContentStore::new(),
            me: std::sync::OnceLock::new(),
            commits: AtomicUsize::new(0),
        });
        let _ = store.me.set(std::sync::Arc::downgrade(&store));
        store
    }

    /// How many scope commits were attempted (and refused).
    pub fn commits(&self) -> usize {
        self.commits.load(Ordering::Relaxed)
    }
}

impl crate::scope::Deferred for RefusesCommit {
    fn commit(&self, _scope: crate::scope::ScopeId) -> crate::scope::CommitFuture {
        self.commits.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(Err(StoreError::Full(
            "the medium refused the commit (a test double)".into(),
        ))))
    }
    fn discard(&self, _scope: crate::scope::ScopeId) {}
}

impl ContentStore for RefusesCommit {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        if let Some(me) = self.me.get().and_then(std::sync::Weak::upgrade) {
            let me: std::sync::Arc<dyn crate::scope::Deferred> = me;
            crate::scope::enlist(&me);
        }
        self.inner.put(entity)
    }
    fn get(&self, hash: &Hash) -> Option<Entity> {
        self.inner.get(hash)
    }
    fn has(&self, hash: &Hash) -> bool {
        self.inner.has(hash)
    }
    fn remove(&self, hash: &Hash) -> bool {
        self.inner.remove(hash)
    }
    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Poll a ready future once: `ColdBodiesStore::load` never pends.
    fn futures_lite_block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let waker = std::task::Waker::noop();
        match f.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("ColdBodiesStore::load pended"),
        }
    }

    fn entity(len: usize) -> Entity {
        Entity::new("test/body", vec![7u8; len]).expect("entity")
    }

    #[test]
    fn a_large_body_is_held_but_not_in_memory() {
        let store = ColdBodiesStore::new();
        let small = store.put(entity(16)).unwrap();
        let large = store.put(entity(LARGE_BODY_BYTES + 1)).unwrap();

        assert!(store.get(&small).is_some());
        assert_eq!(store.cold_misses(), 0);

        assert!(store.has(&large), "held");
        assert!(store.get(&large).is_none(), "not in memory");
        assert_eq!(store.cold_misses(), 1, "and the miss is counted");
        let header = store.header(&large).expect("a header without the body");
        assert_eq!(header.size, (LARGE_BODY_BYTES + 1) as u64);
        assert_eq!(store.cold_misses(), 1, "a header is not a miss");

        let loaded = futures_lite_block_on(store.load(&large))
            .expect("the read succeeds")
            .expect("load reads a cold body");
        assert_eq!(loaded.data.len(), LARGE_BODY_BYTES + 1);
        assert_eq!((store.cold_misses(), store.loads()), (1, 1));
    }

    /// K-64: a small body a test makes cold is cold, and with the mode on its
    /// `load` pends once before it answers, while a warm body's never does.
    #[test]
    fn a_body_made_cold_is_cold_and_its_load_waits_once_when_asked() {
        let store = ColdBodiesStore::new();
        let warm = store.put(entity(16)).unwrap();
        let cold = store.put(entity(17)).unwrap();
        store.make_cold(cold);

        assert!(store.get(&warm).is_some());
        assert!(
            store.has(&cold) && store.get(&cold).is_none(),
            "held, not in memory"
        );
        assert_eq!(store.cold_misses(), 1);

        // Mode off: answers at once.
        let loaded = futures_lite_block_on(store.load(&cold)).unwrap().unwrap();
        assert_eq!(loaded.content_hash, cold);

        store.set_loads_wait_once(true);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut f = store.load(&cold);
        assert!(
            f.as_mut().poll(&mut cx).is_pending(),
            "a cold load waits once"
        );
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(Ok(Some(e))) => assert_eq!(e.content_hash, cold),
            other => panic!("then answers: {:?}", other.map(|r| r.map(|o| o.is_some()))),
        }
        assert!(
            futures_lite_block_on(store.load(&warm)).unwrap().is_some(),
            "a warm body never waits"
        );
        assert_eq!((store.loads(), store.waited()), (2, 1));
    }
}

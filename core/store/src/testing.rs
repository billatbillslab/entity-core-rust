//! Test doubles for the content store. Behind the `testing` feature; never in a
//! shipped build.

// The index doubles implement and forward the synchronous index (the storage
// layer's allow; step 4's lock is for its consumers).
#![allow(clippy::disallowed_methods)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use entity_entity::Entity;
use entity_hash::Hash;

use crate::{ContentStore, Header, LoadFuture, LoadResult, MemoryContentStore, StoreError};

/// A content store whose bodies a test makes **cold**: held, but not in memory.
///
/// What a cold-body store does (`DESIGN-2026-11-15-b` §2), without IndexedDB:
/// a body made cold ([`make_cold`](Self::make_cold)) is held, so `has` is true
/// and `header` answers, and `load` reads it (counted in
/// [`loads`](Self::loads)), as the browser stores' do for every body their
/// cache does not hold. Every other body answers from memory.
///
/// ⛔ **No size makes a body cold** (step 5 (e), K-64): a body over 64 KiB
/// used to be cold by itself, mirroring the size line the browser stores had,
/// and they have none. A row that needs a cold body says which. With
/// [`set_loads_wait_once`](Self::set_loads_wait_once) on, a cold body's `load`
/// **pends once** before it answers, as IndexedDB's does, so a native row can
/// see a caller that does not wait.
#[derive(Default)]
pub struct ColdBodiesStore {
    inner: MemoryContentStore,
    loads: AtomicUsize,
    waited: AtomicUsize,
    unreadable: Mutex<HashSet<Hash>>,
    cold: Mutex<HashSet<Hash>>,
    all_cold: std::sync::atomic::AtomicBool,
    full: std::sync::atomic::AtomicBool,
    loads_wait_once: std::sync::atomic::AtomicBool,
}

impl ColdBodiesStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every body held, cold or not ([`MemoryContentStore::entries`]).
    pub fn entries(&self) -> Vec<(Hash, Entity)> {
        self.inner.entries()
    }

    /// `load`s of a body made cold: the reads a cold-body store does from disk.
    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::Relaxed)
    }

    /// Make `hash` **held and unreadable**, as a failed disk read or a
    /// quarantine leaves it: `has` and `header` still answer, and `load` is
    /// `Err` — what a caller must not answer as a miss (K-41).
    pub fn make_unreadable(&self, hash: Hash) {
        self.unreadable.lock().unwrap().insert(hash);
    }

    /// Undo [`make_unreadable`](Self::make_unreadable): the fault cleared, as
    /// a retried disk read does. What lets a row show that a caller which
    /// met the fault did not act on it for good.
    pub fn make_readable(&self, hash: Hash) {
        self.unreadable.lock().unwrap().remove(&hash);
    }

    /// Make `hash` **cold** whatever its size: held, `has` and `header`
    /// answer, and `load` reads it
    /// (counted, and waiting once if [`set_loads_wait_once`](Self::set_loads_wait_once)).
    pub fn make_cold(&self, hash: Hash) {
        self.cold.lock().unwrap().insert(hash);
    }

    /// Make **every** body cold, held now or put later: a browser store whose
    /// cache holds none of them. For a row whose bodies it does not name (the
    /// chunks of a blob it builds through a writer).
    pub fn make_all_cold(&self) {
        self.all_cold.store(true, Ordering::Relaxed);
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
        self.all_cold.load(Ordering::Relaxed)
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
        let entity = self.inner.get_now(hash);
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

    /// What `load` answers at once; ⛔ a cold body whose load waits is `None`,
    /// read and counted only by the `load` the next pass awaits — as the
    /// browser stores answer from memory and start no read here.
    fn load_now(&self, hash: &Hash) -> Option<LoadResult> {
        let waits = self.loads_wait_once.load(Ordering::Relaxed)
            && !self.is_unreadable(hash)
            && self
                .inner
                .get_now(hash)
                .as_ref()
                .is_some_and(|e| self.is_cold(e));
        if waits {
            return None;
        }
        let mut read = self.load(hash);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match read.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(answer) => Some(answer),
            std::task::Poll::Pending => None,
        }
    }

    /// A read here keeps nothing: `load`, counted as `load` counts.
    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.load(hash)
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
    lookups_wait: std::sync::atomic::AtomicBool,
}

impl UnreadableUnder {
    pub fn new(unreadable: impl Into<String>) -> Self {
        Self {
            inner: crate::MemoryLocationIndex::new(),
            unreadable: unreadable.into(),
            armed: std::sync::atomic::AtomicBool::new(true),
            lookups_wait: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// While on, every `lookup` pends once before answering, as a medium that
    /// is not in memory does — so a caller reading ahead cannot have the
    /// answer at once, and reads it in the next batch with whatever else the
    /// pass asked for. The instrument for *"a step never reached reads
    /// nothing"* (-K Amendment 5), which an index that answers at once cannot
    /// see.
    pub fn set_lookups_wait(&self, on: bool) {
        self.lookups_wait.store(on, Ordering::Relaxed);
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
        let answer: crate::IndexResult<Option<Hash>> = if self.refuses(path) {
            Err(StoreError::Internal(format!(
                "the index under {} could not be read (a test double)",
                self.unreadable
            )))
        } else {
            Ok(self.inner.get(path))
        };
        if self.lookups_wait.load(Ordering::Relaxed) {
            return Box::pin(WaitOnce {
                value: Some(answer),
                pended: false,
            });
        }
        crate::index_ready(answer)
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
        // A listing that would include a path under the prefix fails too —
        // while armed, as every other waiting read does.
        let armed = self.armed.load(Ordering::Relaxed);
        if self.refuses(prefix) || (armed && self.unreadable.starts_with(prefix)) {
            return self.refusal();
        }
        self.inner.scan(prefix, after, limit)
    }
}

/// A location index whose listing **fails partway** (-K DRAFT 2 §11.1): `scan`
/// pages by one entry and refuses every page after the first, so a caller
/// that kept what it had read would answer a shorter listing. Every other read
/// answers from memory.
pub struct FailsPartway {
    inner: crate::MemoryLocationIndex,
}

impl FailsPartway {
    pub fn new() -> Self {
        Self {
            inner: crate::MemoryLocationIndex::new(),
        }
    }
}

impl Default for FailsPartway {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::LocationIndex for FailsPartway {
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
        self.inner.lookup(path)
    }
    fn probe<'a>(&'a self, path: &'a str) -> crate::IndexFuture<'a, bool> {
        self.inner.probe(path)
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        _limit: usize,
    ) -> crate::IndexFuture<'a, crate::ScanPage> {
        if after.is_some() {
            return crate::index_ready(Err(StoreError::Internal(
                "the listing's second page could not be read (a test double)".into(),
            )));
        }
        self.inner.scan(prefix, after, 1)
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
    fn has(&self, hash: &Hash) -> bool {
        self.inner.has(hash)
    }
    fn header(&self, hash: &Hash) -> Option<Header> {
        self.inner.header(hash)
    }
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        Box::pin(std::future::ready(Ok(self.inner.get_now(hash))))
    }
    fn load_now(&self, hash: &Hash) -> Option<LoadResult> {
        Some(Ok(self.inner.get_now(hash)))
    }
    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.load(hash)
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

    /// Step 5 (e): a body is cold because a row made it so, never because of
    /// its size — a 1 MiB body nobody made cold answers from memory, and a
    /// 16-byte one made cold is held, headed, and read.
    #[test]
    fn a_body_is_cold_when_made_cold_and_never_for_its_size() {
        let store = ColdBodiesStore::new();
        let big = store.put(entity(1024 * 1024)).unwrap();
        let cold = store.put(entity(16)).unwrap();
        store.make_cold(cold);

        assert!(futures_lite_block_on(store.load(&big)).unwrap().is_some());
        assert_eq!(store.loads(), 0, "a size made a body cold");

        assert!(store.has(&cold), "held");
        let header = store.header(&cold).expect("a header without the body");
        assert_eq!(header.size, 16);
        assert_eq!(store.loads(), 0, "a header is not a read");

        let loaded = futures_lite_block_on(store.load(&cold))
            .expect("the read succeeds")
            .expect("load reads a cold body");
        assert_eq!(loaded.data.len(), 16);
        assert_eq!(store.loads(), 1);
    }

    /// K-64: a small body a test makes cold is cold, and with the mode on its
    /// `load` pends once before it answers, while a warm body's never does.
    #[test]
    fn a_body_made_cold_is_cold_and_its_load_waits_once_when_asked() {
        let store = ColdBodiesStore::new();
        let warm = store.put(entity(16)).unwrap();
        let cold = store.put(entity(17)).unwrap();
        store.make_cold(cold);

        assert!(store.has(&cold), "held");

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

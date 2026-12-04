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
#[derive(Default)]
pub struct ColdBodiesStore {
    inner: MemoryContentStore,
    cold_misses: AtomicUsize,
    loads: AtomicUsize,
    unreadable: Mutex<HashSet<Hash>>,
    full: std::sync::atomic::AtomicBool,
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

    /// Refuse every `put` of a hash not held as a full store does
    /// ([`StoreError::Full`], nothing written) until set back.
    pub fn set_full(&self, on: bool) {
        self.full.store(on, Ordering::Relaxed);
    }

    fn is_unreadable(&self, hash: &Hash) -> bool {
        self.unreadable.lock().unwrap().contains(hash)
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
        if entity.data.len() > LARGE_BODY_BYTES {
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
        if entity
            .as_ref()
            .is_some_and(|e| e.data.len() > LARGE_BODY_BYTES)
        {
            self.loads.fetch_add(1, Ordering::Relaxed);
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
}

impl UnreadableUnder {
    pub fn new(unreadable: impl Into<String>) -> Self {
        Self {
            inner: crate::MemoryLocationIndex::new(),
            unreadable: unreadable.into(),
        }
    }

    fn refuses(&self, path: &str) -> bool {
        path.starts_with(&self.unreadable)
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
}

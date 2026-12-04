//! Test doubles for the content store. Behind the `testing` feature; never in a
//! shipped build.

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

    fn held_put(&self, hash: &Hash) {
        self.inner.held_put(hash)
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

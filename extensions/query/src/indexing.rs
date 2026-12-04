//! Query index maintenance: what every tree write does to the query indexes
//! (EXTENSION-QUERY §3.3: the indexes are consistent with the tree when the
//! write returns).
//!
//! Two forms, one rule ([`maintain`]):
//!
//! - ⭐ [`QueryIndexHook`] — a Phase-1 consumer on the write pipeline. Its
//!   awaited form reads the bound body through `load`, so **a body that cannot
//!   be read halts the chain `500 storage_error`** (the binding stays) rather
//!   than leaving the path unindexed with a `200`. It must be registered
//!   **first**: a consumer halting before it would skip it, and the indexes
//!   would then disagree with a committed binding.
//! - [`IndexingLocationIndex`] — the older composition: a `LocationIndex`
//!   decorator below the pipeline whose synchronous `set` reads the body
//!   with `ContentStore::get`, which cannot tell a failed read from an absent
//!   body, so an unreadable body is left unindexed and the write answers
//!   `200`. Kept for the synchronous road and its callers; step 5 deletes it.

use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ContentStore, ExecutionContext, LocationEntry, LocationIndex, PipelineFuture,
    SyncTreeHook, TreeChangeEvent,
};

use crate::index::QueryIndexStore;

/// ⛔ **The one statement of what a binding change does to the indexes**, for
/// both forms: the entries for the replaced binding go (`previous`), then the
/// new body's entries are added (`body`). A `None` body adds nothing — either
/// the change is an unbind, or the bound body is not held here.
fn maintain(indexes: &dyn QueryIndexStore, path: &str, previous: bool, body: Option<&Entity>) {
    if previous {
        indexes.remove_entries_for_path(path);
    }
    if let Some(entity) = body {
        indexes.add_entries_for_entity(path, entity);
    }
}

/// The stable consumer name of [`QueryIndexHook`] (§4.4 halt reporting).
pub const QUERY_INDEX_CONSUMER: &str = "query/index";

/// ⭐ The query indexer as a Phase-1 consumer (PLAN-2026-11-18-a step 4, K-55):
/// every committed binding change reaches it through the write pipeline,
/// cascade writes included, and its awaited form reads the bound body through
/// a read that waits and fails.
///
/// ⛔ **Register it FIRST on the dispatcher.** A halt skips every later
/// consumer (§4.2), so a consumer registered before it that halts would leave
/// the indexes describing the previous binding of a path whose new binding
/// committed. First is also the order every consumer that queries relies on
/// (SYSTEM-COMPOSITION §2.2: query at position 1). It halts only when the body
/// it was asked to index cannot be read, and a consumer registered after it
/// that reads the same body (`signature/retention-end`) could not have
/// established it either.
pub struct QueryIndexHook {
    content_store: Arc<dyn ContentStore>,
    indexes: Arc<dyn QueryIndexStore>,
    pattern: String,
}

impl QueryIndexHook {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        indexes: Arc<dyn QueryIndexStore>,
        local_peer_id: &str,
    ) -> Self {
        Self {
            content_store,
            indexes,
            pattern: format!("/{local_peer_id}/system/query"),
        }
    }

    /// The halt a body that cannot be read answers with: fail closed, the
    /// binding stays (§6.7.6; a halt never reverses a binding).
    fn unreadable(path: &str, hash: &Hash, error: &entity_store::StoreError) -> CascadeHalt {
        tracing::error!(
            path = %path,
            hash = %hash,
            error = %error,
            "query index: the bound body could not be read — halting"
        );
        CascadeHalt {
            consumer_name: QUERY_INDEX_CONSUMER.to_string(),
            error_code: 500,
            wire_code: "storage_error".to_string(),
            error_message: format!(
                "the body bound at {path} could not be read to index it: {error}"
            ),
            is_error: true,
        }
    }
}

impl SyncTreeHook for QueryIndexHook {
    // step 5 deletes: the synchronous form, for the synchronous write road.
    // `get` cannot tell a failed read from an absent body, so on this road an
    // unreadable body is left unindexed (fails open) — the awaited form halts.
    #[allow(clippy::disallowed_methods)]
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        _ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let body = event.new_hash.and_then(|h| self.content_store.get(&h));
        maintain(
            self.indexes.as_ref(),
            &event.path,
            event.previous_hash.is_some(),
            body.as_ref(),
        );
        Ok(())
    }

    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            let previous = event.previous_hash.is_some();
            let body = match event.new_hash {
                None => None,
                Some(hash) => match self.content_store.load(&hash).await {
                    Ok(body) => body,
                    Err(e) => {
                        // The replaced binding's entries go all the same: they
                        // describe a binding that is no longer there.
                        maintain(self.indexes.as_ref(), &event.path, previous, None);
                        return Err(Self::unreadable(&event.path, &hash, &e));
                    }
                },
            };
            maintain(self.indexes.as_ref(), &event.path, previous, body.as_ref());
            Ok(())
        })
    }

    fn name(&self) -> &str {
        QUERY_INDEX_CONSUMER
    }

    fn handler_pattern(&self) -> &str {
        &self.pattern
    }
}

/// A LocationIndex decorator that synchronously updates query indexes
/// on every mutation.
///
/// ⚠ **The synchronous composition.** Its body read is `ContentStore::get`
/// inside a synchronous `set`, which an awaited write reaches too (the
/// pipeline binds through its inner index synchronously), so an unreadable
/// body is left unindexed and the write reports a full commit. A peer
/// registers [`QueryIndexHook`] instead; step 5 deletes this type.
pub struct IndexingLocationIndex {
    inner: Arc<dyn LocationIndex>,
    content_store: Arc<dyn ContentStore>,
    indexes: Arc<dyn QueryIndexStore>,
}

impl IndexingLocationIndex {
    pub fn new(
        inner: Arc<dyn LocationIndex>,
        content_store: Arc<dyn ContentStore>,
        indexes: Arc<dyn QueryIndexStore>,
    ) -> Self {
        Self {
            inner,
            content_store,
            indexes,
        }
    }
}

// step 5 deletes: a `LocationIndex` decorator forwards the synchronous trait
// methods it implements, and reads the body it just bound with `get` (fails
// open: an unreadable body is left unindexed). `QueryIndexHook` is the
// awaited form.
#[allow(clippy::disallowed_methods)]
impl LocationIndex for IndexingLocationIndex {
    fn set(&self, path: &str, hash: Hash) {
        let previous = self.inner.get(path);

        // Short-circuit if hash unchanged
        if previous == Some(hash) {
            self.inner.set(path, hash);
            return;
        }

        // Perform the write, then maintain the indexes for it.
        self.inner.set(path, hash);
        let body = self.content_store.get(&hash);
        maintain(
            self.indexes.as_ref(),
            path,
            previous.is_some(),
            body.as_ref(),
        );
    }

    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }

    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        self.indexes.remove_entries_for_path(path);
        self.inner.remove(path)
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.inner.list(prefix)
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }

    // --- The CAS trio: FORWARDED, and it has to be. -----------------------
    //
    // `LocationIndex`'s default `compare_and_swap` / `compare_and_remove` /
    // `compare_and_create` are a non-atomic `get` + `set`, and the trait says so
    // at the definition: *"Real backends MUST override this with an atomic
    // implementation."* This decorator is not a backend, which is exactly the
    // trap — it forwards `get`/`set`/`remove` and reads as complete, while every
    // method it does NOT name silently falls back to that default. It sits
    // unconditionally between the base index and `NotifyingLocationIndex`
    // whenever the `query` feature is on (the default), so `MemoryLocationIndex`'s
    // genuinely-atomic CAS was reachable in unit tests and unreachable in the
    // peer: `NotifyingLocationIndex::cas_swap_impl` called through to THIS type's
    // inherited get+set, and every CAS in the peer degraded to a read followed by
    // an unconditional write.
    //
    // Measured consequence, on a live peer: two concurrent root-tracker updates
    // both "succeeded" a CAS against the same expected root, so one write's path
    // was dropped from the tracked trie permanently (the last-burst-write loss).
    // The blast radius is wider than that — §3.9's `expected_hash` on
    // `system/tree:put` is the wire-facing concurrency primitive and it ran on
    // the same broken path.
    //
    // Index maintenance mirrors `set`/`remove` above: it happens only once the
    // inner CAS has actually committed, so a losing CAS leaves the indexes alone.
    fn compare_and_swap(
        &self,
        path: &str,
        expected: Hash,
        new_hash: Hash,
    ) -> Result<(), entity_store::CasError> {
        self.inner.compare_and_swap(path, expected, new_hash)?;
        if expected != new_hash {
            let body = self.content_store.get(&new_hash);
            maintain(self.indexes.as_ref(), path, true, body.as_ref());
        }
        Ok(())
    }

    fn compare_and_remove(
        &self,
        path: &str,
        expected: Hash,
    ) -> Result<Hash, entity_store::CasError> {
        let removed = self.inner.compare_and_remove(path, expected)?;
        maintain(self.indexes.as_ref(), path, true, None);
        Ok(removed)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), entity_store::CasError> {
        self.inner.compare_and_create(path, new_hash)?;
        let body = self.content_store.get(&new_hash);
        maintain(self.indexes.as_ref(), path, false, body.as_ref());
        Ok(())
    }

    fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
        self.inner.lookup(path)
    }

    fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
        self.inner.probe(path)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::index::QueryIndexes;
    use entity_entity::Entity;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn make_entity(type_str: &str, data_str: &str) -> Entity {
        Entity::new(type_str, entity_ecf::to_ecf(&entity_ecf::text(data_str))).unwrap()
    }

    /// The indexer over a real pipeline: the road a write reaches it by.
    fn indexed() -> (
        Arc<MemoryContentStore>,
        Arc<QueryIndexes>,
        Arc<NotifyingLocationIndex>,
    ) {
        let content_store = Arc::new(MemoryContentStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            content_store.clone(),
            indexes.clone(),
            PEER,
        )));
        (content_store, indexes, pipeline)
    }

    #[tokio::test]
    async fn test_set_updates_indexes() {
        let (content_store, indexes, pipeline) = indexed();

        let entity = make_entity("app/user", "alice");
        let hash = content_store.put(entity).unwrap();
        pipeline
            .set_async(&at("users/alice"), hash, ExecutionContext::default())
            .await;

        // Verify index was updated before the write returned
        let results = indexes.query_type_index("app/user");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].path, at("users/alice"));
    }

    #[tokio::test]
    async fn test_remove_cleans_indexes() {
        let (content_store, indexes, pipeline) = indexed();

        let entity = make_entity("app/user", "alice");
        let hash = content_store.put(entity).unwrap();
        pipeline
            .set_async(&at("users/alice"), hash, ExecutionContext::default())
            .await;
        assert_eq!(indexes.query_type_index("app/user").len(), 1);

        pipeline
            .remove_async(&at("users/alice"), ExecutionContext::default())
            .await;
        assert!(indexes.query_type_index("app/user").is_empty());
    }

    #[tokio::test]
    async fn test_update_replaces_indexes() {
        let (content_store, indexes, pipeline) = indexed();

        let e1 = make_entity("app/user", "alice");
        let h1 = content_store.put(e1).unwrap();
        pipeline
            .set_async(&at("path/x"), h1, ExecutionContext::default())
            .await;
        assert_eq!(indexes.query_type_index("app/user").len(), 1);

        let e2 = make_entity("app/order", "order1");
        let h2 = content_store.put(e2).unwrap();
        pipeline
            .set_async(&at("path/x"), h2, ExecutionContext::default())
            .await;
        assert!(indexes.query_type_index("app/user").is_empty());
        assert_eq!(indexes.query_type_index("app/order").len(), 1);
    }

    #[tokio::test]
    async fn test_same_hash_no_reindex() {
        let (content_store, indexes, pipeline) = indexed();

        let entity = make_entity("app/user", "alice");
        let hash = content_store.put(entity).unwrap();
        pipeline
            .set_async(&at("users/alice"), hash, ExecutionContext::default())
            .await;
        // same hash — no-op
        pipeline
            .set_async(&at("users/alice"), hash, ExecutionContext::default())
            .await;

        assert_eq!(indexes.query_type_index("app/user").len(), 1);
    }

    #[test]
    fn test_delegates_reads() {
        let content_store = Arc::new(MemoryContentStore::new());
        let base_index = Arc::new(MemoryLocationIndex::new());
        let indexes = Arc::new(QueryIndexes::new());
        let indexing =
            IndexingLocationIndex::new(base_index.clone(), content_store.clone(), indexes.clone());

        let entity = make_entity("app/user", "alice");
        let hash = content_store.put(entity).unwrap();
        indexing.set("users/alice", hash);

        assert_eq!(indexing.get("users/alice"), Some(hash));
        assert!(indexing.has("users/alice"));
        assert!(!indexing.has("nonexistent"));

        let entries = indexing.list("users/");
        assert_eq!(entries.len(), 1);
    }

    // -----------------------------------------------------------------------
    // CAS forwarding — the decorator must not synthesize it from get+set
    // -----------------------------------------------------------------------

    /// A base index that records whether the atomic CAS entry points were
    /// actually reached, and how many plain `set`s it saw.
    ///
    /// This is the discriminator the class needs. A decorator that inherits
    /// `LocationIndex`'s default `compare_and_swap` still returns the RIGHT
    /// ANSWER single-threaded — it reads, compares, and writes — so no
    /// value-based assertion can tell the two apart. What differs is which
    /// method the base sees: a forwarding decorator reaches `compare_and_swap`,
    /// an inheriting one reaches `get` + `set` and the base's atomicity is never
    /// used at all.
    struct CasSpy {
        inner: MemoryLocationIndex,
        cas_calls: std::sync::atomic::AtomicUsize,
        set_calls: std::sync::atomic::AtomicUsize,
    }

    impl CasSpy {
        fn new() -> Self {
            Self {
                inner: MemoryLocationIndex::new(),
                cas_calls: std::sync::atomic::AtomicUsize::new(0),
                set_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn cas_calls(&self) -> usize {
            self.cas_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn set_calls(&self) -> usize {
            self.set_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl LocationIndex for CasSpy {
        fn set(&self, path: &str, hash: Hash) {
            self.set_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.set(path, hash)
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
        fn list(&self, prefix: &str) -> Vec<LocationEntry> {
            self.inner.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.inner.len_prefix(prefix)
        }
        fn compare_and_swap(
            &self,
            path: &str,
            expected: Hash,
            new_hash: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.cas_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.compare_and_swap(path, expected, new_hash)
        }
        fn compare_and_remove(
            &self,
            path: &str,
            expected: Hash,
        ) -> Result<Hash, entity_store::CasError> {
            self.cas_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.compare_and_remove(path, expected)
        }
        fn compare_and_create(
            &self,
            path: &str,
            new_hash: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.cas_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.compare_and_create(path, new_hash)
        }
    }

    /// ENTITY-CORE-PROTOCOL §3.9 — this decorator MUST forward the CAS trio to
    /// the backend, never let the trait's non-atomic `get`+`set` default stand in.
    ///
    /// `IndexingLocationIndex` sits unconditionally between the base index and
    /// `NotifyingLocationIndex` whenever `query` is enabled (the default), so a
    /// CAS it does not forward is a CAS the whole peer does not have — the
    /// backend's atomic implementation becomes unreachable in the one
    /// composition that ships. Measured on a live peer before this was fixed:
    /// two concurrent root-tracker updates both "won" a CAS against the same
    /// expected root and one write was dropped from the tracked trie
    /// permanently, and §3.9's `expected_hash` on `system/tree:put` ran on the
    /// same broken path.
    ///
    /// **Mutation:** delete the three CAS methods from the `impl` above (letting
    /// the trait defaults apply) and this goes RED — `cas_calls` is 0 and the
    /// base sees plain `set`s instead. Note the value assertions below stay
    /// GREEN under that mutation, which is the whole point: single-threaded,
    /// the broken path returns the right answer.
    #[test]
    fn cas_is_forwarded_to_the_backend_not_synthesized_from_get_and_set() {
        let content_store = Arc::new(MemoryContentStore::new());
        let spy = Arc::new(CasSpy::new());
        let indexes = Arc::new(QueryIndexes::new());
        let indexing = IndexingLocationIndex::new(
            spy.clone() as Arc<dyn LocationIndex>,
            content_store.clone(),
            indexes.clone(),
        );

        let h1 = content_store.put(make_entity("app/user", "alice")).unwrap();
        let h2 = content_store.put(make_entity("app/user", "bob")).unwrap();

        // create → swap → remove, the full trio.
        indexing.compare_and_create("p/x", h1).expect("create");
        indexing.compare_and_swap("p/x", h1, h2).expect("swap");
        assert_eq!(indexing.get("p/x"), Some(h2));
        indexing.compare_and_remove("p/x", h2).expect("remove");
        assert_eq!(indexing.get("p/x"), None);

        assert_eq!(
            spy.cas_calls(),
            3,
            "the decorator did not forward the CAS trio — the backend's atomic \
             implementation was never reached, so every CAS in the peer degraded to \
             a non-atomic get+set (§3.9 says a real backend MUST be atomic)"
        );
        assert_eq!(
            spy.set_calls(),
            0,
            "a CAS reached the backend as a plain set — that is the non-atomic \
             default standing in for the atomic path"
        );
    }

    /// The losing side of a CAS must leave the query indexes untouched: a
    /// rejected compare-and-swap wrote nothing, so it must not re-index either.
    #[tokio::test]
    async fn a_losing_cas_does_not_disturb_the_indexes() {
        let (content_store, indexes, pipeline) = indexed();
        let p = at("p/x");

        let h1 = content_store.put(make_entity("app/user", "alice")).unwrap();
        let h2 = content_store
            .put(make_entity("app/order", "order1"))
            .unwrap();
        pipeline
            .set_async(&p, h1, ExecutionContext::default())
            .await;
        assert_eq!(indexes.query_type_index("app/user").len(), 1);

        // Expect a value that is not there: the CAS must fail and change nothing.
        let stale = content_store.put(make_entity("app/user", "stale")).unwrap();
        assert!(pipeline
            .compare_and_swap_async(&p, stale, h2, ExecutionContext::default())
            .await
            .is_err());
        assert_eq!(
            pipeline.lookup(&p).await.unwrap(),
            Some(h1),
            "a losing CAS wrote anyway"
        );
        assert_eq!(
            indexes.query_type_index("app/user").len(),
            1,
            "a losing CAS disturbed the indexes"
        );
        assert!(indexes.query_type_index("app/order").is_empty());
    }

    // -----------------------------------------------------------------------
    // Step 4: the indexer as a Phase-1 consumer, driven through a real write
    // -----------------------------------------------------------------------

    use entity_store::testing::ColdBodiesStore;
    use entity_store::{NotifyingLocationIndex, WritePipeline};
    use std::sync::{Mutex, OnceLock, Weak};

    const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn at(rest: &str) -> String {
        format!("/{PEER}/{rest}")
    }

    fn dispatcher() -> Arc<NotifyingLocationIndex> {
        Arc::new(NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        ))
    }

    fn type_paths(indexes: &QueryIndexes, type_name: &str) -> Vec<String> {
        indexes
            .query_type_index(type_name)
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    /// ⛔ **A body the indexer cannot read halts the chain `500
    /// storage_error`, and the binding stays** (§6.7.6; a halt never reverses
    /// a binding). Through a real awaited write on a real dispatcher.
    ///
    /// **Mutation:** in `on_tree_change_async`, answer the `Err` arm as an
    /// absent body (`Err(_) => None`). The write then reports a full commit
    /// with the path silently unindexed, and this goes red on `is_complete`.
    #[tokio::test]
    async fn an_unreadable_body_halts_the_indexer_500_storage_error_and_the_binding_stays() {
        let store = Arc::new(ColdBodiesStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            indexes.clone(),
            PEER,
        )));

        let readable = store.put(make_entity("app/user", "alice")).unwrap();
        let unreadable = store.put(make_entity("app/user", "bob")).unwrap();
        store.make_unreadable(unreadable);

        let first = pipeline
            .set_async(&at("users/alice"), readable, ExecutionContext::default())
            .await;
        assert!(first.is_complete(), "a readable body indexes: {first:?}");
        assert_eq!(type_paths(&indexes, "app/user"), vec![at("users/alice")]);

        let p = at("users/bob");
        let cascade = pipeline
            .set_async(&p, unreadable, ExecutionContext::default())
            .await;
        assert!(cascade.binding_committed, "a halt never reverses a binding");
        assert!(
            !cascade.is_complete(),
            "an unreadable body was indexed as absent and the write reported a full commit"
        );
        let halt = &cascade.consumers_errored[0];
        assert_eq!(
            (halt.error_code, halt.wire_code.as_str()),
            (500, "storage_error")
        );
        assert_eq!(halt.consumer_name, QUERY_INDEX_CONSUMER);
        assert_eq!(pipeline.lookup(&p).await.unwrap(), Some(unreadable));
        assert_eq!(type_paths(&indexes, "app/user"), vec![at("users/alice")]);
    }

    /// The replaced binding's entries go even when the new body cannot be
    /// read: they describe a binding that is no longer there.
    ///
    /// **Mutation:** drop the `maintain(.., previous, None)` call in the `Err`
    /// arm; the old `app/user` entry stays and this goes red.
    #[tokio::test]
    async fn a_replacement_with_an_unreadable_body_still_drops_the_old_entries() {
        let store = Arc::new(ColdBodiesStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            indexes.clone(),
            PEER,
        )));
        let p = at("x");
        let old = store.put(make_entity("app/user", "alice")).unwrap();
        let new = store.put(make_entity("app/order", "o1")).unwrap();
        store.make_unreadable(new);
        let ok = pipeline
            .set_async(&p, old, ExecutionContext::default())
            .await;
        assert!(ok.is_complete());
        let halted = pipeline
            .set_async(&p, new, ExecutionContext::default())
            .await;
        assert_eq!(halted.consumers_errored.len(), 1, "{halted:?}");
        assert!(
            type_paths(&indexes, "app/user").is_empty(),
            "the replaced binding's entries survived its replacement"
        );
        assert!(type_paths(&indexes, "app/order").is_empty());
    }

    /// The awaited form indexes, re-indexes and unindexes through the
    /// pipeline's awaited writes, CAS included.
    #[tokio::test]
    async fn the_awaited_writes_maintain_the_indexes() {
        let store = Arc::new(MemoryContentStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            indexes.clone(),
            PEER,
        )));
        let p = at("x");
        let h1 = store.put(make_entity("app/user", "alice")).unwrap();
        let h2 = store.put(make_entity("app/order", "o1")).unwrap();
        let ctx = ExecutionContext::default;

        pipeline
            .compare_and_create_async(&p, h1, ctx())
            .await
            .unwrap();
        assert_eq!(type_paths(&indexes, "app/user"), vec![p.clone()]);
        pipeline
            .compare_and_swap_async(&p, h1, h2, ctx())
            .await
            .unwrap();
        assert!(type_paths(&indexes, "app/user").is_empty());
        assert_eq!(type_paths(&indexes, "app/order"), vec![p.clone()]);
        pipeline.remove_async(&p, ctx()).await;
        assert!(type_paths(&indexes, "*").is_empty());
        pipeline.set_async(&p, h1, ctx()).await;
        assert_eq!(type_paths(&indexes, "app/user"), vec![p.clone()]);
        pipeline.set_async(&p, h2, ctx()).await;
        assert!(type_paths(&indexes, "app/user").is_empty());
        assert_eq!(type_paths(&indexes, "app/order"), vec![p.clone()]);
    }

    /// Writes `cascaded` (an `app/cascaded` entity) whenever `trigger` binds,
    /// through the pipeline's awaited write: a consumer's own write.
    struct CascadeWriter {
        pipeline: OnceLock<Weak<NotifyingLocationIndex>>,
        trigger: String,
        cascaded: String,
        body: Hash,
    }

    impl SyncTreeHook for CascadeWriter {
        fn on_tree_change(
            &self,
            event: &TreeChangeEvent,
            ctx: &mut ExecutionContext,
        ) -> Result<(), CascadeHalt> {
            if event.path == self.trigger {
                let pipeline = self.pipeline.get().unwrap().upgrade().unwrap();
                pipeline.set_with_context(&self.cascaded, self.body, ctx.clone());
            }
            Ok(())
        }
        fn on_tree_change_async<'a>(
            &'a self,
            event: &'a TreeChangeEvent,
            ctx: &'a mut ExecutionContext,
        ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
            Box::pin(async move {
                if event.path == self.trigger {
                    let pipeline = self.pipeline.get().unwrap().upgrade().unwrap();
                    pipeline
                        .set_async(&self.cascaded, self.body, ctx.clone())
                        .await;
                }
                Ok(())
            })
        }
        fn name(&self) -> &str {
            "test/cascade-writer"
        }
        fn handler_pattern(&self) -> &str {
            "/test/writer"
        }
    }

    /// A consumer that QUERIES: on every event it records which paths the
    /// type index answers for `app/cascaded` at that moment.
    struct Querier {
        indexes: Arc<QueryIndexes>,
        seen: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl SyncTreeHook for Querier {
        fn on_tree_change(
            &self,
            event: &TreeChangeEvent,
            _ctx: &mut ExecutionContext,
        ) -> Result<(), CascadeHalt> {
            self.seen.lock().unwrap().push((
                event.path.clone(),
                type_paths(&self.indexes, "app/cascaded"),
            ));
            Ok(())
        }
        fn on_tree_change_async<'a>(
            &'a self,
            event: &'a TreeChangeEvent,
            _ctx: &'a mut ExecutionContext,
        ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
            Box::pin(async move {
                self.seen.lock().unwrap().push((
                    event.path.clone(),
                    type_paths(&self.indexes, "app/cascaded"),
                ));
                Ok(())
            })
        }
        fn name(&self) -> &str {
            "test/querier"
        }
        fn handler_pattern(&self) -> &str {
            "/test/querier"
        }
    }

    /// ⛔ **The indexer sees EVERY write, cascade writes included, before any
    /// consumer that queries** — the property the decorator had by sitting
    /// below the pipeline, kept as a consumer registered first. Through a real
    /// awaited write whose consumer writes again.
    ///
    /// **Mutation:** register the indexer after the querier (or not at all);
    /// the querier then runs on the cascaded write before it is indexed, and
    /// this goes red.
    #[tokio::test]
    async fn the_indexer_sees_a_cascade_write_before_a_consumer_that_queries() {
        let store = Arc::new(MemoryContentStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        let trigger = at("trigger");
        let cascaded = at("cascaded");
        let body = store.put(make_entity("app/cascaded", "c")).unwrap();
        let writer = Arc::new(CascadeWriter {
            pipeline: OnceLock::new(),
            trigger: trigger.clone(),
            cascaded: cascaded.clone(),
            body,
        });
        writer
            .pipeline
            .set(Arc::downgrade(&pipeline))
            .unwrap_or_else(|_| unreachable!());
        let querier = Arc::new(Querier {
            indexes: indexes.clone(),
            seen: Mutex::new(Vec::new()),
        });
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            indexes.clone(),
            PEER,
        )));
        pipeline.register_hook(writer);
        pipeline.register_hook(querier.clone());

        let t = store.put(make_entity("app/trigger", "t")).unwrap();
        let result = pipeline
            .set_async(&trigger, t, ExecutionContext::default())
            .await;
        assert!(result.is_complete(), "{result:?}");

        let seen = querier.seen.lock().unwrap().clone();
        let on_cascaded: Vec<_> = seen.iter().filter(|(p, _)| *p == cascaded).collect();
        assert_eq!(
            on_cascaded.len(),
            1,
            "the cascaded write reached the querier once: {seen:?}"
        );
        assert_eq!(
            on_cascaded[0].1,
            vec![cascaded.clone()],
            "a consumer that queries ran on a cascade write the indexer had not seen yet"
        );
    }

    /// The synchronous form indexes on the synchronous road (until step 5).
    #[test]
    fn the_synchronous_form_indexes_on_the_synchronous_road() {
        let store = Arc::new(MemoryContentStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            indexes.clone(),
            PEER,
        )));
        let p = at("x");
        let h = store.put(make_entity("app/user", "alice")).unwrap();
        pipeline.set_with_context(&p, h, ExecutionContext::default());
        assert_eq!(type_paths(&indexes, "app/user"), vec![p.clone()]);
        pipeline.remove_with_context(&p, ExecutionContext::default());
        assert!(type_paths(&indexes, "*").is_empty());
    }
}

//! Query index maintenance: what every tree write does to the query indexes
//! (EXTENSION-QUERY §3.3: the indexes are consistent with the tree when the
//! write returns).
//!
//! ⭐ [`QueryIndexHook`] — a Phase-1 consumer on the write pipeline, one rule
//! ([`maintain`]). It reads the bound body through `load`, so **a body that
//! cannot be read halts the chain `500 storage_error`** (the binding stays)
//! rather than leaving the path unindexed with a `200`. It must be registered
//! **first**: a consumer halting before it would skip it, and the indexes would
//! then disagree with a committed binding. (Step 5 (d2) deleted the older
//! `IndexingLocationIndex` decorator, whose synchronous body read failed open.)

use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ContentStore, ExecutionContext, LocationIndex, PipelineFuture, StoreError,
    SyncTreeHook, TreeChangeEvent,
};

use crate::index::QueryIndexStore;

/// ⛔ **The one statement of what a binding change does to the indexes**: the entries for the replaced binding go (`previous`), then the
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

/// ⛔ **Rebuild `indexes` from every binding `location_index` holds** — what a
/// peer whose indexes do not persist ([`QueryIndexStore::is_persistent`]) owes
/// at boot (G-20c-2 F-2): over IndexedDB or OPFS the bindings survive a reload
/// and an in-memory index does not, so `find` answered nothing written before
/// it. Folded §6.7.4.1: the index is current before it answers.
///
/// Through `scan_all` and `load_uncached` (K-69: a body read here to index it
/// does not stay in memory), by the same rule as [`QueryIndexHook`]
/// ([`maintain`]): a body this peer does not hold adds nothing. ⛔ **A binding
/// list or a body that cannot be READ is `Err`, and the caller fails the
/// boot** — never an index over the part that was read, which answers a
/// failed read as absence. Returns how many bindings it indexed.
pub async fn rebuild(
    indexes: &dyn QueryIndexStore,
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
) -> Result<usize, StoreError> {
    let entries = entity_store::scan_all(location_index, "").await?;
    indexes.clear();
    let mut indexed = 0;
    for entry in entries {
        // ⛔ `load_uncached`, never `load` (K-69): this reads every body the
        // peer holds, once, at every boot. A caching `load` left them all
        // resident after a reload on the browser stores. The error is the
        // same either way: a body that cannot be read fails the boot.
        let body = content_store
            .load_uncached(&entry.hash)
            .await
            .map_err(|e| {
                StoreError::Internal(format!(
                    "query index rebuild: the body bound at {} could not be read: {e}",
                    entry.path
                ))
            })?;
        if let Some(entity) = body {
            maintain(indexes, &entry.path, false, Some(&entity));
            indexed += 1;
        }
    }
    Ok(indexed)
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::index::QueryIndexes;
    use entity_entity::Entity;
    use entity_store::{LocationEntry, LocationIndex};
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

    /// ENTITY-CORE-PROTOCOL §3.9 — the composition that ships MUST reach the
    /// backend's atomic CAS trio, never the trait's non-atomic `get`+`set`
    /// default.
    ///
    /// Re-taken for step 5 (d2): the row drove `IndexingLocationIndex`, the
    /// decorator that sat between the base index and the pipeline and once
    /// inherited the defaults (measured on a live peer: two concurrent
    /// root-tracker updates both "won" a CAS against the same expected root,
    /// one write dropped from the tracked trie permanently). The decorator is
    /// deleted; the pipeline with the query indexer registered is the
    /// composition now, so the row drives the pipeline's awaited CAS writes
    /// over the spy and asserts the base saw the CAS entry points.
    ///
    /// Note the value assertions stay GREEN for a path that synthesized CAS
    /// from `get` + `set`, which is the whole point: single-threaded, the
    /// broken path returns the right answer. Only the spy's counts see it.
    #[tokio::test]
    async fn cas_is_forwarded_to_the_backend_not_synthesized_from_get_and_set() {
        let content_store = Arc::new(MemoryContentStore::new());
        let spy = Arc::new(CasSpy::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = Arc::new(NotifyingLocationIndex::new(
            spy.clone() as Arc<dyn LocationIndex>,
            Arc::new(|_| {}),
        ));
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            content_store.clone(),
            indexes.clone(),
            PEER,
        )));

        let h1 = content_store.put(make_entity("app/user", "alice")).unwrap();
        let h2 = content_store.put(make_entity("app/user", "bob")).unwrap();
        let p = at("p/x");
        let ctx = ExecutionContext::default;

        // create → swap → remove, the full trio.
        pipeline
            .compare_and_create_async(&p, h1, ctx())
            .await
            .expect("create");
        pipeline
            .compare_and_swap_async(&p, h1, h2, ctx())
            .await
            .expect("swap");
        assert_eq!(pipeline.get(&p), Some(h2));
        pipeline
            .compare_and_remove_async(&p, h2, ctx())
            .await
            .expect("remove");
        assert_eq!(pipeline.get(&p), None);

        assert_eq!(
            spy.cas_calls(),
            3,
            "the pipeline did not forward the CAS trio — the backend's atomic \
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

    /// The synchronous write on the pipeline indexes too: it is the awaited
    /// write polled once (step 5 (d2)), so over a ready store the indexer runs.
    #[test]
    fn the_synchronous_write_on_the_pipeline_indexes() {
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
        pipeline.set(&p, h);
        assert_eq!(type_paths(&indexes, "app/user"), vec![p.clone()]);
        pipeline.remove(&p);
        assert!(type_paths(&indexes, "*").is_empty());
    }

    // -----------------------------------------------------------------------
    // G-20c-2: derived state commits with the binding, and survives a reload
    // -----------------------------------------------------------------------

    /// ⛔ **F-1's shape in memory (F-2's second half): a refused commit leaves
    /// no index rows for the binding it refused.** The scope reads its own row
    /// back before the commit; once the commit is refused nobody does.
    ///
    /// **Mutation:** in `QueryIndexes::write`, apply at once whatever the scope
    /// (`let Some(id) = scope::current()` → `let Some(id) = None::<ScopeId>`).
    /// The refused binding's row stays and this goes red.
    #[tokio::test]
    async fn a_refused_commit_leaves_no_index_rows_for_the_binding_it_refused() {
        let store = entity_store::testing::RefusesCommit::new();
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            indexes.clone(),
            PEER,
        )));
        let p = at("refused");
        let ((), committed) = entity_store::scope::run(async {
            let h = store.put(make_entity("app/user", "never kept")).unwrap();
            pipeline.set_async(&p, h, ExecutionContext::default()).await;
            assert_eq!(
                type_paths(&indexes, "app/user"),
                vec![p.clone()],
                "the scope does not read its own index write back"
            );
        })
        .await;
        assert!(committed.is_err(), "control: the commit was refused");
        assert!(
            type_paths(&indexes, "*").is_empty(),
            "a refused commit left query rows for a binding that never landed"
        );

        // Control: the same write over a store that keeps it is indexed.
        let kept = Arc::new(MemoryContentStore::new());
        let indexes = Arc::new(QueryIndexes::new());
        let pipeline = dispatcher();
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            kept.clone(),
            indexes.clone(),
            PEER,
        )));
        let ((), committed) = entity_store::scope::run(async {
            let h = kept.put(make_entity("app/user", "kept")).unwrap();
            pipeline.set_async(&p, h, ExecutionContext::default()).await;
        })
        .await;
        committed.unwrap();
        assert_eq!(type_paths(&indexes, "app/user"), vec![p.clone()]);
    }

    /// ⛔ **F-2: a fresh index over bindings that persisted answers what the
    /// old one did** — the reload, at the crate's level: the bindings and
    /// bodies outlive the index, a new `QueryIndexes` starts empty, and
    /// [`rebuild`] makes it current. A body not held adds nothing, as on the
    /// write road. The peer-level row (`core/peer`) drives the build.
    #[tokio::test]
    async fn a_rebuilt_index_answers_what_the_index_answered_before_the_reload() {
        let store = Arc::new(MemoryContentStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let before = Arc::new(QueryIndexes::new());
        let pipeline = Arc::new(NotifyingLocationIndex::new(
            li.clone() as Arc<dyn LocationIndex>,
            Arc::new(|_| {}),
        ));
        pipeline.register_hook(Arc::new(QueryIndexHook::new(
            store.clone(),
            before.clone(),
            PEER,
        )));
        let target = store.put(make_entity("app/doc", "target")).unwrap();
        let referrer = Entity::new(
            "app/ref",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "to" => entity_ecf::Value::Bytes(target.to_bytes().to_vec())
            }),
        )
        .unwrap();
        let r = store.put(referrer).unwrap();
        for (path, h) in [(at("doc"), target), (at("ref"), r)] {
            pipeline
                .set_async(&path, h, ExecutionContext::default())
                .await;
        }
        // A binding whose body is not held here.
        li.set(&at("elsewhere"), Hash::compute("app/doc", b"not held"));

        let reloaded = QueryIndexes::new();
        assert!(
            reloaded.query_type_index("*").is_empty(),
            "control: an index that does not persist starts empty"
        );
        assert!(!reloaded.is_persistent());
        let indexed = rebuild(&reloaded, li.as_ref(), store.as_ref())
            .await
            .unwrap();
        assert_eq!(indexed, 2);
        for filter in ["*", "app/doc", "app/*"] {
            assert_eq!(
                type_paths(&reloaded, filter),
                type_paths(&before, filter),
                "after the reload, {filter:?} answers differently"
            );
        }
        assert_eq!(
            reloaded.query_reverse_index(&target),
            before.query_reverse_index(&target)
        );
        assert_eq!(reloaded.query_reverse_index(&target).len(), 1);
    }

    /// ⛔ **A rebuild that cannot READ a body is `Err`, never an index over
    /// the part it read** — which would answer the unread entity as absent.
    ///
    /// **Mutation:** in `rebuild`, skip a body that fails (`.ok().flatten()`
    /// for the `?`). It answers `Ok` with one row and this goes red.
    #[tokio::test]
    async fn a_rebuild_that_cannot_read_a_body_is_err_not_a_shorter_index() {
        let store = ColdBodiesStore::new();
        let li = MemoryLocationIndex::new();
        let fine = store.put(make_entity("app/user", "alice")).unwrap();
        let broken = store.put(make_entity("app/user", "bob")).unwrap();
        li.set(&at("a"), fine);
        li.set(&at("b"), broken);
        let indexes = QueryIndexes::new();
        assert_eq!(rebuild(&indexes, &li, &store).await.unwrap(), 2, "control");

        store.make_unreadable(broken);
        let rebuilt = rebuild(&indexes, &li, &store).await;
        assert!(
            rebuilt.is_err(),
            "a rebuild over an unreadable body answered {rebuilt:?}"
        );
    }

    /// A store with a read cache, as the browser stores' shared core has:
    /// `load` keeps what it read (`retained`), `load_uncached` keeps nothing
    /// and is counted.
    struct CachingStore {
        inner: MemoryContentStore,
        retained: std::sync::Mutex<Vec<Hash>>,
        uncached_reads: std::sync::atomic::AtomicUsize,
    }

    impl ContentStore for CachingStore {
        fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
            self.inner.put(entity)
        }
        fn has(&self, hash: &Hash) -> bool {
            self.inner.has(hash)
        }
        fn header(&self, hash: &Hash) -> Option<entity_store::Header> {
            self.inner.header(hash)
        }
        fn load<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
            self.retained.lock().unwrap().push(*hash);
            self.inner.load(hash)
        }
        fn load_uncached<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
            self.uncached_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.load(hash)
        }
        fn remove(&self, hash: &Hash) -> bool {
            self.inner.remove(hash)
        }
        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    /// ⛔ **K-69: the boot rebuild keeps none of the bodies it reads.** It
    /// reads every bound body once, at every boot; through the caching `load`
    /// a reload left every body under the cache's bound resident (browser-rust
    /// measured a ~3.5 MB file, 6 157 → 3 534 761 bytes). It reads through
    /// `load_uncached`, one read per binding whose body is held, and the
    /// index it builds answers what the write road's did.
    ///
    /// **Mutation:** `load_uncached` → `load` in `rebuild`: red at "kept".
    #[tokio::test]
    async fn the_rebuild_reads_each_body_once_and_keeps_none_of_them() {
        let store = CachingStore {
            inner: MemoryContentStore::new(),
            retained: Default::default(),
            uncached_reads: Default::default(),
        };
        let li = MemoryLocationIndex::new();
        let file = store
            .put(Entity::new("app/file", vec![0x5a; 1 << 20]).unwrap())
            .unwrap();
        let note = store
            .put(make_entity("app/note", "about the file"))
            .unwrap();
        li.set(&at("file"), file);
        li.set(&at("note"), note);
        li.set(&at("elsewhere"), Hash::compute("app/doc", b"not held"));

        let indexes = QueryIndexes::new();
        assert_eq!(rebuild(&indexes, &li, &store).await.unwrap(), 2);
        assert_eq!(
            *store.retained.lock().unwrap(),
            Vec::<Hash>::new(),
            "the rebuild kept what it read"
        );
        assert_eq!(
            store
                .uncached_reads
                .load(std::sync::atomic::Ordering::Relaxed),
            3,
            "one read per binding, the unheld one included, and no more"
        );
        assert_eq!(type_paths(&indexes, "app/file"), vec![at("file")]);
        assert_eq!(type_paths(&indexes, "*").len(), 2);
    }
}

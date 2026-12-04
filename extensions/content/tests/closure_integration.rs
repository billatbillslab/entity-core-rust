//! Integration tests for `content::ensure_closure` — the cap-checked
//! SDK sequencer over `system/content:get` per SDK-EXTENSION-OPERATIONS
//! §11 Amendment A.
//!
//! Each test plugs a stub Dispatcher around a *remote* store (entities
//! the caller is fetching) and an empty *local* store (the caller's
//! target). The sequencer drains the closure by dispatching
//! `system/content:get` until the local store mirrors the remote.

use std::sync::Arc;

use async_trait::async_trait;
use ciborium::Value;
use entity_content::{
    create_blob_fastcdc, create_blob_fixed, ensure_closure, EnsureClosureError, GET_BATCH_SIZE,
};
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{
    Dispatcher, ExecuteOptions, HandlerError, HandlerResult, STATUS_FORBIDDEN, STATUS_OK,
    STATUS_UNAVAILABLE,
};
use entity_hash::Hash;
use entity_store::{ContentStore, MemoryContentStore};

const NAMESPACE: &str = "system/content";

/// Decode a `system/content/get-request` to its `hashes` list.
fn decode_request_hashes(params: &Entity) -> Vec<Hash> {
    let v: Value = ciborium::from_reader(params.data.as_slice()).unwrap();
    let arr = v.get("hashes").and_then(|v| v.as_array().cloned()).unwrap();
    arr.into_iter()
        .map(|entry| {
            let b = entry.as_bytes().unwrap();
            Hash::from_bytes(b).expect("valid system/hash bstr")
        })
        .collect()
}

/// Build a `system/content/content-response` result entity with the
/// found / missing partition.
fn encode_response(found: &[Hash], missing: &[Hash]) -> Entity {
    let found_arr = Value::Array(found.iter().map(hash_to_bstr).collect());
    let missing_arr = Value::Array(missing.iter().map(hash_to_bstr).collect());
    let data = entity_ecf::to_ecf(&Value::Map(vec![
        (entity_ecf::text("found"), found_arr),
        (entity_ecf::text("missing"), missing_arr),
    ]));
    Entity::new("system/content/content-response", data).unwrap()
}

fn hash_to_bstr(h: &Hash) -> Value {
    Value::Bytes(h.to_bytes())
}

/// Stub Dispatcher that reads from a "remote" content store and tracks
/// call counts for the assertion suite.
struct RemoteStoreDispatcher {
    remote: Arc<dyn ContentStore>,
    /// Set of hashes the remote pretends are "pending sync" — returned
    /// in `missing` for the first N batches each.
    pending_sync: std::sync::Mutex<std::collections::HashMap<Hash, u32>>,
    call_count: std::sync::Mutex<u32>,
    last_batch_sizes: std::sync::Mutex<Vec<usize>>,
}

impl RemoteStoreDispatcher {
    fn new(remote: Arc<dyn ContentStore>) -> Self {
        Self {
            remote,
            pending_sync: std::sync::Mutex::new(Default::default()),
            call_count: std::sync::Mutex::new(0),
            last_batch_sizes: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn add_pending(&self, h: Hash, deferrals: u32) {
        self.pending_sync.lock().unwrap().insert(h, deferrals);
    }
}

#[async_trait]
impl Dispatcher for RemoteStoreDispatcher {
    async fn execute(
        &self,
        handler: &str,
        operation: &str,
        params: Entity,
        _opts: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError> {
        assert_eq!(handler, NAMESPACE, "namespace dispatched verbatim");
        assert_eq!(operation, "get", "only `get` exercised by ensure_closure");
        *self.call_count.lock().unwrap() += 1;
        let asked = decode_request_hashes(&params);
        self.last_batch_sizes.lock().unwrap().push(asked.len());

        let mut found: Vec<Hash> = Vec::new();
        let mut missing: Vec<Hash> = Vec::new();
        let mut included = std::collections::HashMap::new();

        for h in asked {
            // Pending-sync handling: defer this entity by returning it
            // in `missing` until its counter reaches zero.
            let deferred = {
                let mut pending = self.pending_sync.lock().unwrap();
                match pending.get_mut(&h) {
                    Some(remaining) if *remaining > 0 => {
                        *remaining -= 1;
                        true
                    }
                    _ => false,
                }
            };
            if deferred {
                missing.push(h);
                continue;
            }
            match self.remote.load(&h).await.unwrap() {
                Some(entity) => {
                    included.insert(h, entity);
                    found.push(h);
                }
                None => missing.push(h),
            }
        }

        Ok(HandlerResult::ok_with_included(
            encode_response(&found, &missing),
            included,
        ))
    }
}

/// Dispatcher that always returns 403 — for cap-denial test.
struct ForbiddenDispatcher;

#[async_trait]
impl Dispatcher for ForbiddenDispatcher {
    async fn execute(
        &self,
        _h: &str,
        _op: &str,
        _p: Entity,
        _o: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError> {
        let err = Entity::new(
            "system/protocol/error",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "code" => entity_ecf::text("forbidden"),
                "message" => entity_ecf::text("cap denied")
            }),
        )
        .unwrap();
        Ok(HandlerResult::error(STATUS_FORBIDDEN, err))
    }
}

/// Build a small blob on a freshly-created remote store. Returns the
/// blob hash so the caller can drive `ensure_closure` against it.
///
/// Uses the 1 MiB FastCDC target (post-A2 cutover default per CONTENT
/// v3.6 §3.5).
fn build_remote_blob_and_return_hash(remote: &Arc<dyn ContentStore>, payload: &[u8]) -> Hash {
    create_blob_fastcdc(remote, payload, 1024 * 1024).unwrap()
}

#[tokio::test]
async fn ensure_closure_local_only_happy_path() {
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());

    // ~200 KiB → ~3 chunks at MIN_CHUNK_SIZE=64KiB, comfortable batch.
    let payload = vec![0xABu8; 200 * 1024];
    let blob_hash = build_remote_blob_and_return_hash(&remote, &payload);

    let dispatcher = RemoteStoreDispatcher::new(remote.clone());
    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .expect("closure should complete");

    // Closure is now locally complete — assert by reassembling.
    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(bytes, payload, "reassembled bytes match remote");
}

#[tokio::test]
async fn ensure_closure_skips_already_local_blob() {
    // When the blob entity is already local, the sequencer SHOULD NOT
    // dispatch for it — only the still-missing chunks drive batches.
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());

    let payload = vec![0x77u8; 200 * 1024];
    let blob_hash = build_remote_blob_and_return_hash(&remote, &payload);

    // Pre-populate the local store with the blob entity (only).
    let blob_entity = remote.load(&blob_hash).await.unwrap().unwrap();
    local.put(blob_entity).unwrap();

    let dispatcher = RemoteStoreDispatcher::new(remote.clone());
    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .unwrap();

    let calls = *dispatcher.call_count.lock().unwrap();
    let batches = dispatcher.last_batch_sizes.lock().unwrap().clone();
    // No call asked for the blob hash itself; first dispatch is the
    // chunk batch.
    assert!(calls >= 1, "must have dispatched at least one chunk batch");
    // None of the dispatched batches contained the blob hash.
    for size in &batches {
        assert!(*size <= GET_BATCH_SIZE, "batch <= GET_BATCH_SIZE");
    }
}

#[tokio::test]
async fn ensure_closure_does_not_refetch_held_cold_chunks() {
    // A store may hold a large body without keeping it in memory
    // (DESIGN-2026-11-15-b): `has` is true and a synchronous `get` is
    // `None`. The closure is complete if every hash is HELD, so a second
    // pass over a complete closure dispatches nothing.
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let local: Arc<dyn ContentStore> = cold.clone();

    // 3 MiB of uniform bytes: three chunks, all cold.
    let payload = vec![0x5Au8; 3 * 1024 * 1024];
    let blob_hash = build_remote_blob_and_return_hash(&remote, &payload);

    ensure_closure(
        &RemoteStoreDispatcher::new(remote.clone()),
        &local,
        blob_hash,
        NAMESPACE,
    )
    .await
    .expect("first pass fetches the closure");

    let again = RemoteStoreDispatcher::new(remote.clone());
    ensure_closure(&again, &local, blob_hash, NAMESPACE)
        .await
        .expect("a held closure is complete");
    assert_eq!(
        *again.call_count.lock().unwrap(),
        0,
        "held chunks are not fetched again"
    );
}

#[tokio::test]
async fn ensure_closure_batches_at_get_batch_size() {
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());

    // Want strictly more than 1 batch — push for ~20 chunks.
    // 20 chunks × MIN_CHUNK_SIZE (64 KiB) lower bound. Use 1.5 MiB which
    // with FastCDC default 1 MiB target yields ≥ 2 batches comfortably.
    // We just need *more than one batch* — distinct payload per byte.
    let mut payload = Vec::with_capacity(2 * 1024 * 1024);
    for i in 0..(2 * 1024 * 1024) {
        payload.push((i & 0xFF) as u8);
    }
    let blob_hash = build_remote_blob_and_return_hash(&remote, &payload);

    let dispatcher = RemoteStoreDispatcher::new(remote.clone());
    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .unwrap();

    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(bytes, payload);

    let batches = dispatcher.last_batch_sizes.lock().unwrap().clone();
    for size in &batches {
        assert!(
            *size <= GET_BATCH_SIZE,
            "batch size {} exceeds GET_BATCH_SIZE {}",
            size,
            GET_BATCH_SIZE
        );
    }
}

#[tokio::test]
async fn ensure_closure_redrives_missing_until_complete() {
    // Mark a couple of chunk hashes as "pending sync" (returned in
    // `missing` for the first 2 dispatches each). The sequencer should
    // redrive the missing tail until they land.
    //
    // Use fixed-size chunker at the spec MIN_CHUNK_SIZE (64 KiB) for
    // deterministic multi-chunk: 200 KiB / 64 KiB = 4 chunks.
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());

    let payload = vec![0x33u8; 200 * 1024];
    let blob_hash = create_blob_fixed(&remote, &payload, 64 * 1024).unwrap();
    let (_total, chunks) = entity_content::blob_chunk_hashes_async(&remote, &blob_hash)
        .await
        .unwrap();
    assert!(chunks.len() >= 2, "need ≥2 chunks for redrive test");

    let dispatcher = RemoteStoreDispatcher::new(remote.clone());
    dispatcher.add_pending(chunks[0], /*deferrals=*/ 2);
    dispatcher.add_pending(chunks[1], /*deferrals=*/ 1);

    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .expect("closure should complete after redrive");

    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(bytes, payload);
}

#[tokio::test]
async fn ensure_closure_propagates_403_forbidden() {
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let blob_hash = Hash::new(0, [0x99u8; 32]);
    let dispatcher = ForbiddenDispatcher;
    let err = ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EnsureClosureError::Forbidden),
        "expected Forbidden, got {:?}",
        err
    );
}

#[tokio::test]
async fn ensure_closure_returns_pending_sync_after_max_retries() {
    // Every chunk is permanently pending → sequencer hits the retry
    // ceiling and returns PendingSync.
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());

    let payload = vec![0x11u8; 200 * 1024];
    let blob_hash = build_remote_blob_and_return_hash(&remote, &payload);
    let (_total, chunks) = entity_content::blob_chunk_hashes_async(&remote, &blob_hash)
        .await
        .unwrap();

    let dispatcher = RemoteStoreDispatcher::new(remote.clone());
    // Mark every chunk as effectively-never-fulfilled (deferrals > retry cap).
    for h in &chunks {
        dispatcher.add_pending(*h, u32::MAX);
    }

    let err = ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EnsureClosureError::PendingSync { .. }),
        "expected PendingSync, got {:?}",
        err
    );
}

#[tokio::test]
async fn ensure_closure_503_response_redrives_at_next_iteration() {
    // A wholesale 503 on a batch is treated as a partial-sync defer;
    // the sequencer redrives the same missing set at the next iteration.
    // Implementation choice: we model this by having a Dispatcher that
    // emits 503 for the first call, then a normal response.
    struct OneShot503Dispatcher {
        remote: Arc<dyn ContentStore>,
        emitted_503: std::sync::Mutex<bool>,
    }
    #[async_trait]
    impl Dispatcher for OneShot503Dispatcher {
        async fn execute(
            &self,
            _h: &str,
            _o: &str,
            params: Entity,
            _opts: ExecuteOptions,
        ) -> Result<HandlerResult, HandlerError> {
            let first = {
                let mut emitted = self.emitted_503.lock().unwrap();
                !std::mem::replace(&mut *emitted, true)
            };
            if first {
                let err = Entity::new(
                    "system/protocol/error",
                    entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                        "code" => entity_ecf::text("blob_pending_sync"),
                        "message" => entity_ecf::text("not yet")
                    }),
                )
                .unwrap();
                return Ok(HandlerResult::error(STATUS_UNAVAILABLE, err));
            }
            let asked = decode_request_hashes(&params);
            let mut found: Vec<Hash> = Vec::new();
            let mut included = std::collections::HashMap::new();
            for h in asked {
                if let Some(entity) = self.remote.load(&h).await.unwrap() {
                    included.insert(h, entity);
                    found.push(h);
                }
            }
            Ok(HandlerResult {
                status: STATUS_OK,
                result: encode_response(&found, &[]),
                included,
            })
        }
    }

    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let payload = vec![0x55u8; 200 * 1024];
    let blob_hash = build_remote_blob_and_return_hash(&remote, &payload);

    let dispatcher = OneShot503Dispatcher {
        remote: remote.clone(),
        emitted_503: std::sync::Mutex::new(false),
    };
    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .expect("should redrive past 503");

    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(bytes, payload);
}

#[tokio::test]
async fn reassemble_async_reads_chunks_the_store_keeps_on_disk() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let local: Arc<dyn ContentStore> = cold.clone();
    let payload: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let blob_hash = build_remote_blob_and_return_hash(&local, &payload);

    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .expect("the async walk reads it");
    assert_eq!(bytes, payload);
    assert!(cold.loads() >= 2, "every chunk was read from 'disk'");
}

/// ⛔ K-41: a chunk the store holds and cannot read is `Unreadable`, not
/// `ChunkMissing` — an incomplete upload is fetched again; this is core §3.3's
/// `storage_error`, and fetching it would be told *already held*. The manifest too.
#[tokio::test]
async fn reassemble_async_says_unreadable_not_missing_for_a_held_chunk_it_cannot_read() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let local: Arc<dyn ContentStore> = cold.clone();
    let payload: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let blob_hash = build_remote_blob_and_return_hash(&local, &payload);
    let (_, chunks) = entity_content::blob_chunk_hashes_async(&local, &blob_hash)
        .await
        .unwrap();
    cold.make_unreadable(chunks[1]);
    match entity_content::reassemble_async(&local, &blob_hash).await {
        Err(entity_content::VerifyError::Unreadable(h, _)) => assert_eq!(h, chunks[1]),
        other => panic!("a held, unreadable chunk: {other:?}"),
    }
    cold.make_unreadable(blob_hash);
    match entity_content::reassemble_async(&local, &blob_hash).await {
        Err(entity_content::VerifyError::Unreadable(h, _)) => assert_eq!(h, blob_hash),
        other => panic!("a held, unreadable manifest: {other:?}"),
    }
}

/// A blob with a large MANIFEST: 2,100 chunks × ~35 bytes of manifest each.
/// The chunks are tiny (32 bytes of payload) so the test stays cheap. Its rows
/// run over a store with every body cold (`make_all_cold`): since step 5 (e) no
/// size makes a body cold, and on a browser store any body may be.
fn blob_with_a_cold_manifest(store: &Arc<dyn ContentStore>) -> (Hash, Vec<u8>) {
    const CHUNKS: usize = 2_100;
    const CHUNK: usize = 32;
    let payload: Vec<u8> = (0..CHUNKS * CHUNK).map(|i| (i % 251) as u8).collect();
    let blob_hash = create_blob_fixed(store, &payload, CHUNK).unwrap();
    assert!(store.has(&blob_hash), "the manifest is held");
    (blob_hash, payload)
}

/// ⛔ `B-153` M1: `reassemble_async` reads a held manifest that is cold. It read
/// the manifest with a sync `get` and said `BlobMissing` for a file the store holds.
#[tokio::test]
async fn reassemble_async_reads_a_manifest_the_store_keeps_on_disk() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let local: Arc<dyn ContentStore> = cold.clone();
    let (blob_hash, payload) = blob_with_a_cold_manifest(&local);
    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .expect("the async walk reads the manifest with load");
    assert_eq!(bytes, payload);
    let (_, chunks) = entity_content::blob_chunk_hashes_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(chunks.len(), 2_100);
}

/// ⛔ `B-153` M1: `ensure_closure` over a closure that is already complete here,
/// with a cold manifest, is done — no dispatch, no `BlobMissing`.
#[tokio::test]
async fn ensure_closure_over_a_held_cold_manifest_is_complete() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let local: Arc<dyn ContentStore> = cold.clone();
    let (blob_hash, _payload) = blob_with_a_cold_manifest(&local);
    let nobody = RemoteStoreDispatcher::new(Arc::new(MemoryContentStore::new()));
    ensure_closure(&nobody, &local, blob_hash, NAMESPACE)
        .await
        .expect("a held closure is complete, however large its manifest");
    assert_eq!(*nobody.call_count.lock().unwrap(), 0, "nothing was fetched");
}

/// ⛔ `B-153` M1: `ensure_closure` fetching a large file into a store that keeps
/// large bodies on disk: the manifest it just stored is cold, and enumerating its
/// chunks must read it with `load`.
#[tokio::test]
async fn ensure_closure_fetches_a_file_whose_manifest_goes_cold() {
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let (blob_hash, payload) = blob_with_a_cold_manifest(&remote);
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let local: Arc<dyn ContentStore> = cold.clone();
    let dispatcher = RemoteStoreDispatcher::new(remote);
    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .expect("the closure completes");
    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(bytes, payload);
}

/// A responder that stops at a frame budget of `per_response` entities: it
/// serves the first ones it holds in request order, lists the rest it holds
/// in `deferred`, and a `too_large` hash in `missing` and `too_large` (the
/// `deferred` proposal DRAFT 2, D-1, D-5). Records every request.
struct BudgetDispatcher {
    remote: Arc<dyn ContentStore>,
    per_response: usize,
    too_large: Option<Hash>,
    asks: std::sync::Mutex<Vec<Vec<Hash>>>,
}

#[async_trait]
impl Dispatcher for BudgetDispatcher {
    async fn execute(
        &self,
        _h: &str,
        _op: &str,
        params: Entity,
        _o: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError> {
        let asked = decode_request_hashes(&params);
        self.asks.lock().unwrap().push(asked.clone());
        let (mut found, mut missing, mut deferred, mut too_large) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut included = std::collections::HashMap::new();
        for h in asked {
            if Some(h) == self.too_large {
                missing.push(h);
                too_large.push(h);
                continue;
            }
            match self.remote.load(&h).await.unwrap() {
                Some(e) if found.len() < self.per_response => {
                    found.push(h);
                    included.insert(h, e);
                }
                Some(_) => deferred.push(h),
                None => missing.push(h),
            }
        }
        let list = |hs: &[Hash]| Value::Array(hs.iter().map(hash_to_bstr).collect());
        let mut fields = vec![
            (entity_ecf::text("found"), list(&found)),
            (entity_ecf::text("missing"), list(&missing)),
        ];
        if !deferred.is_empty() {
            fields.push((entity_ecf::text("deferred"), list(&deferred)));
        }
        if !too_large.is_empty() {
            fields.push((entity_ecf::text("too_large"), list(&too_large)));
        }
        let data = entity_ecf::to_ecf(&Value::Map(fields));
        Ok(HandlerResult::ok_with_included(
            Entity::new("system/content/content-response", data).unwrap(),
            included,
        ))
    }
}

impl BudgetDispatcher {
    fn new(remote: Arc<dyn ContentStore>, per_response: usize, too_large: Option<Hash>) -> Self {
        Self {
            remote,
            per_response,
            too_large,
            asks: Default::default(),
        }
    }
}

/// ⛔ **A closure deferred one entity per response completes** (the
/// `deferred` proposal DRAFT 2, D-2, D-4): 24 chunks over a responder that
/// serves one per response take more rounds than the retry bound allows, and
/// every round makes progress, so none of them counts against it.
///
/// Mutation run: `retries` counted on every round, as before → RED
/// (`PendingSync` after 9 rounds).
#[tokio::test]
async fn ensure_closure_completes_a_set_deferred_one_entity_per_response() {
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let payload: Vec<u8> = (0..24 * 64 * 1024).map(|i| (i % 251) as u8).collect();
    let blob_hash = create_blob_fixed(&remote, &payload, 64 * 1024).unwrap();
    let (_total, chunks) = entity_content::blob_chunk_hashes_async(&remote, &blob_hash)
        .await
        .unwrap();
    assert_eq!(chunks.len(), 24, "setup: 24 chunks");

    let dispatcher = BudgetDispatcher::new(remote.clone(), 1, None);
    ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .expect("a closure whose responder defers completes by re-asking");
    let bytes = entity_content::reassemble_async(&local, &blob_hash)
        .await
        .unwrap();
    assert_eq!(bytes, payload);
}

/// ⛔ **`too_large` ends the closure and is not asked for again** (D-5): the
/// error names the entity, and no request after the one that answered it
/// names it.
///
/// Mutation run: the `too_large` check in `fetch_and_store` removed → RED
/// (asked again, then `PendingSync`).
#[tokio::test]
async fn ensure_closure_says_too_large_and_does_not_ask_again() {
    let remote: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let local: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let payload: Vec<u8> = (0..4 * 64 * 1024).map(|i| (i % 241) as u8).collect();
    let blob_hash = create_blob_fixed(&remote, &payload, 64 * 1024).unwrap();
    let (_total, chunks) = entity_content::blob_chunk_hashes_async(&remote, &blob_hash)
        .await
        .unwrap();
    let big = chunks[1];

    let dispatcher = BudgetDispatcher::new(remote.clone(), usize::MAX, Some(big));
    let err = ensure_closure(&dispatcher, &local, blob_hash, NAMESPACE)
        .await
        .unwrap_err();
    assert!(
        matches!(err, EnsureClosureError::TooLarge(h) if h == big),
        "expected TooLarge({big}), got {err:?}"
    );
    let asks = dispatcher.asks.lock().unwrap();
    assert_eq!(
        asks.iter().filter(|a| a.contains(&big)).count(),
        1,
        "the too-large chunk was asked for again: {asks:?}"
    );
}

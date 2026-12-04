//! Integration tests for `SystemContentHandler` — exercise `get` +
//! `ingest` end-to-end against an in-memory content store and assert the
//! v3.5 `path_required` tightening.

use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_content::SystemContentHandler;
use entity_ecf::{cbor_map, text, ValueExt};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult, STATUS_BAD_REQUEST, STATUS_OK};
use entity_hash::Hash;
use entity_store::{ContentStore, MemoryContentStore};

/// A real peer id: the write pipeline the `get` rows bind through refuses a
/// path whose first segment is not one (§5.4).
fn peer() -> &'static str {
    static PEER: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| entity_crypto::Keypair::generate().peer_id().to_string());
    PEER.as_str()
}

/// ⛔ **`get` serves only what the namespace BINDS** (core `-L` L3: holding is
/// never admission; A-67 DRAFT 3's CONTENT §6.2 row). The `get` rows below
/// were written when `get` served any held hash and seeded the store alone;
/// they are re-taken to seed as `ingest` does — the entity stored AND bound at
/// `{namespace}/{hex(H)}` — so they still measure what they were written for
/// (the partition, the frame budget, the cold body) on content the namespace
/// actually contains. The unbound case is its own row
/// (`a_caller_names_a_hash.rs`).
fn bound_index() -> Arc<entity_store::NotifyingLocationIndex> {
    Arc::new(entity_store::NotifyingLocationIndex::new(
        Arc::new(entity_store::MemoryLocationIndex::new()),
        Arc::new(|_| {}),
    ))
}

/// Bind `h` at the namespace leaf `/{peer}/system/content/{hex(H)}`, the
/// §6.4.2 binding `ingest` writes.
fn bind(index: &entity_store::NotifyingLocationIndex, h: &Hash) {
    use entity_store::WritePipeline;
    let hex: String = h.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let leaf = format!("/{}/system/content/{hex}", peer());
    let cascade = block_on(index.set_async(&leaf, *h, entity_store::EmitContext::default()));
    assert!(cascade.binding_committed, "fixture: the binding landed");
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn make_handler() -> (SystemContentHandler, Arc<dyn ContentStore>) {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    (SystemContentHandler::new(peer(), store.clone()), store)
}

fn hash_record(h: &Hash) -> Value {
    // `system/hash` is a 33-byte CBOR bstr (algorithm || digest) per
    // ENTITY-NATIVE-TYPE-SYSTEM §4.5.
    Value::Bytes(h.to_bytes())
}

fn run(
    handler: &SystemContentHandler,
    op: &str,
    params: Entity,
    with_resource: bool,
) -> HandlerResult {
    let mut builder = HandlerContext::builder(params.clone(), params)
        .pattern(format!("/{}/system/content", peer()))
        .operation(op)
        .request_id("test");
    if with_resource {
        builder = builder.resource_target(ResourceTarget {
            targets: vec!["system/content".to_string()],
            exclude: vec![],
        });
    }
    let ctx = builder.build();
    block_on(handler.handle(&ctx)).expect("handler did not error")
}

fn assert_error_kind(res: &HandlerResult, expected_status: u32, expected_code: &str) {
    assert_eq!(res.status, expected_status, "status mismatch");
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let got = v.get("code").and_then(|v| v.as_text()).unwrap_or("");
    assert_eq!(got, expected_code, "error code mismatch");
}

// --- get -------------------------------------------------------------

#[test]
fn get_without_resource_returns_path_required() {
    let (handler, _store) = make_handler();
    let params = Entity::new(
        "system/content/get-request",
        entity_ecf::to_ecf(&cbor_map! {
            "hashes" => Value::Array(vec![])
        }),
    )
    .unwrap();
    let res = run(&handler, "get", params, /*with_resource=*/ false);
    assert_error_kind(&res, STATUS_BAD_REQUEST, "path_required");
}

#[test]
fn get_returns_found_and_missing_partition() {
    let (handler, store) = make_handler();
    let index = bound_index();
    let handler = handler.with_pipeline(index.clone());
    // Stage one entity as `ingest` does (stored and bound); ask for that plus
    // one we never put.
    let stored = Entity::new(
        "system/peer",
        entity_ecf::to_ecf(&cbor_map! { "peer_id" => text("p") }),
    )
    .unwrap();
    let stored_hash = store.put(stored.clone()).unwrap();
    bind(&index, &stored_hash);
    let missing_hash = Hash::new(0, [0xABu8; 32]);

    let params = Entity::new(
        "system/content/get-request",
        entity_ecf::to_ecf(&cbor_map! {
            "hashes" => Value::Array(vec![
                hash_record(&stored_hash),
                hash_record(&missing_hash),
            ])
        }),
    )
    .unwrap();
    let res = run(&handler, "get", params, /*with_resource=*/ true);
    assert_eq!(res.status, STATUS_OK);

    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let found = v.get("found").and_then(|v| v.as_array().cloned()).unwrap();
    let missing = v
        .get("missing")
        .and_then(|v| v.as_array().cloned())
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(missing.len(), 1);

    // The stored entity was included in the response envelope.
    assert!(
        res.included.contains_key(&stored_hash),
        "found entity should ride in included"
    );
    assert!(
        !res.included.contains_key(&missing_hash),
        "missing entity should NOT ride in included"
    );
}

// --- ingest ----------------------------------------------------------

#[test]
fn ingest_without_resource_returns_path_required() {
    let (handler, _store) = make_handler();
    let params = Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&cbor_map! {
            "entity" => cbor_map! {
                "type" => text("system/peer"),
                "data" => cbor_map! { "peer_id" => text("p") }
            }
        }),
    )
    .unwrap();
    let res = run(&handler, "ingest", params, /*with_resource=*/ false);
    assert_error_kind(&res, STATUS_BAD_REQUEST, "path_required");
}

/// `invalid_entity` was our own spelling, defined in no spec code set (zero
/// occurrences in either spec corpus). ENTITY-CORE-PROTOCOL §3.3 (0.8.2.9)
/// pins the consequence: an undefined spelling falls back to the status
/// default, and the absence of an error table for the operation — which is
/// what EXTENSION-CONTENT has for `ingest`, its one named 400 being
/// `path_required` — is not an unfilled slot.
///
/// This is the same token and the same ruling as the tree `put` decode row;
/// the sweep is the token, not the handler that happened to be measured.
/// Mutation verified: restoring `bad_request("invalid_entity", …)` reddens
/// this row and nothing else in the suite.
#[test]
fn ingest_rejects_an_undecodable_entity_with_the_defined_400_default() {
    let (handler, store) = make_handler();
    let params = Entity::new(
        "system/content/ingest-request",
        // `entity` present but not a map — fails `decode_core_entity`, which
        // is a structurally-invalid submission and nothing more specific.
        entity_ecf::to_ecf(&cbor_map! { "entity" => text("not a map") }),
    )
    .unwrap();
    let res = run(&handler, "ingest", params, /*with_resource=*/ true);
    assert_error_kind(&res, STATUS_BAD_REQUEST, "invalid_request");
    assert_eq!(store.len(), 0, "nothing was stored");
}

#[test]
fn ingest_entity_mode_stores_and_returns_hash() {
    let (handler, store) = make_handler();
    let params = Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&cbor_map! {
            "entity" => cbor_map! {
                "type" => text("system/peer"),
                "data" => cbor_map! { "peer_id" => text("p") }
            }
        }),
    )
    .unwrap();
    let res = run(&handler, "ingest", params, /*with_resource=*/ true);
    assert_eq!(res.status, STATUS_OK);

    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let count = match v.get("ingested_count") {
        Some(Value::Integer(i)) => u64::try_from(*i).unwrap(),
        _ => panic!("missing ingested_count"),
    };
    assert_eq!(count, 1);
    // Entity mode: root MUST be absent (§6.3 spec).
    assert!(
        v.get("root").is_none(),
        "entity mode result must NOT inline root"
    );
    assert_eq!(store.len(), 1, "entity was stored");
}

#[test]
fn ingest_envelope_mode_inlines_root_and_validates_included_hashes() {
    let (handler, store) = make_handler();

    // The root we want to pass through.
    let root_data = cbor_map! { "peer_id" => text("root-peer") };
    let root_entity = Entity::new("system/peer", entity_ecf::to_ecf(&root_data)).unwrap();
    let root_hash = root_entity.content_hash;

    // One extra included entity (hash-keyed map).
    let extra_data = cbor_map! { "peer_id" => text("extra-peer") };
    let extra_entity = Entity::new("system/peer", entity_ecf::to_ecf(&extra_data)).unwrap();
    let extra_hash = extra_entity.content_hash;

    let included = Value::Map(vec![(
        hash_record(&extra_hash),
        cbor_map! {
            "type" => text("system/peer"),
            "data" => extra_data.clone()
        },
    )]);

    let params = Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&cbor_map! {
            "envelope" => cbor_map! {
                "root" => cbor_map! {
                    "type" => text("system/peer"),
                    "data" => root_data.clone()
                },
                "included" => included
            }
        }),
    )
    .unwrap();
    let res = run(&handler, "ingest", params, /*with_resource=*/ true);
    assert_eq!(res.status, STATUS_OK);

    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let count = match v.get("ingested_count") {
        Some(Value::Integer(i)) => u64::try_from(*i).unwrap(),
        _ => panic!("missing ingested_count"),
    };
    assert_eq!(count, 2, "1 root + 1 included");
    // §11.1 MUST: envelope mode result inlines `root`.
    assert!(v.get("root").is_some(), "envelope mode must inline root");
    // Both entities are now retrievable from the content store.
    assert!(block_on(store.load(&root_hash)).unwrap().is_some());
    assert!(block_on(store.load(&extra_hash)).unwrap().is_some());
    let _ = root_entity;
    let _ = extra_entity;
}

#[test]
fn ingest_envelope_rejects_hash_mismatch_in_included() {
    let (handler, _store) = make_handler();

    // Build an included entry whose hash key is bogus.
    let entity_v = cbor_map! {
        "type" => text("system/peer"),
        "data" => cbor_map! { "peer_id" => text("x") }
    };
    let bogus_hash = Hash::new(0, [0xFFu8; 32]);
    let included = Value::Map(vec![(hash_record(&bogus_hash), entity_v)]);

    let params = Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&cbor_map! {
            "envelope" => cbor_map! {
                "included" => included
            }
        }),
    )
    .unwrap();
    let res = run(&handler, "ingest", params, /*with_resource=*/ true);
    assert_error_kind(&res, STATUS_BAD_REQUEST, "hash_mismatch");
}

#[test]
fn ingest_envelope_rejects_both_entity_and_envelope() {
    let (handler, _store) = make_handler();
    let params = Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&cbor_map! {
            "envelope" => cbor_map! {
                "root" => cbor_map! {
                    "type" => text("system/peer"),
                    "data" => cbor_map! {}
                }
            },
            "entity" => cbor_map! {
                "type" => text("system/peer"),
                "data" => cbor_map! {}
            }
        }),
    )
    .unwrap();
    let res = run(&handler, "ingest", params, /*with_resource=*/ true);
    assert_error_kind(&res, STATUS_BAD_REQUEST, "ambiguous_input");
}

// --- a large body kept out of memory (DESIGN-2026-11-15-b) ---------

/// `get` serves a large body a store keeps on disk: it is read with `load`,
/// not a synchronous `get` that answers `None` for it. And a body that will
/// not fit the frame is not read at all — the budget is checked on the header.
#[test]
fn get_serves_a_cold_large_body_and_does_not_read_one_that_will_not_fit() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    cold.make_all_cold();
    let store: Arc<dyn ContentStore> = cold.clone();
    let big = 128 * 1024;
    let index = bound_index();
    let handler = SystemContentHandler::new(peer(), store.clone())
        .with_frame_budget(big as u64 + 1024)
        .with_pipeline(index.clone());
    let first = store
        .put(Entity::new("system/content/chunk", vec![1u8; big]).unwrap())
        .unwrap();
    let second = store
        .put(Entity::new("system/content/chunk", vec![2u8; big]).unwrap())
        .unwrap();
    bind(&index, &first);
    bind(&index, &second);

    let params = Entity::new(
        "system/content/get-request",
        entity_ecf::to_ecf(&cbor_map! {
            "hashes" => Value::Array(vec![hash_record(&first), hash_record(&second)])
        }),
    )
    .unwrap();
    let res = run(&handler, "get", params, /*with_resource=*/ true);
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(
        res.included.get(&first).map(|e| e.data.len()),
        Some(big),
        "served, though cold"
    );
    assert!(
        !res.included.contains_key(&second),
        "over the frame: not included"
    );
    assert_eq!(
        list(&res, "deferred"),
        vec![second],
        "and deferred, never missing: it is held (D-1)"
    );
    assert_eq!(
        cold.loads(),
        1,
        "and the one that did not fit was never read"
    );
}

// --- frame budget (CONTENT v3.6 §6.2 / §4.2 Amendment 1) -------------

/// A response's list, decoded; empty when the key is absent.
fn list(res: &HandlerResult, key: &str) -> Vec<Hash> {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    v.get(key)
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|b| Hash::from_bytes(b.as_bytes().unwrap()).unwrap())
        .collect()
}

/// Six ~1 KiB entities, held and bound, in request order.
fn six_bound_entities(
    store: &Arc<dyn ContentStore>,
    index: &entity_store::NotifyingLocationIndex,
    tag: &str,
) -> Vec<Hash> {
    (0u8..6)
        .map(|i| {
            let ent = Entity::new(
                "system/peer",
                entity_ecf::to_ecf(&cbor_map! {
                    "peer_id" => text(format!("{tag}{i}")),
                    "filler" => Value::Bytes(vec![0u8; 1024])
                }),
            )
            .unwrap();
            let h = store.put(ent).unwrap();
            bind(index, &h);
            h
        })
        .collect()
}

fn get_params(hashes: &[Hash]) -> Entity {
    Entity::new(
        "system/content/get-request",
        entity_ecf::to_ecf(&cbor_map! {
            "hashes" => Value::Array(hashes.iter().map(hash_record).collect())
        }),
    )
    .unwrap()
}

/// ⛔ **DEFER-CONTENT** (the `deferred` proposal DRAFT 2, D-1): an ideal
/// response over the budget carries a request-order prefix in `found`, every
/// other held hash in `deferred`, and **nothing held in `missing`**.
///
/// Mutation run: the held `Placement::Defer` arm in `handle_get` pushing to
/// `missing` instead → RED here.
#[test]
fn get_over_the_budget_defers_what_it_holds_and_misses_nothing() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index = bound_index();
    let handler = SystemContentHandler::new(peer(), store.clone())
        .with_frame_budget(4096)
        .with_pipeline(index.clone());
    let hashes = six_bound_entities(&store, &index, "p");

    let res = run(
        &handler,
        "get",
        get_params(&hashes),
        /*with_resource=*/ true,
    );
    assert_eq!(res.status, STATUS_OK);
    let (found, missing, deferred) = (
        list(&res, "found"),
        list(&res, "missing"),
        list(&res, "deferred"),
    );
    assert!(!found.is_empty(), "must include as many as fit");
    assert!(
        missing.is_empty(),
        "a held hash is never missing: {missing:?}"
    );
    assert!(list(&res, "too_large").is_empty());
    assert_eq!(
        found,
        hashes[..found.len()],
        "found is a prefix of the request"
    );
    assert_eq!(
        deferred,
        hashes[found.len()..],
        "the rest is deferred, in order"
    );
    assert_eq!(res.included.len(), found.len());
}

/// ⛔ **D-4 over D-1/D-2**: a caller that re-asks only for `deferred`, at the
/// same budget, finishes — and in fewer rounds than hashes.
#[test]
fn get_re_asked_for_deferred_completes_the_set() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index = bound_index();
    let handler = SystemContentHandler::new(peer(), store.clone())
        .with_frame_budget(4096)
        .with_pipeline(index.clone());
    let hashes = six_bound_entities(&store, &index, "q");

    let mut ask = hashes.clone();
    let mut got = Vec::new();
    let mut rounds = 0;
    while !ask.is_empty() {
        rounds += 1;
        assert!(rounds <= hashes.len(), "no progress: {ask:?}");
        let res = run(&handler, "get", get_params(&ask), true);
        assert_eq!(res.status, STATUS_OK);
        assert!(list(&res, "missing").is_empty());
        got.extend(list(&res, "found"));
        ask = list(&res, "deferred");
    }
    assert_eq!(got, hashes, "every hash, once, in order");
    assert!(rounds > 1, "the budget partitioned the first response");
}

/// ⛔ **DEFER-TERMINAL**: a hash this peer does not hold is `missing`, never
/// `deferred` — before the budget fills and after it.
///
/// Mutation run: pass 2's `None => missing.push(h)` arm changed to `deferred`
/// → RED here.
#[test]
fn a_hash_not_held_is_missing_at_every_budget() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index = bound_index();
    let handler = SystemContentHandler::new(peer(), store.clone())
        .with_frame_budget(4096)
        .with_pipeline(index.clone());
    let held = six_bound_entities(&store, &index, "t");
    let absent_early = Entity::new("system/peer", b"\x40".to_vec())
        .unwrap()
        .content_hash;
    let absent_late = Entity::new("system/peer", b"\x41\x00".to_vec())
        .unwrap()
        .content_hash;
    let mut ask = vec![absent_early];
    ask.extend(&held);
    ask.push(absent_late);

    let res = run(&handler, "get", get_params(&ask), true);
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(list(&res, "missing"), vec![absent_early, absent_late]);
    let deferred = list(&res, "deferred");
    assert!(!deferred.is_empty(), "the budget did fill");
    assert!(!deferred.contains(&absent_early) && !deferred.contains(&absent_late));
    assert_eq!(
        list(&res, "found").len() + deferred.len() + 2,
        ask.len(),
        "every requested hash in exactly one list"
    );
}

/// ⛔ **DEFER-PROGRESS + DEFER-TOO-LARGE** (D-2, D-5): an entity that alone
/// exceeds the budget is `missing` + `too_large`, is never carried in a frame
/// the receiver must refuse, and the response goes on to the next hash. It is
/// said at every position, including after the response is full.
///
/// Mutation run: the held `Placement::TooLarge` arm pushing to `deferred`
/// instead → RED.
#[test]
fn an_entity_alone_over_the_budget_is_too_large_and_the_response_goes_on() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index = bound_index();
    let handler = SystemContentHandler::new(peer(), store.clone())
        .with_frame_budget(4096)
        .with_pipeline(index.clone());
    let big = store
        .put(Entity::new("system/content/chunk", vec![7u8; 8192]).unwrap())
        .unwrap();
    bind(&index, &big);
    let small = six_bound_entities(&store, &index, "g");
    let mut ask = vec![big];
    ask.extend(&small);
    ask.push(big);

    let res = run(&handler, "get", get_params(&ask), true);
    assert_eq!(res.status, STATUS_OK);
    assert!(!res.included.contains_key(&big), "never carried");
    assert_eq!(list(&res, "too_large"), vec![big, big]);
    assert_eq!(list(&res, "missing"), vec![big, big]);
    let found = list(&res, "found");
    assert_eq!(found.first(), Some(&small[0]), "progress past it, at once");
    assert!(!list(&res, "deferred").contains(&big));
}

// --- step 4 (PLAN-2026-11-18-a): the §6.4.2 binding through the pipeline ---

fn real_peer() -> String {
    entity_crypto::Keypair::generate().peer_id().to_string()
}

fn piped_handler(
    peer: &str,
    inner: Arc<dyn entity_store::LocationIndex>,
) -> (
    SystemContentHandler,
    Arc<entity_store::NotifyingLocationIndex>,
) {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
        inner,
        Arc::new(|_| {}),
    ));
    (
        SystemContentHandler::new(peer, store).with_pipeline(pipeline.clone()),
        pipeline,
    )
}

fn ingest_entity_params() -> Entity {
    Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&cbor_map! {
            "entity" => cbor_map! {
                "type" => text("system/peer"),
                "data" => cbor_map! { "peer_id" => text("p") }
            }
        }),
    )
    .unwrap()
}

fn run_as(handler: &SystemContentHandler, peer: &str, params: Entity) -> HandlerResult {
    let ctx = HandlerContext::builder(params.clone(), params)
        .pattern(format!("/{peer}/system/content"))
        .operation("ingest")
        .request_id("test")
        .resource_target(ResourceTarget {
            targets: vec!["system/content".to_string()],
            exclude: vec![],
        })
        .build();
    block_on(handler.handle(&ctx)).expect("handler did not error")
}

/// ⛔ **An ingest whose §6.4.2 binding does not land is not an
/// `ingest-result`.** The index under the namespace cannot be read, so the
/// pipeline refuses the write: `(500, storage_error)`, where the synchronous
/// `set` answered `200` for content `system/tree:get` cannot find.
///
/// **Mutation:** in `write_namespace_binding`, discard the pipeline's
/// `write_refusal_result` (answer `None`); the ingest answers `200` and this
/// goes red.
#[test]
fn an_ingest_whose_binding_is_refused_answers_500_storage_error() {
    let peer = real_peer();
    let (handler, _) = piped_handler(
        &peer,
        Arc::new(entity_store::testing::UnreadableUnder::new(format!(
            "/{peer}/system/content"
        ))),
    );
    let res = run_as(&handler, &peer, ingest_entity_params());
    assert_error_kind(&res, 500, "storage_error");
}

/// An ingest through the pipeline binds `<namespace>/{hex(H)}`.
#[test]
fn an_ingest_through_the_pipeline_binds_the_namespace_leaf() {
    let peer = real_peer();
    let (handler, pipeline) =
        piped_handler(&peer, Arc::new(entity_store::MemoryLocationIndex::new()));
    let res = run_as(&handler, &peer, ingest_entity_params());
    assert_eq!(res.status, STATUS_OK);
    let listed = block_on(entity_store::scan_all(
        pipeline.as_ref(),
        &format!("/{peer}/system/content/"),
    ))
    .unwrap();
    assert_eq!(listed.len(), 1, "{listed:?}");
}

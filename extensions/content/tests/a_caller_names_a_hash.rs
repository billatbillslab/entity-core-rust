//! ⛔ **A hash the caller names is authority to nothing** — `system/content:get`
//! (core `-L` L1–L3 and Amendments 4–5; `entity-system-architecture` A-67
//! DRAFT 3's CONTENT §6.2 row; arch `ROUTING-2026-11-21-l` §1; go's hole row
//! `content_get_namespace` and `6d2957be` / `c8dc206c`).
//!
//! Each requested H is admitted only when the namespace binds it at
//! `{namespace}/{hex(H)}` **and** the principal may `get` that leaf in
//! `system/content`'s frame (§6.8 row 1: the principal's capability AND the
//! handler's `max_scope`). A refused leaf is answered **byte-identically to a
//! hash not held**, at the same step — before the store, and before the
//! substitute chain, which it never reaches.
//!
//! Every row drives `Handler::handle`, the entry point the dispatcher calls,
//! with the serve bound computed the way the dispatcher computes it
//! (`ServeBound::for_handler(handler.max_scope(), ..)` — the content manifest
//! declares no `max_scope`, so the compiled declaration is the bound).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use ciborium::Value;
use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget, ServeBound,
};
use entity_content::{MissOutcome, MissResolver, SystemContentHandler};
use entity_ecf::{cbor_map, text, ValueExt};
use entity_entity::Entity;
use entity_handler::{ExecuteFn, Handler, HandlerContext, HandlerResult, STATUS_OK};
use entity_hash::Hash;
use entity_store::{
    ContentStore, EmitContext, LocationIndex, MemoryContentStore, MemoryLocationIndex,
    NotifyingLocationIndex, WritePipeline,
};

const NS: &str = "system/content/ns";

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn hex(h: &Hash) -> String {
    h.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn entity(tag: &str) -> Entity {
    Entity::new(
        "system/validate/note",
        entity_ecf::to_ecf(&cbor_map! { "note" => text(tag) }),
    )
    .unwrap()
}

/// A substitute source that holds `serves` and counts every consultation.
struct CountingResolver {
    calls: AtomicUsize,
    serves: HashMap<Hash, Entity>,
}

#[async_trait]
impl MissResolver for CountingResolver {
    async fn resolve_miss(
        &self,
        hash: &Hash,
        _claimed_source_peer_id: Option<&Hash>,
        _caller_capability: Option<&CapabilityToken>,
        _resource_target: Option<&ResourceTarget>,
        _execute_fn: &ExecuteFn,
    ) -> MissOutcome {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.serves.get(hash) {
            Some(e) => MissOutcome::Resolved(e.clone()),
            None => MissOutcome::NotResolved,
        }
    }
}

struct Rig {
    peer: String,
    /// The principal's granter, carried in `included` (PR-8's frame).
    granter: Entity,
    store: Arc<dyn ContentStore>,
    index: Arc<NotifyingLocationIndex>,
    handler: SystemContentHandler,
    resolver: Option<Arc<CountingResolver>>,
}

impl Rig {
    fn new(inner: Arc<dyn LocationIndex>, substitute: &[&Entity]) -> Self {
        Self::for_peer(entity_crypto::Keypair::generate(), inner, substitute)
    }

    fn for_peer(
        kp: entity_crypto::Keypair,
        inner: Arc<dyn LocationIndex>,
        substitute: &[&Entity],
    ) -> Self {
        let peer = kp.peer_id().to_string();
        let granter = kp.peer_entity().unwrap();
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index = Arc::new(NotifyingLocationIndex::new(inner, Arc::new(|_| {})));
        let mut handler =
            SystemContentHandler::new(&peer, store.clone()).with_pipeline(index.clone());
        let resolver = if substitute.is_empty() {
            None
        } else {
            let r = Arc::new(CountingResolver {
                calls: AtomicUsize::new(0),
                serves: substitute
                    .iter()
                    .map(|e| (e.content_hash, (*e).clone()))
                    .collect(),
            });
            handler = handler.with_miss_resolver(r.clone());
            Some(r)
        };
        Rig {
            peer,
            granter,
            store,
            index,
            handler,
            resolver,
        }
    }

    fn plain() -> Self {
        Self::new(Arc::new(MemoryLocationIndex::new()), &[])
    }

    fn leaf(&self, h: &Hash) -> String {
        format!("/{}/{NS}/{}", self.peer, hex(h))
    }

    /// Seed the honest road: `system/content:ingest` into the namespace, which
    /// stores the entity and writes the §6.4.2 binding.
    fn ingest(&self, e: &Entity) {
        let data: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        let params = Entity::new(
            "system/content/ingest-request",
            entity_ecf::to_ecf(&cbor_map! {
                "entity" => cbor_map! { "type" => text(&e.entity_type), "data" => data }
            }),
        )
        .unwrap();
        let ctx = HandlerContext::builder(params.clone(), params)
            .pattern(format!("/{}/system/content", self.peer))
            .operation("ingest")
            .request_id("seed")
            .resource_target(ResourceTarget {
                targets: vec![NS.to_string()],
                exclude: vec![],
            })
            .build();
        let res = block_on(self.handler.handle(&ctx)).unwrap();
        assert_eq!(res.status, STATUS_OK, "fixture: the ingest landed");
        assert_eq!(
            block_on(self.index.lookup(&self.leaf(&e.content_hash))).unwrap(),
            Some(e.content_hash),
            "fixture: ingest bound the leaf this file computes"
        );
    }

    /// A capability on `system/content:get` over the whole namespace, minus
    /// the leaves of `excluded`.
    fn caller(&self, excluded: &[&Hash]) -> CapabilityToken {
        CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/content".into()]),
                resources: PathScope::with_exclude(
                    vec![format!("/{}/{NS}/*", self.peer)],
                    excluded.iter().map(|h| self.leaf(h)).collect(),
                ),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: Granter::single(self.granter.content_hash),
            grantee: Hash::compute("system/peer", &[1, 2, 3]),
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// `get` of `hashes` under the namespace, as `caller`, through the handler
    /// entry point the dispatcher calls.
    fn get(&self, caller: &CapabilityToken, hashes: &[Hash]) -> HandlerResult {
        let params = Entity::new(
            "system/content/get-request",
            entity_ecf::to_ecf(&cbor_map! {
                "hashes" => Value::Array(hashes.iter().map(|h| Value::Bytes(h.to_bytes())).collect())
            }),
        )
        .unwrap();
        // The bound the dispatcher computes: the manifest declares none, so the
        // compiled `max_scope` (else the own grant, here a token granting nothing).
        let own_grant = CapabilityToken {
            grants: vec![],
            ..caller.clone()
        };
        let serve_bound = ServeBound::for_handler(self.handler.max_scope(), &own_grant);
        // A live execute_fn, so the miss-hook is reachable: without one the
        // resolver could never be called and a zero count would be vacuous.
        let execute_fn: ExecuteFn = Arc::new(|_, _, _, _| {
            Box::pin(async { Err(entity_handler::HandlerError::Internal("unused".into())) })
        });
        let mut included = HashMap::new();
        included.insert(self.granter.content_hash, self.granter.clone());
        let ctx = HandlerContext::builder(params.clone(), params)
            .pattern(format!("/{}/system/content", self.peer))
            .operation("get")
            .request_id("get")
            .resource_target(ResourceTarget {
                targets: vec![NS.to_string()],
                exclude: vec![],
            })
            .principal_capability(caller.clone())
            .caller_capability(caller.clone())
            .serve_bound(serve_bound)
            .execute_fn(execute_fn)
            .included(included)
            .is_external(true)
            .build();
        block_on(self.handler.handle(&ctx)).unwrap()
    }

    fn calls(&self) -> usize {
        self.resolver
            .as_ref()
            .map(|r| r.calls.load(Ordering::SeqCst))
            .unwrap_or(0)
    }
}

fn partition(res: &HandlerResult) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let list = |k: &str| -> Vec<Vec<u8>> {
        v.get(k)
            .and_then(|a| a.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .map(|x| x.as_bytes().unwrap().to_vec())
            .collect()
    };
    (list("found"), list("missing"))
}

/// The whole answer a caller sees: status, the result entity (type + bytes, by
/// its content hash), and what rode in `included`.
fn answer(res: &HandlerResult) -> (u32, Hash, Vec<Hash>) {
    let mut inc: Vec<Hash> = res.included.keys().copied().collect();
    inc.sort_by_key(|h| h.to_bytes());
    (res.status, res.result.content_hash, inc)
}

/// ⛔ **Row 1 — a grant that excludes the leaf.** H is held and bound under the
/// namespace, and the caller's grant covers `{ns}/*` minus `{ns}/{hex(H)}`: H is
/// `missing`, nothing is included, and the answer is **byte-identical** to the
/// one a caller with the whole namespace gets for an H this peer never held.
///
/// **Mutation:** delete the `check_caller_path_under` block in
/// `admit_content_leaf` (which `admit_leaf` calls) — H is
/// served (`found`, in `included`) and this row goes red.
#[test]
fn a_leaf_the_grant_excludes_is_answered_exactly_as_a_hash_never_held() {
    let rig = Rig::plain();
    let secret = entity("excluded leaf");
    rig.ingest(&secret);
    let h = secret.content_hash;

    let refused = rig.get(&rig.caller(&[&h]), &[h]);
    assert_eq!(refused.status, STATUS_OK);
    let (found, missing) = partition(&refused);
    assert!(found.is_empty(), "an excluded leaf is never found");
    assert_eq!(missing, vec![h.to_bytes()], "it is `missing`");
    assert!(refused.included.is_empty(), "and its bytes never ride");

    // The baseline: a peer that never held H, asked by a caller that may read
    // the whole namespace.
    let never = Rig::plain();
    let not_held = never.get(&never.caller(&[]), &[h]);
    assert_eq!(
        answer(&refused),
        answer(&not_held),
        "held-and-refused answers byte-identically to never held (-L L2)"
    );
    assert_eq!(refused.result.data, not_held.result.data);
}

/// ⛔ **Row 2 — a refused leaf never reaches the substitute chain** (core `-L`
/// Amendment 4; arch `ROUTING-2026-11-21-l` §1: *"a refused request does no
/// work on anyone's behalf"*). The source holds X and would return it; the
/// caller's grant excludes X's leaf. Two shapes of X: bound here with its body
/// not held (the shape the miss-hook exists for), and not bound at all. In both
/// the resolver is **never called**. The control — a leaf the caller may get,
/// held only by the source — IS offered to it, so a zero is not a dead hook.
///
/// **Mutation:** answer `Admission::Refused` as `Admission::Unbound` (fall
/// through to the miss path) — the resolver is consulted, X comes back in
/// `included`, and this row goes red.
#[test]
fn a_refused_leaf_is_never_offered_to_the_substitute_chain() {
    let bound_elsewhere = entity("bound, body held only by the source");
    let unbound = entity("unbound, held only by the source");
    let control = entity("readable, held only by the source");
    let rig = Rig::new(
        Arc::new(MemoryLocationIndex::new()),
        &[&bound_elsewhere, &unbound, &control],
    );
    // Bound under the namespace, its body not in this peer's store.
    let cascade = block_on(rig.index.set_async(
        &rig.leaf(&bound_elsewhere.content_hash),
        bound_elsewhere.content_hash,
        EmitContext::default(),
    ));
    assert!(cascade.binding_committed);
    assert!(!rig.store.has(&bound_elsewhere.content_hash));

    let x = bound_elsewhere.content_hash;
    let y = unbound.content_hash;
    let res = rig.get(&rig.caller(&[&x, &y]), &[x, y]);
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(rig.calls(), 0, "no outbound work for a refused leaf");
    let (found, missing) = partition(&res);
    assert!(found.is_empty());
    assert_eq!(missing, vec![x.to_bytes(), y.to_bytes()]);
    assert!(res.included.is_empty(), "the source's copy never rides");

    // Control: the hook is live for a leaf the caller may get.
    let c = control.content_hash;
    let res = rig.get(&rig.caller(&[&x, &y]), &[c]);
    assert_eq!(rig.calls(), 1, "control: a readable miss IS offered");
    assert!(res.included.contains_key(&c), "and resolved");
}

/// **Row 3 — control: a granted leaf is served.** The same rig and grant shape
/// as row 1, the leaf not excluded: found, and the entity rides in `included`.
#[test]
fn a_leaf_the_grant_covers_is_served() {
    let rig = Rig::plain();
    let public = entity("granted leaf");
    let other = entity("excluded sibling");
    rig.ingest(&public);
    rig.ingest(&other);

    let res = rig.get(&rig.caller(&[&other.content_hash]), &[public.content_hash]);
    assert_eq!(res.status, STATUS_OK);
    let (found, missing) = partition(&res);
    assert_eq!(found, vec![public.content_hash.to_bytes()]);
    assert!(missing.is_empty());
    assert_eq!(
        res.included
            .get(&public.content_hash)
            .map(|e| e.data.clone()),
        Some(public.data.clone()),
        "the granted entity rides, byte for byte"
    );
}

/// ⛔ **Row 4 — held is not bound** (core `-L` L3; go's `content_get_namespace`).
/// C is in this peer's store and bound elsewhere in the tree, never under the
/// namespace; the caller may `get` the whole namespace. C is `missing`, nothing
/// is included, and the answer is byte-identical to a never-held C.
///
/// **Mutation:** in `handle_get`, read the header whether or not the namespace
/// binds H (`let header = self.content_store.header(&h);`) — C is served and
/// this row goes red.
#[test]
fn a_held_hash_the_namespace_does_not_bind_is_missing() {
    let rig = Rig::plain();
    let private = entity("held for someone else");
    let c = rig.store.put(private.clone()).unwrap();
    let cascade = block_on(rig.index.set_async(
        &format!("/{}/other/private", rig.peer),
        c,
        EmitContext::default(),
    ));
    assert!(cascade.binding_committed);
    assert!(rig.store.has(&c), "fixture: the peer holds C");

    let res = rig.get(&rig.caller(&[]), &[c]);
    assert_eq!(res.status, STATUS_OK);
    let (found, missing) = partition(&res);
    assert!(found.is_empty(), "held is not admission");
    assert_eq!(missing, vec![c.to_bytes()]);
    assert!(res.included.is_empty());

    let never = Rig::plain();
    let not_held = never.get(&never.caller(&[]), &[c]);
    assert_eq!(answer(&res), answer(&not_held));
}

/// ⛔ **A binding that cannot be read is not an absent one** (A-17f-3). The
/// index under the namespace fails its waiting reads: the `get` answers `500
/// storage_error`, never `missing` (which reads as *retry later*), and the
/// substitute chain is not consulted.
///
/// **Mutation:** answer a `lookup` error as `Admission::Unbound` — the answer
/// is `200` with H `missing`, the resolver is called, and this row goes red.
#[test]
fn an_unreadable_namespace_binding_answers_storage_error_not_missing() {
    let probe = entity("behind an unreadable index");
    let kp = entity_crypto::Keypair::generate();
    let inner = Arc::new(entity_store::testing::UnreadableUnder::new(format!(
        "/{}/{NS}",
        kp.peer_id()
    )));
    let rig = Rig::for_peer(kp, inner, &[&probe]);

    let res = rig.get(&rig.caller(&[]), &[probe.content_hash]);
    assert_eq!(res.status, 500);
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(
        v.get("code").and_then(|c| c.as_text()),
        Some("storage_error")
    );
    assert_eq!(rig.calls(), 0, "no outbound work on an unreadable binding");
}

//! X-2 — a REMOTE caller's `system/signature:keep` answers *held* only at a
//! path it may already read (`POST-0.8.3.31-A` DRAFT 2 §2.3–§2.4, §5).
//!
//! Before this cut `keep` read neither `resource` nor `author`: any caller
//! with a `keep` grant and a fresh key learned, for every hash it could
//! compute, whether this peer held it (`200` vs `404 target_not_held`), and a
//! kept signature — bound at a pointer — was itself a held target, so one
//! identity grew storage without bound. These rows drive the handler with the
//! context an inbound wire dispatch builds (`is_external`, a principal, a
//! `resource`); the ceiling is injected so each arm controls `system/tree`'s
//! serve bound, which no wire row can narrow. The last row builds a real peer
//! and shows the production resolver yields a bound that admits a legitimate
//! keep.
//!
//! ⚠ **Every 403 row is a pair with a 200 control on the same fixture**, so a
//! handler that refused everything would fail the controls.

#![cfg(not(target_arch = "wasm32"))]
// Rows build fixtures with the synchronous writes until step 5 deletes them
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget, ServeBound,
};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext};
use entity_hash::Hash;
use entity_peer::signature_handler::{SignatureHandler, TreeServeBound};
use entity_store::{
    ContentStore, MemoryContentStore, MemoryLocationIndex, Retentions, WritePipeline,
};
use entity_types::SignatureData;

struct World {
    local: Keypair,
    caller: Keypair,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn WritePipeline>,
    retentions: Arc<Retentions>,
}

impl World {
    fn new() -> Self {
        Self {
            local: Keypair::from_seed([0x61; 32]),
            caller: Keypair::from_seed([0x62; 32]),
            cs: Arc::new(MemoryContentStore::new()),
            li: entity_store::Unhooked::over(Arc::new(MemoryLocationIndex::new())),
            retentions: Arc::new(Retentions::new()),
        }
    }
    fn pid(&self) -> String {
        self.local.peer_id().to_string()
    }
    fn local_identity(&self) -> Hash {
        self.local.peer_entity().unwrap().content_hash
    }
    fn caller_identity(&self) -> Entity {
        self.caller.peer_entity().unwrap()
    }
    fn p(&self, rel: &str) -> String {
        format!("/{}/{}", self.pid(), rel)
    }
    /// Bind a fresh entity at `rel`; returns its hash.
    fn bind(&self, rel: &str, body: &str) -> Hash {
        let e = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap();
        let h = self.cs.put(e).unwrap();
        self.li.set(&self.p(rel), h);
        h
    }
    fn handler(&self, bound: Option<Vec<GrantEntry>>) -> SignatureHandler {
        let resolver: TreeServeBound = Arc::new(move || {
            Box::pin(std::future::ready(Ok(bound.clone().map(|grants| {
                ServeBound::for_handler(
                    Some(grants),
                    &CapabilityToken {
                        minted_under: None,
                        grants: vec![],
                        granter: Granter::Single(Hash::zero()),
                        grantee: Hash::zero(),
                        parent: None,
                        created_at: 0,
                        expires_at: None,
                        not_before: None,
                        delegation_caveats: None,
                        nonce: None,
                    },
                )
            }))))
        });
        SignatureHandler::new_serving_remote_callers(
            self.cs.clone(),
            self.li.clone(),
            self.retentions.clone(),
            &self.pid(),
            self.local_identity(),
            resolver,
        )
    }
    /// The caller's (or `signer`'s) signature over `target`, as a keep-request.
    fn request(&self, signer: &Keypair, target: Hash) -> Entity {
        let sig = SignatureData {
            target,
            signer: signer.peer_entity().unwrap().content_hash,
            signature: signer.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let identity = signer.peer_entity().unwrap();
        let bare =
            |e: &Entity| -> ciborium::Value { ciborium::from_reader(e.data.as_slice()).unwrap() };
        Entity::new(
            "system/signature/keep-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("identity"), bare(&identity)),
                (entity_ecf::text("signature"), bare(&sig)),
            ])),
        )
        .unwrap()
    }
    /// The inbound wire context: external, authored by the caller, presenting
    /// a capability THIS peer granted (the session's), at `resource`.
    fn ctx(&self, params: Entity, resource: &[String], get_on: &[&str]) -> HandlerContext {
        let principal = CapabilityToken {
            minted_under: None,
            grants: vec![grant("system/tree", get_on, "get")],
            granter: Granter::Single(self.local_identity()),
            grantee: self.caller_identity().content_hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("operation"),
                entity_ecf::text("keep"),
            )])),
        )
        .unwrap();
        HandlerContext::builder(execute, params)
            .pattern(format!("/{}/system/signature", self.pid()))
            .operation("keep")
            .author(self.caller_identity().content_hash)
            .resource_target(ResourceTarget {
                targets: resource.to_vec(),
                exclude: vec![],
            })
            .principal_capability(principal)
            .included(HashMap::new())
            .is_external(true)
            .build()
    }
}

fn grant(handler: &str, resources: &[&str], op: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(resources.iter().map(|s| s.to_string()).collect()),
        operations: IdScope::new(vec![op.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// `system/tree`'s compiled bound: every tree operation over `/*/*`.
fn tree_bound() -> Option<Vec<GrantEntry>> {
    Some(entity_capability::serve_bound_scope(
        &["system/tree"],
        &["get", "put"],
    ))
}

fn answer(r: &entity_handler::HandlerResult) -> (u32, String) {
    let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
        .and_then(|(_, v)| v.as_text().map(str::to_string))
        .unwrap_or_default();
    (r.status, code)
}

fn pointer_bound(w: &World, signer: &Keypair, target: &Hash) -> bool {
    w.li.get(&entity_hash::invariant_signature_path(
        signer.peer_id().as_str(),
        target,
    ))
    .is_some()
}

#[tokio::test]
async fn with_get_on_p_and_t_bound_at_p_the_keep_stores() {
    let w = World::new();
    let t = w.bind("app/doc", "t");
    let r = w
        .handler(tree_bound())
        .handle(&w.ctx(w.request(&w.caller, t), &[w.p("app/doc")], &["app/*"]))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{:?}", answer(&r));
    assert!(pointer_bound(&w, &w.caller, &t), "at the AUTHOR's pointer");
}

#[tokio::test]
async fn a_keep_with_no_get_on_p_is_403_and_binds_nothing() {
    let w = World::new();
    let t = w.bind("app/doc", "t");
    let r = w
        .handler(tree_bound())
        .handle(&w.ctx(w.request(&w.caller, t), &[w.p("app/doc")], &["other/*"]))
        .await
        .unwrap();
    assert_eq!(answer(&r), (403, "capability_denied".into()));
    assert!(!pointer_bound(&w, &w.caller, &t));
}

/// DRAFT 2's one behaviour change over DRAFT 1: the reach check includes
/// `system/tree`'s SERVE BOUND, not the capability alone. The caller holds
/// `get app/*`; the tree's bound is narrower (`public/*`), empty, or
/// unreadable → 403 each time, where a capability-only check said 200.
#[tokio::test]
async fn the_reach_check_is_get_ps_check_serve_bound_included() {
    let w = World::new();
    let t = w.bind("app/doc", "t");
    for (label, bound) in [
        (
            "a tree bound narrower than the grant",
            Some(vec![grant("system/tree", &["public/*"], "get")]),
        ),
        ("an empty tree bound", Some(vec![])),
        ("a tree bound that cannot be read", None),
    ] {
        let r = w
            .handler(bound)
            .handle(&w.ctx(w.request(&w.caller, t), &[w.p("app/doc")], &["app/*"]))
            .await
            .unwrap();
        assert_eq!(answer(&r), (403, "capability_denied".into()), "{label}");
    }
}

#[tokio::test]
async fn held_means_bound_at_p_a_retention_or_another_path_is_not_held() {
    let w = World::new();
    let t = w.bind("app/elsewhere", "t");
    let h = w.handler(tree_bound());
    // Bound — but not at the P the caller names.
    let r = h
        .handle(&w.ctx(w.request(&w.caller, t), &[w.p("app/doc")], &["app/*"]))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (404, "target_not_held".into()),
        "bound elsewhere"
    );
    // Retained only: the peer's own keep would answer held; a remote never.
    let retained = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("r"))).unwrap();
    let rh = w.cs.put(retained).unwrap();
    w.retentions.retain_until("test/effect", rh, None);
    let r = h
        .handle(&w.ctx(w.request(&w.caller, rh), &[w.p("app/doc")], &["app/*"]))
        .await
        .unwrap();
    assert_eq!(answer(&r), (404, "target_not_held".into()), "retained only");
}

#[tokio::test]
async fn a_remote_caller_keeps_only_its_own_signature() {
    let w = World::new();
    let t = w.bind("app/doc", "t");
    let stranger = Keypair::from_seed([0x63; 32]);
    let r = w
        .handler(tree_bound())
        .handle(&w.ctx(w.request(&stranger, t), &[w.p("app/doc")], &["app/*"]))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (400, "invalid_params".into()),
        "signer ≠ author"
    );
    assert!(!pointer_bound(&w, &stranger, &t));
}

/// DRAFT 2 §5: fifty self-chained keeps → each refused after the first. The
/// pointer the first keep binds is under `system/signature/`, and a signature
/// pointer is never a held location for a remote caller.
#[tokio::test]
async fn a_signature_pointer_is_never_a_held_location_so_the_recursion_ends() {
    let w = World::new();
    let h = w.handler(tree_bound());
    let mut target = w.bind("app/doc", "t");
    let mut at = w.p("app/doc");
    let mut stored = 0;
    for i in 0..50 {
        let r = h
            .handle(&w.ctx(w.request(&w.caller, target), &[at.clone()], &["/*/*"]))
            .await
            .unwrap();
        if r.status == 200 {
            stored += 1;
        } else {
            assert_eq!(answer(&r), (400, "invalid_params".into()), "keep {i}");
        }
        // Chain: the next keep is of the signature just kept, at its pointer.
        at = entity_hash::invariant_signature_path(w.caller.peer_id().as_str(), &target);
        match w.li.get(&at) {
            Some(sig) => target = sig,
            None => break,
        }
    }
    assert_eq!(
        stored, 1,
        "one store, then every self-chained keep is refused"
    );
}

/// ⛔ An order row fails TWO steps and asserts one answer. Signer ≠ author AND
/// no `get` on P → the request check (400) answers, not the reach (403). No
/// `get` on P AND T not bound at P → the reach (403) answers, never the 404:
/// a caller that may not read P learns nothing about what is bound there.
#[tokio::test]
async fn the_order_request_then_path_then_signer_then_bytes_then_reach_then_held() {
    let w = World::new();
    let h = w.handler(tree_bound());
    let t = w.bind("app/doc", "t");
    let stranger = Keypair::from_seed([0x64; 32]);
    let r = h
        .handle(&w.ctx(w.request(&stranger, t), &[w.p("app/doc")], &["other/*"]))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (400, "invalid_params".into()),
        "signer before reach"
    );

    let unbound = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("u"))).unwrap();
    let uh = unbound.content_hash;
    let r = h
        .handle(&w.ctx(w.request(&w.caller, uh), &[w.p("app/doc")], &["other/*"]))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (403, "capability_denied".into()),
        "reach before held"
    );

    // Two concrete targets → the one-path check, before signer and reach.
    let r = h
        .handle(&w.ctx(
            w.request(&stranger, t),
            &[w.p("app/doc"), w.p("app/other")],
            &["other/*"],
        ))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (400, "ambiguous_resource".into()),
        "path before signer"
    );
}

/// The production wiring: a built peer's signature handler resolves
/// `system/tree`'s bound itself, and a legitimate remote keep stores.
#[tokio::test]
async fn a_built_peer_resolves_the_tree_bound_and_admits_a_legitimate_keep() {
    let local = Keypair::from_seed([0x65; 32]);
    let caller = Keypair::from_seed([0x66; 32]);
    let peer = entity_peer::PeerBuilder::new()
        .keypair(Keypair::from_seed([0x65; 32]))
        .build()
        .unwrap();
    let pid = local.peer_id().to_string();
    let shared = peer.shared();
    let e = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("t"))).unwrap();
    let t = shared.content_store.put(e).unwrap();
    let at = format!("/{pid}/app/doc");
    shared.location_index.set(&at, t);
    let handler = shared
        .handler_registry
        .get(&format!("/{pid}/system/signature"))
        .expect("the signature handler is registered");

    let w = World {
        local,
        caller,
        cs: shared.content_store.clone(),
        li: shared.pipeline.clone(),
        retentions: Arc::new(Retentions::new()),
    };
    let r = handler
        .handle(&w.ctx(
            w.request(&w.caller, t),
            std::slice::from_ref(&at),
            &["app/*"],
        ))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{:?}", answer(&r));
    let r = handler
        .handle(&w.ctx(w.request(&w.caller, t), &[at], &["other/*"]))
        .await
        .unwrap();
    assert_eq!(answer(&r), (403, "capability_denied".into()), "control");
}

/// ⛔ **K-59: `system/tree`'s serve bound that cannot be READ refuses the keep
/// `500 storage_error`.** The synchronous resolver read an unreadable manifest
/// as *no manifest*, resolved the compiled handler alone, and checked the reach
/// under its compiled `max_scope` instead of the operator's.
#[tokio::test]
async fn a_tree_bound_whose_manifest_cannot_be_read_is_a_storage_error() {
    let local = Keypair::from_seed([0x67; 32]);
    let caller = Keypair::from_seed([0x68; 32]);
    let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let peer = entity_peer::PeerBuilder::new()
        .keypair(Keypair::from_seed([0x67; 32]))
        .content_store(store.clone())
        .build()
        .unwrap();
    let pid = local.peer_id().to_string();
    let shared = peer.shared();
    let e = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("t"))).unwrap();
    let t = shared.content_store.put(e).unwrap();
    let at = format!("/{pid}/app/doc");
    shared.location_index.set(&at, t);
    let handler = shared
        .handler_registry
        .get(&format!("/{pid}/system/signature"))
        .expect("the signature handler is registered");
    let w = World {
        local,
        caller,
        cs: shared.content_store.clone(),
        li: shared.pipeline.clone(),
        retentions: Arc::new(Retentions::new()),
    };
    let keep = || {
        w.ctx(
            w.request(&w.caller, t),
            std::slice::from_ref(&at),
            &["app/*"],
        )
    };
    assert_eq!(
        handler.handle(&keep()).await.unwrap().status,
        200,
        "control"
    );

    let manifest = shared
        .location_index
        .get(&format!("/{pid}/system/tree"))
        .expect("system/tree's manifest is bound");
    store.make_unreadable(manifest);
    let r = handler.handle(&keep()).await.unwrap();
    assert_eq!(answer(&r), (500, "storage_error".into()));
}

/// A world whose index's waiting reads fail under `app/` (its synchronous
/// reads still answer): a medium that cannot answer, seen by the form that can
/// say so.
fn unreadable_under_app() -> World {
    let mut w = World::new();
    let inner = Arc::new(entity_store::testing::UnreadableUnder::new(w.p("app/")));
    w.li = entity_store::Unhooked::over(inner);
    w
}

/// ⛔ Step 4: **a remote keep whose step 6 cannot read the binding at P is
/// `500 storage_error`**, never `404 target_not_held` — which tells the caller
/// the peer does not hold what it may well hold (§6.7.6 item 2). Driven
/// through the handler with the inbound wire context; control on a readable
/// index of the same shape.
#[tokio::test]
async fn a_remote_keep_whose_binding_cannot_be_read_is_a_storage_error() {
    let w = World::new();
    let t = w.bind("app/doc", "t");
    let r = w
        .handler(tree_bound())
        .handle(&w.ctx(w.request(&w.caller, t), &[w.p("app/doc")], &["app/*"]))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "control: {:?}", answer(&r));

    let w = unreadable_under_app();
    let t = w.bind("app/doc", "t");
    let r = w
        .handler(tree_bound())
        .handle(&w.ctx(w.request(&w.caller, t), &[w.p("app/doc")], &["app/*"]))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (500, "storage_error".into()),
        "a binding that could not be read was answered as not held"
    );
    assert!(!pointer_bound(&w, &w.caller, &t), "and nothing was kept");
}

/// ⛔ Step 4: **a local keep whose *is it held* scan fails is `500
/// storage_error`**, never `404 target_not_held` and never kept: the handler
/// keeps through `keep_signature_async`, whose held check scans the index to
/// the end or says it could not.
#[tokio::test]
async fn a_local_keep_whose_held_check_cannot_read_is_a_storage_error() {
    let local_ctx = |w: &World, params: Entity| {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("operation"),
                entity_ecf::text("keep"),
            )])),
        )
        .unwrap();
        HandlerContext::builder(execute, params)
            .pattern(format!("/{}/system/signature", w.pid()))
            .operation("keep")
            .included(HashMap::new())
            .build()
    };
    let w = World::new();
    let t = w.bind("app/doc", "t");
    let r = w
        .handler(tree_bound())
        .handle(&local_ctx(&w, w.request(&w.local, t)))
        .await
        .unwrap();
    assert_eq!(r.status, 200, "control: {:?}", answer(&r));

    let w = unreadable_under_app();
    let t = w.bind("app/doc", "t");
    let r = w
        .handler(tree_bound())
        .handle(&local_ctx(&w, w.request(&w.local, t)))
        .await
        .unwrap();
    assert_eq!(
        answer(&r),
        (500, "storage_error".into()),
        "a held check that could not read the index was answered as not held"
    );
    assert!(!pointer_bound(&w, &w.local, &t), "and nothing was kept");
}

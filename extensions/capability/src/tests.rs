// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use super::*;
use entity_capability::{canonicalize, CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::{HandlerContext, STATUS_BAD_REQUEST, STATUS_FORBIDDEN, STATUS_OK};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use std::sync::Arc;

fn make_handler() -> (
    CapabilityHandler,
    Keypair,
    Hash,
    String,
    Arc<dyn ContentStore>,
) {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = Hash::compute(entity_crypto::TYPE_PEER, &identity_entity.data);
    let pid = kp.peer_id().as_str().to_string();
    let handler = CapabilityHandler::new(
        store.clone(),
        li,
        pid.clone(),
        identity_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    );
    (handler, kp, identity_hash, pid, store)
}

fn caller_cap_tree_get_all(local_pid: &str, identity_hash: Hash) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", local_pid)]),
            operations: IdScope::new(vec!["get".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: Hash::compute("system/peer", &[1, 2, 3]),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// ⛔ **A caller whose token covers everything — for rows whose subject is NOT
/// S-15's bound** (revision 14).
///
/// ⚠ **S-15 made the fixture's choice of caller load-bearing at `configure`,
/// and that is worth stating.** `caller_cap_tree_get_all` grants
/// `system/tree get/put` on `data/*`; a `configure` writing any wider entry is
/// now `403 scope_exceeds_authority` under rule 1 — correctly. A row about the
/// P-2 readability ladder, or about pattern derivation, then fails for a reason
/// that has nothing to do with its subject. **Rows that mean to measure the
/// bound say so; rows that do not use this.**
fn wide_caller_cap(identity_hash: Hash) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: entity_capability::unrestricted_handler_scope(),
        granter: Granter::single(identity_hash),
        grantee: caller_author_hash(),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn request_params(grants: &[GrantEntry]) -> Entity {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("grants"),
        entity_ecf::Value::Array(arr),
    )]));
    Entity::new("system/capability/request", data).unwrap()
}

fn revocation_params(token: Hash) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("token"),
        entity_ecf::Value::Bytes(token.to_bytes().to_vec()),
    )]));
    Entity::new("system/capability/revoke-request", data).unwrap()
}

fn delegate_params(parent: Hash, grants: &[GrantEntry]) -> Entity {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (
            entity_ecf::text("parent"),
            entity_ecf::Value::Bytes(parent.to_bytes().to_vec()),
        ),
    ]));
    Entity::new("system/capability/delegate-request", data).unwrap()
}

fn make_ctx(
    op: &str,
    params: Entity,
    caller: Option<CapabilityToken>,
    author: Hash,
    resource: Option<entity_capability::ResourceTarget>,
) -> HandlerContext {
    let exec_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("operation"),
        entity_ecf::text(op),
    )]));
    let execute = Entity::new("system/protocol/execute", exec_data).unwrap();
    let mut b = HandlerContext::builder(execute, params)
        .pattern("system/capability".to_string())
        .operation(op.to_string())
        .author(author);
    if let Some(c) = caller {
        // ⛔ **An inbound wire EXECUTE sets BOTH, and S-15 made that matter
        // here.** `caller_capability` is attribution; `principal_capability` is
        // §6.8 row 1's authority, and they are equal only on this dispatch kind
        // — which is what this fixture models. `configure` and `register` now
        // read the principal to bound what they mint, so a fixture setting only
        // the first measures a context production cannot produce.
        b = b
            .caller_capability(c.clone())
            .capability_hash(c.to_entity().expect("caller cap entity").content_hash)
            .principal_capability(c);
    } else {
        // ⛔ **No caller capability means THE PEER'S OWN ACT, and §6.8 row 3 is
        // what that is.** A dispatch with no authority at all is not a wire
        // EXECUTE — `verify_request` refuses one — it is `Peer::execute`, the
        // process holding the keypair acting as itself.
        //
        // ⚠ **S-15 is what forced this to be stated.** Before revision 14 a
        // `configure` with no authority wrote an entry, so the fixture never
        // had to say which dispatch kind it was modelling and `None` read as
        // *"this row does not care about capabilities"*. It does now: the peer's
        // own act writes an entry with no `parent` and no `expires_at`, and a
        // caller's act writes one bounded by its token. Rows about pattern
        // derivation and the write path belong on the first.
        b = b.peer_root(true);
    }
    if let Some(r) = resource {
        b = b.resource_target(r);
    }
    b.build()
}

fn caller_author_hash() -> Hash {
    Hash::compute("system/peer", &[1, 2, 3])
}

/// ⛔ **A capability that covers the MARKER PATH a `revoke` writes** (revision
/// 13's F94; revision 14 S-7: *"`revoke`'s resource is the marker it writes …
/// so a grant's `resources` bound what it may revoke"*).
///
/// ⚠ **This is why every revoke row below had to change, and it is the
/// finding.** Through revision 12 a grant covering `system/capability:revoke`
/// on *any* resource revoked *anything*, because the target rides in `params`
/// and the dispatcher's resource dimension therefore saw nothing to check. Our
/// fixtures presented no resource at all and were green.
fn revoke_authority(local_pid: &str, identity_hash: Hash, grantee: Hash) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/capability".into()]),
            resources: PathScope::new(vec![format!(
                "/{local_pid}/system/capability/revocations/*"
            )]),
            operations: IdScope::new(vec!["revoke".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee,
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// The capability handler's own serve bound — what keystone's revision-14
/// table gives `system/capability`: `put` on `system/capability/{policy,
/// revocations}/*` and the signature slots.
///
/// ⚠ **Row 1 is the caller's capability AND the serve bound, both** (§6.8), so
/// a revoke fixture that supplies only the first refuses with `NoCeiling` —
/// which reads exactly like a capability problem.
fn capability_serve_bound(local_pid: &str) -> entity_capability::ServeBound {
    let grant = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::new(vec![
                format!("/{local_pid}/system/capability/revocations/*"),
                format!("/{local_pid}/system/capability/policy/*"),
            ]),
            operations: IdScope::all(),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(Hash::compute("system/peer", &[7, 7, 7])),
        grantee: Hash::compute("system/peer", &[7, 7, 7]),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    entity_capability::ServeBound::for_handler(None, &grant)
}

/// ⛔ **F2 (`-41-C`): a `configure` at a caller's request is authorized on
/// the path it writes, `system/capability/policy/{peer_pattern}`, as `revoke`
/// is on its marker.** So a configure fixture owes what a revoke fixture owes:
/// row 1's ceiling, and the granter's `system/peer` in `included` (PR-8's
/// frame; see `revoke_ctx`). Without them the row refuses with `NoCeiling` or
/// an unresolvable granter, which reads as a scope problem.
fn as_configurer(mut ctx: HandlerContext, local_pid: &str, kp: &Keypair) -> HandlerContext {
    ctx.serve_bound = Some(capability_serve_bound(local_pid));
    let me = kp.peer_entity().unwrap();
    ctx.included.insert(me.content_hash, me);
    ctx
}

/// `cap` plus `configure` on every policy entry of this peer — the authority
/// F2 asks of a caller that means to write one.
fn plus_configure(mut cap: CapabilityToken, local_pid: &str) -> CapabilityToken {
    cap.grants.push(GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/capability".into()]),
        resources: PathScope::new(vec![format!("/{local_pid}/system/capability/policy/*")]),
        operations: IdScope::new(vec!["configure".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    });
    cap
}

/// A `revoke` context carrying row 1's two authorities and an optional
/// `included` set.
///
/// ⛔ **`granter_peer` IS NOT OPTIONAL, and leaving it out is a 403 that names
/// the wrong thing.** PR-8 canonicalizes the principal's `resources` against
/// **its own granter's** `peer_id`, and `check_caller_path` resolves that
/// granter through `ctx.included` **only** — not the store. A fixture that
/// omits the granter's `system/peer` refuses with *"capability granter is
/// unresolvable — cannot evaluate path scope"*, which reads as a scope problem
/// and is a carriage problem. Fail-closed is correct (guessing `local` is the
/// escalation PR-8 exists to prevent); the fixture rule is the cost.
fn revoke_ctx(
    target: Hash,
    local_pid: &str,
    identity_hash: Hash,
    granter_peer: Entity,
    authority: Option<CapabilityToken>,
    extra_included: Option<std::collections::HashMap<Hash, Entity>>,
) -> HandlerContext {
    let exec_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("operation"),
        entity_ecf::text("revoke"),
    )]));
    let execute = Entity::new("system/protocol/execute", exec_data).unwrap();
    let mut included = extra_included.unwrap_or_default();
    included.insert(granter_peer.content_hash, granter_peer);
    let authority = authority
        .unwrap_or_else(|| revoke_authority(local_pid, identity_hash, caller_author_hash()));
    HandlerContext::builder(execute, revocation_params(target))
        .pattern("system/capability".to_string())
        .operation("revoke".to_string())
        .author(caller_author_hash())
        .serve_bound(capability_serve_bound(local_pid))
        .principal_capability(authority.clone())
        .caller_capability(authority)
        .included(included)
        .build()
}

/// The marker bound at `target`'s path, decoded, or `None`.
async fn bound_marker(
    handler: &CapabilityHandler,
    store: &std::sync::Arc<dyn entity_store::ContentStore>,
    local_pid: &str,
    target: &Hash,
) -> Option<Entity> {
    let path = format!(
        "/{}/system/capability/revocations/{}",
        local_pid,
        hex_of(target)
    );
    let h = handler.location_index.get(&path)?;
    store.load(&h).await.unwrap()
}

/// `expires_at` on a decoded marker — expected ABSENT at revision 13 onward.
fn marker_expires_at(marker: &Entity) -> Option<u64> {
    let value: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).ok()?;
    value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("expires_at"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok())
}

#[tokio::test]
async fn request_returns_attenuated_grant_with_included_token() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash);

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK, "request should succeed");
    assert_eq!(res.result.entity_type, "system/capability/grant");
    assert_eq!(
        res.included.len(),
        3,
        "included should carry token, signature, identity"
    );
    let token_entities: Vec<_> = res
        .included
        .values()
        .filter(|e| e.entity_type == "system/capability/token")
        .collect();
    assert_eq!(token_entities.len(), 1);
    let token = CapabilityToken::from_entity(token_entities[0]).unwrap();
    assert_eq!(token.granter.as_single().copied(), Some(identity_hash));
    assert_eq!(token.grantee, caller_author_hash());
    assert!(token.parent.is_none(), "request mints peer-rooted token");
}

#[tokio::test]
async fn request_rejects_scope_exceeding_caller() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash);

    // Asking for write on /other-peer/* is not covered by caller's tree:get/put on /pid/data/*
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["/some-other-peer/secret/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_FORBIDDEN);
    assert_eq!(res.result.entity_type, "system/protocol/error");
}

#[tokio::test]
async fn request_without_caller_capability_is_unauthenticated() {
    let (handler, _kp, _identity_hash, _pid, _store) = make_handler();
    let ctx = make_ctx(
        "request",
        request_params(&[GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["data/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }]),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 401);
}

#[tokio::test]
async fn delegate_attenuates_caller_held_parent() {
    // V7.62 §6.2: delegate v1 is self-attenuation only. Auth check is
    // `parent.grantee == caller's authenticated identity` — direct hold,
    // not granter-based. We mint a parent for the caller via `request`,
    // then call `delegate` carrying parent in the delegate-request params.
    //
    // Closeout F1: caller MUST be the local peer (same-peer-only). The
    // request + delegate authors are both `identity_hash` (the handler's
    // own peer identity), which is the only chain shape that verifies
    // under §5.5 since the handler signs with its own keypair.
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let caller = caller_cap_tree_self(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        identity_hash,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    let token_entity = res
        .included
        .values()
        .find(|e| e.entity_type == "system/capability/token")
        .unwrap()
        .clone();
    let parent_hash = token_entity.content_hash;
    assert!(store.load(&parent_hash).await.unwrap().is_some());

    let del_ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &req_grants),
        None,
        identity_hash,
        None,
    );
    let del_res = handler.handle(&del_ctx).await.unwrap();
    assert_eq!(del_res.status, STATUS_OK, "delegate should succeed");
    // Find the actual LEAF child (the one with parent = parent_hash) —
    // .included now carries the full parent-chain bundle per V7.62
    // §6.2 result-envelope, so iteration order isn't guaranteed.
    let child = del_res
        .included
        .values()
        .find(|e| {
            e.entity_type == "system/capability/token"
                && CapabilityToken::from_entity(e)
                    .map(|t| t.parent == Some(parent_hash))
                    .unwrap_or(false)
        })
        .expect("leaf child token present in delegate response");
    let child_token = CapabilityToken::from_entity(child).unwrap();
    assert_eq!(child_token.parent, Some(parent_hash));
    assert_eq!(
        child_token.granter.as_single().copied(),
        Some(identity_hash)
    );
    assert_eq!(child_token.grantee, identity_hash);
}

#[tokio::test]
async fn delegate_rejects_remote_caller_with_501() {
    // V7.62 closeout F1: cross-peer self-attenuation is structurally
    // underspecified (§5.5 requires the child's `granter` to sign, but
    // the handler cannot sign with a remote caller's keypair). v1 scopes
    // `delegate` to same-peer-only and returns 501 unsupported_operation
    // (not 403 — this is a missing-mechanism case, not a missing-
    // authority case). Mint a parent for the remote caller via store
    // injection (since `request` would itself hit 501 on a cross-peer
    // delegate path — but request still works cross-peer); call delegate
    // with a remote author; expect 501.
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let remote_author = caller_author_hash();
    let parent_token = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: remote_author,
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let parent_hash = store.put(parent_token.to_entity().unwrap()).unwrap();

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let del_ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &req_grants),
        None,
        remote_author,
        None,
    );
    let res = handler.handle(&del_ctx).await.unwrap();
    assert_eq!(res.status, 501);
    // The error body must signal `unsupported_operation` (not a 403-style
    // scope failure), so the SDK routes the caller to local
    // self-attenuation rather than re-requesting with a wider cap.
    let text = String::from_utf8_lossy(&res.result.data);
    assert!(
        text.contains("unsupported_operation"),
        "expected unsupported_operation marker, got: {text}"
    );
}

fn caller_cap_tree_self(local_pid: &str, identity_hash: Hash) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", local_pid)]),
            operations: IdScope::new(vec!["get".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: identity_hash,
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

#[tokio::test]
async fn delegate_rejects_non_holder() {
    // V7.62 §6.2: parent.grantee MUST equal caller's authenticated
    // identity. A same-peer caller (F1 gate passes) who does NOT directly
    // hold the parent still gets 403 scope_exceeds_authority — even if
    // the parent is in the store.
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let other_grantee = Hash::compute("system/peer", &[7, 7, 7]);
    let parent_for_other = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: other_grantee,
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let parent_hash = store.put(parent_for_other.to_entity().unwrap()).unwrap();

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let del_ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &req_grants),
        None,
        identity_hash,
        None,
    );
    let res = handler.handle(&del_ctx).await.unwrap();
    assert_eq!(res.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn delegate_response_includes_parent_chain() {
    // V7.62 §6.2 result-envelope: included MAY carry the full
    // authority-chain bundle for cross-peer dispatch. After issuing a
    // parent via `request`, a `delegate` call should include both the
    // child token + sig + granter AND the parent token + sig.
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_self(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];

    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        identity_hash,
        None,
    );
    let req_res = handler.handle(&req_ctx).await.unwrap();
    let parent_token = req_res
        .included
        .values()
        .find(|e| e.entity_type == "system/capability/token")
        .unwrap()
        .clone();
    let parent_hash = parent_token.content_hash;

    // The HOLDER carries the parent's chain (C §2 item 3a: *"the holder of a
    // capability keeps its links' signatures … so that it can bundle them
    // when the chain leaves it"*). `request` no longer writes the minted
    // signature at a pointer — the token is returned, not held here — so the
    // parent's signature reaches this bundle only because it is carried.
    let mut del_ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &req_grants),
        None,
        identity_hash,
        None,
    );
    del_ctx.included = req_res.included.clone();
    let del_res = handler.handle(&del_ctx).await.unwrap();
    assert_eq!(del_res.status, STATUS_OK);

    // The bundle must contain both tokens (leaf + parent).
    let tokens: Vec<_> = del_res
        .included
        .values()
        .filter(|e| e.entity_type == "system/capability/token")
        .collect();
    assert_eq!(tokens.len(), 2, "leaf + parent token both in included");
    assert!(del_res.included.contains_key(&parent_hash));

    // Parent's signature: located in the carried `included` by its fields.
    let sigs: Vec<_> = del_res
        .included
        .values()
        .filter(|e| e.entity_type == "system/signature")
        .collect();
    assert!(
        sigs.len() >= 2,
        "leaf sig + parent sig both expected in included, got {}",
        sigs.len()
    );
}

#[tokio::test]
async fn revoke_writes_marker_for_peer_issued_token() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    let token_entity = res
        .included
        .values()
        .find(|e| e.entity_type == "system/capability/token")
        .unwrap()
        .clone();
    let token_hash = token_entity.content_hash;
    let _ = store.load(&token_hash).await.unwrap().unwrap();

    let rev_ctx = revoke_ctx(
        token_hash,
        &pid,
        identity_hash,
        kp.peer_entity().unwrap(),
        None,
        None,
    );
    let rev_res = handler.handle(&rev_ctx).await.unwrap();
    assert_eq!(rev_res.status, STATUS_OK, "{:?}", rev_res.result);
    // ⛔ **`revoke` ANSWERS THE MARKER** — revision 12 deleted `revoke-result`.
    // Through revision 11 this asserted `system/capability/revoke-result` with
    // `{path, record}`; the marker is the result now, and the caller computes
    // the path.
    assert_eq!(
        rev_res.result.entity_type, "system/capability/revocation",
        "revision 12: revoke answers the marker, not a `{{path, record}}` wrapper"
    );
    assert!(
        rev_res
            .included
            .values()
            .any(|e| e.entity_type == "system/capability/revocation"),
        "the marker also rides in `included`, keyed by its hash, so a caller that \
         resolves by hash finds it"
    );

    let marker = bound_marker(&handler, &store, &pid, &token_hash)
        .await
        .expect("a 200 means the marker is bound");
    assert_eq!(marker.entity_type, "system/capability/revocation");
    // ⛔ **No `expires_at`** — revision 13 deleted the marker's lifetime:
    // *"Discarding a marker when the chain it cancels expires revives that
    // chain if the clock is set back."*
    assert_eq!(
        marker_expires_at(&marker),
        None,
        "revision 13 deleted the marker's `expires_at`; a marker is kept, as landed"
    );
}

/// ⛔ **A REVOKE OF A HASH THIS PEER CANNOT RESOLVE IS NOW RECORDED `[MUST]`**
/// (revisions 12 and 13; the lifetime predicate and `404 target_unresolved`
/// are deleted).
///
/// ⚠ **THIS ROW HAS NOW INVERTED THREE TIMES IN FOUR REVISIONS, and that is
/// the finding — not any one of its verdicts.**
///
/// | revision | verdict on a revoke of a bare, unresolvable hash |
/// |---|---|
/// | landed … 8 | **200**, marker bound permanently (a case-(a) marker is `revoke`'s own authorized effect) |
/// | 9 | **200 `cached: true`** — held in a bounded cache, because the permanent form let any fresh identity write permanent markers |
/// | 10 | **404 `target_unresolved`** — because the cache was fail-open by construction |
/// | **12–14** | **200**, marker bound — the quota it bounded is gone, so there is nothing to protect |
///
/// Each inversion closed a real defect, and each left the previous assertion in
/// this file reading as a **specification quote**. The quote is the half that
/// goes stale, so every one above is dated.
///
/// ⛔ **What bounds this now is the RESOURCE, not the target's resolvability.**
/// Revision 14's answer to *"a stranger writes permanent markers"* is that the
/// operator's `resources` have to cover the marker path at all — see the row
/// below, which is the new gate and the one that would catch a seat that
/// skipped F94.
#[tokio::test]
async fn a_revoke_of_a_hash_that_resolves_to_no_chain_here_is_recorded() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    let token_hash = Hash::compute("system/capability/token", &[9, 9, 9]);

    let res = handler
        .handle(&revoke_ctx(
            token_hash,
            &pid,
            identity_hash,
            kp.peer_entity().unwrap(),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        res.status, STATUS_OK,
        "revisions 12–13 deleted the lifetime predicate and `404 target_unresolved`: a \
         revoke this peer's caller is authorized to make records a marker, resolvable \
         target or not. Got {:?}",
        res.result
    );
    let marker = bound_marker(&handler, &store, &pid, &token_hash)
        .await
        .expect("the marker is bound for an unresolvable target too");
    assert_eq!(
        marker_expires_at(&marker),
        None,
        "and it is permanent, which is what revision 14 §0.4 wants: *a marker is kept, \
         as landed*"
    );
}

/// ⛔ **A REVOKE WHOSE `resources` DO NOT COVER THE MARKER PATH IS `403
/// capability_denied` `[MUST]`** (revision 13's F94; revision 14 S-7).
///
/// > *"`revoke`'s resource is the marker it writes,
/// > `system/capability/revocations/{hex(target)}`, so a grant's `resources`
/// > bound what it may revoke as they bound every other write."*
///
/// ⛔ **The dispatcher cannot catch this and that is the whole of F94.** The
/// target rides in `params`, not in the EXECUTE's `resource`, so §5.2's
/// resource dimension has nothing to match and a grant covering
/// `system/capability:revoke` on **any** resource revoked **anything**. Every
/// revoke fixture in this file presented no resource at all and was green under
/// revision 12.
///
/// ⚠ **The admit twin is every other row here**, each of which presents
/// `revoke_authority` covering `revocations/*`. Without one this row passes for
/// a handler that refuses every revoke.
#[tokio::test]
async fn a_revoke_outside_the_callers_resources_is_denied() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    let token_hash = Hash::compute("system/capability/token", &[4, 4, 4]);

    // `revoke` on the handler, but `resources` naming somebody else's subtree.
    let narrow = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/capability".into()]),
            resources: PathScope::new(vec![format!("/{pid}/data/*")]),
            operations: IdScope::new(vec!["revoke".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: caller_author_hash(),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    let res = handler
        .handle(&revoke_ctx(
            token_hash,
            &pid,
            identity_hash,
            kp.peer_entity().unwrap(),
            Some(narrow),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        res.status, 403,
        "a grant that does not cover `system/capability/revocations/…` may not revoke"
    );
    assert_eq!(
        result_code(&res),
        "capability_denied",
        "S-7 names the dispatch check's code, replacing `scope_exceeds_authority` — \
         which is the code for a MINT that exceeds its caller, not for a refused write"
    );
    assert!(
        bound_marker(&handler, &store, &pid, &token_hash)
            .await
            .is_none(),
        "a refused revoke records nothing"
    );
}

/// ⛔ **THE ADMIT TWIN OF `a_revoke_outside_the_callers_resources_is_denied`,
/// AND ITS ABSENCE IS THE FINDING** (revision 13's F94).
///
/// A grant whose `resources` cover the marker path — and **whose operation is
/// `revoke`** — revokes.
///
/// ⛔ **Why this row exists: the deny arm passed while the check was wrong.**
/// The first implementation of F94 asked `check_caller_path` for operation
/// **`put`**. S-7 moves the *resource* to the marker path; it does not change
/// the operation. So a grant covering `system/capability:revoke` on
/// `…/revocations/*` — the exact shape the rule is about — was **refused**, and
/// every deny-direction row still passed, because a check that refuses
/// everything refuses the thing a deny row asks it to refuse.
///
/// go's `revocation_resource_not_covering_marker_denied` has both arms and
/// caught it. **`AGENTS.md`'s rule is that every deny row owes an admit twin;
/// this is the twin that was missing, written down as a row rather than as a
/// resolution.**
///
/// ⚠ **And it took four diagnostic cycles for a second reason worth
/// recording**: the comment claiming the fix landed and the code did not. A
/// string replacement matched the surrounding prose and not the call, so the
/// site read `"put"` under a paragraph explaining why it must be `"revoke"`.
/// **A comment is not an enforcement point, and a comment that asserts a fix is
/// worse than none** — it is why the instrumented `direct=` probe, which
/// recomputed the check from the logged inputs, was what finally separated the
/// two.
#[tokio::test]
async fn a_revoke_inside_the_callers_resources_is_admitted() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    let token_hash = Hash::compute("system/capability/token", &[5, 5, 5]);

    // go's exact shape: handlers `system/capability`, resources the marker
    // subtree, operations **`revoke`** — not `put`.
    let authority = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/capability".into()]),
            resources: PathScope::new(vec![format!("/{pid}/system/capability/revocations/*")]),
            operations: IdScope::new(vec!["revoke".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: caller_author_hash(),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    let res = handler
        .handle(&revoke_ctx(
            token_hash,
            &pid,
            identity_hash,
            kp.peer_entity().unwrap(),
            Some(authority),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        res.status,
        STATUS_OK,
        "a grant covering `system/capability:revoke` on the marker subtree MUST revoke — \
         this is the arm the deny row cannot see. Got {} {}",
        res.status,
        result_code(&res)
    );
    assert!(
        bound_marker(&handler, &store, &pid, &token_hash)
            .await
            .is_some(),
        "and the marker is bound"
    );
}

/// ⛔ **A REVOKE PRESENTING THE TARGET'S CHAIN STILL BINDS, and the marker
/// carries NO LIFETIME** (revisions 12–13).
///
/// This row used to be the remedy half of the `404`: *"the revoker's remedy is
/// to present the chain."* There is no `404` to remedy any more, so what it
/// pins now is narrower and still worth pinning — a carried chain changes
/// nothing about the marker, because the marker no longer records anything
/// derived from the chain.
///
/// ⚠ **It used to assert `expires_at == 1_900_000_000_000`** (the chain's
/// earliest) **and a `{path, record}` result**. Both are gone. Keeping the row
/// with its assertions inverted is deliberate: a seat that still computes a
/// chain-derived expiry is not conformant, and nothing else here would say so.
#[tokio::test]
async fn a_revoke_presenting_the_chain_binds_a_marker_with_no_lifetime() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    store.put(kp.peer_entity().unwrap()).unwrap();

    let token = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: caller_author_hash(),
        parent: None,
        created_at: 1,
        expires_at: Some(1_900_000_000_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let token_entity = token.to_entity().unwrap();
    let token_hash = token_entity.content_hash;
    let sig = entity_types::SignatureData {
        target: token_hash,
        signer: identity_hash,
        signature: kp.sign(&token_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();

    let mut included = std::collections::HashMap::new();
    included.insert(token_hash, token_entity);
    included.insert(sig.content_hash, sig);
    included.insert(
        kp.peer_entity().unwrap().content_hash,
        kp.peer_entity().unwrap(),
    );

    let res = handler
        .handle(&revoke_ctx(
            token_hash,
            &pid,
            identity_hash,
            kp.peer_entity().unwrap(),
            None,
            Some(included),
        ))
        .await
        .unwrap();
    assert_eq!(res.status, STATUS_OK, "{:?}", res.result);
    assert_eq!(
        res.result.entity_type, "system/capability/revocation",
        "the marker is the result (revision 12 deleted `revoke-result`)"
    );
    let marker = bound_marker(&handler, &store, &pid, &token_hash)
        .await
        .expect("marker bound");
    assert_eq!(
        marker_expires_at(&marker),
        None,
        "⛔ the chain's earliest `expires_at` is NOT copied onto the marker any more — \
         revision 13 deleted the field. A seat still walking the chain for a lifetime is \
         doing work the text withdrew."
    );
}

// ⛔ **`a_markers_expiry_is_the_earliest_on_the_targets_chain_not_the_leafs`
// IS DELETED** — revision 13 deleted the marker's `expires_at`, so there is no
// lifetime to be the earliest of.
//
// ⭐ **Its fixture design is the thing to keep, and it generalizes.** The row
// was driven on a chain whose **leaf outlives its parent**, because go pointed
// out that *"a valid chain's earliest is always its leaf's"* — so a fixture
// where the leaf expires first passes for an implementation that reads
// `token.expires_at` and never walks the chain at all. **A fixture that cannot
// distinguish the implementation from the shortcut is not a test of the rule**,
// and that is true of every chain-walking rule, not just this one.
//
// The replacement assertions — that a marker carries NO `expires_at` — are on
// the two rows above.

/// ⛔ **A REVOCATION IS NEVER REFUSED FOR WANT OF A BUDGET `[MUST]`** (S-7 rev
/// 9; go's row `revocation_never_refused_for_budget`, 1,100 revokes by one
/// identity).
///
/// *"Refusing to record a revocation keeps the revoked authority alive: it is
/// the fail-open direction."* Revisions 4 to 8 answered `429 rate_limited` past
/// a per-party quota, and that was the quota's own failure (go's F-5).
///
/// ⚠ **This row is cheap and it is the one that catches a seat that kept the
/// quota**, which is otherwise invisible: a peer with a generous limit passes
/// every other revocation row.
///
/// ⛔ **THE FIXTURE WAS FORCED TO CHANGE ONCE AND IS KEPT THAT WAY ON
/// PURPOSE.** It originally revoked 1,100 **bare hashes**; revision 10 refused
/// those `404 target_unresolved`, so a seat that had reinstated a quota would
/// have been indistinguishable from a conformant one — **both refusing, for
/// different reasons.** The row was rewritten to drive revokes the peer *can*
/// record, each target a real link this peer granted and signed.
///
/// ⚠ **Revisions 12–13 deleted that `404`, so bare hashes would work again —
/// and the resolvable fixture STAYS.** A row whose subject is *"no limit
/// applies"* must not be able to pass because the request failed earlier for an
/// unrelated reason. Keeping the stronger fixture costs nothing and survives
/// the next inversion of the `404`, which this row has now watched twice.
#[tokio::test]
async fn a_thousand_recordable_revokes_by_one_caller_are_all_accepted() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    store.put(kp.peer_entity().unwrap()).unwrap();

    let base = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: caller_author_hash(),
        parent: None,
        created_at: 1,
        expires_at: Some(1_700_000_000_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    for i in 0..1_100u64 {
        // One root per revoke, distinguished by `created_at`: 1,100 distinct
        // links one holder holds, each resolvable and signed here.
        let token = CapabilityToken {
            created_at: 2 + i,
            ..base.clone()
        };
        let entity = token.to_entity().unwrap();
        let token_hash = entity.content_hash;
        store.put(entity).unwrap();
        let sig = entity_types::SignatureData {
            target: token_hash,
            signer: identity_hash,
            signature: kp.sign(&token_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        // Fixture: the signature at its pointer, written directly — the
        // tokens are not bound, so `keep` would refuse them as not held.
        store.put(sig.clone()).unwrap();
        handler.location_index.set(
            &entity_hash::invariant_signature_path(&pid, &token_hash),
            sig.content_hash,
        );

        let ctx = revoke_ctx(
            token_hash,
            &pid,
            identity_hash,
            kp.peer_entity().unwrap(),
            None,
            None,
        );
        let res = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            res.status, STATUS_OK,
            "revoke #{i} was refused {} — a revocation is never refused for want of a \
             budget, and `429 rate_limited` went with the quota at revision 9. Revision \
             12 then deleted the quota's last remnants, so nothing here counts at all",
            res.status
        );
    }
}

fn policy_entry_params(peer_pattern: &str, grants: &[GrantEntry]) -> Entity {
    policy_entry_params_ttl(peer_pattern, grants, None)
}

fn policy_entry_params_ttl(
    peer_pattern: &str,
    grants: &[GrantEntry],
    ttl_ms: Option<u64>,
) -> Entity {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    let mut fields = vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (
            entity_ecf::text("peer_pattern"),
            entity_ecf::text(peer_pattern),
        ),
    ];
    if let Some(t) = ttl_ms {
        fields.push((
            entity_ecf::text("ttl_ms"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(t)),
        ));
    }
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/capability/policy-entry", data).unwrap()
}

#[tokio::test]
async fn request_rejected_when_exceeds_policy_entry() {
    // V7.62 §6.2: when a policy entry exists for the caller, the request
    // grants MUST be a subset of BOTH the caller's auth cap AND the
    // policy entry. Caller holds tree:get + tree:put on data/*; policy
    // entry permits only tree:get on data/*. Request asks for tree:put
    // — covered by caller, but exceeds policy entry → 403.
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let author = caller_author_hash();
    let author_hex = hex_of(&author);

    let policy_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let cfg_ctx = make_ctx(
        "configure",
        policy_entry_params(&author_hex, &policy_grants),
        None,
        author,
        None,
    );
    assert_eq!(handler.handle(&cfg_ctx).await.unwrap().status, STATUS_OK);

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        author,
        None,
    );
    let res = handler.handle(&req_ctx).await.unwrap();
    assert_eq!(res.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn configure_writes_policy_at_peer_path() {
    let (handler, _kp, _identity_hash, pid, store) = make_handler();
    let peer_hex = "00".to_string() + &"ab".repeat(32);
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "configure",
        policy_entry_params(&peer_hex, &grants),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(res.result.entity_type, "system/capability/policy-entry");

    let path = format!("/{}/system/capability/policy/{}", pid, peer_hex);
    let h = handler.location_index.get(&path).unwrap();
    assert_eq!(
        store.load(&h).await.unwrap().unwrap().entity_type,
        "system/capability/policy-entry"
    );
}

#[tokio::test]
async fn configure_accepts_default_peer_pattern() {
    // V7.62 §6.2 closeout F8: the fallback segment is the literal
    // `default` (renamed from `*` in v7.62 to remove the glyph collision
    // with `*`-as-glob).
    let (handler, _kp, _identity_hash, pid, _store) = make_handler();
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "configure",
        policy_entry_params(entity_capability::POLICY_FALLBACK_SEGMENT, &grants),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    let path = format!(
        "/{}/system/capability/policy/{}",
        pid,
        entity_capability::POLICY_FALLBACK_SEGMENT
    );
    assert!(handler.location_index.get(&path).is_some());
}

#[tokio::test]
async fn configure_rejects_legacy_star_pattern() {
    // V7.62 §6.2 closeout F8: the literal `*` is no longer a valid
    // peer_pattern — `*` is V7's glob glyph everywhere else and is now
    // reserved for that role in this path. Old payloads that send `*`
    // MUST be rejected (and any operator with a pre-rename entry must
    // migrate to `default`).
    let (handler, _kp, _identity_hash, _pid, _store) = make_handler();
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["data/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "configure",
        policy_entry_params("*", &grants),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_BAD_REQUEST);
}

#[tokio::test]
async fn configure_rejects_partial_prefix_pattern() {
    let (handler, _kp, _identity_hash, pid, _store) = make_handler();
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "configure",
        policy_entry_params("00abc*", &grants),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_BAD_REQUEST);
}

// ---------------- V7 §6.2 v7.64 POL-DF conformance vectors ----------------
//
// Per `PROPOSAL-V7-POLICY-DUAL-FORM-PRE-CONFIGURATION.md` §2.7. The dual-form
// resolver tries hex (canonical) → Base58 (pre-config affordance) → default.
// A Base58 hit canonicalizes (writes hex, deletes Base58 — §2.3 SHOULD).

/// Build a `system/peer` entity for a Keypair AND insert it into the store
/// at its content_hash, so the dual-form resolver can recover the peer's
/// Base58 PeerID from the author hash.
fn insert_remote_peer_in_store(kp: &Keypair, store: &Arc<dyn ContentStore>) -> (Hash, String) {
    let entity = kp.peer_entity().expect("peer entity");
    let h = entity.content_hash;
    store.put(entity).expect("put peer entity");
    (h, kp.peer_id().as_str().to_string())
}

/// POL-DF-1: hex-form entry → matches on request.
#[tokio::test]
async fn pol_df_1_hex_form_match() {
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let remote_kp = Keypair::from_seed([200u8; 32]);
    let (remote_hash, _remote_b58) = insert_remote_peer_in_store(&remote_kp, &store);
    let remote_hex = hex_of(&remote_hash);

    let policy_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let cfg_ctx = make_ctx(
        "configure",
        policy_entry_params(&remote_hex, &policy_grants),
        None,
        identity_hash,
        None,
    );
    assert_eq!(handler.handle(&cfg_ctx).await.unwrap().status, STATUS_OK);

    // Request from the remote — author = remote's identity hash. Caller cap
    // grants tree:get on data/*; request asks for tree:get on data/foo —
    // covered by both the cap AND the matched policy entry.
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        remote_hash,
        None,
    );
    let res = handler.handle(&req_ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_OK,
        "hex-form policy entry MUST be honored"
    );
}

/// POL-DF-2: Base58-form entry → matches on request, and canonicalizes.
#[tokio::test]
async fn pol_df_2_base58_form_match_and_canonicalize() {
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let remote_kp = Keypair::from_seed([201u8; 32]);
    let (remote_hash, remote_b58) = insert_remote_peer_in_store(&remote_kp, &store);
    let remote_hex = hex_of(&remote_hash);

    let policy_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let cfg_ctx = make_ctx(
        "configure",
        policy_entry_params(&remote_b58, &policy_grants),
        None,
        identity_hash,
        None,
    );
    assert_eq!(
        handler.handle(&cfg_ctx).await.unwrap().status,
        STATUS_OK,
        "Base58-form `configure` MUST be accepted"
    );

    let b58_path = format!("/{}/system/capability/policy/{}", pid, remote_b58);
    let hex_path = format!("/{}/system/capability/policy/{}", pid, remote_hex);
    assert!(handler.location_index.get(&b58_path).is_some());
    assert!(handler.location_index.get(&hex_path).is_none());

    // Request triggers the lookup → match → canonicalize.
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        remote_hash,
        None,
    );
    let res = handler.handle(&req_ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_OK,
        "Base58-form policy entry MUST be honored"
    );

    // §2.3 canonicalization: hex entry exists; Base58 entry removed.
    assert!(
        handler.location_index.get(&hex_path).is_some(),
        "Base58 → hex canonicalization MUST write the hex entry"
    );
    assert!(
        handler.location_index.get(&b58_path).is_none(),
        "Base58 → hex canonicalization MUST remove the Base58 entry"
    );
}

/// POL-DF-3: hex precedence over Base58 when both exist.
#[tokio::test]
async fn pol_df_3_hex_wins_over_base58() {
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let remote_kp = Keypair::from_seed([202u8; 32]);
    let (remote_hash, remote_b58) = insert_remote_peer_in_store(&remote_kp, &store);
    let remote_hex = hex_of(&remote_hash);

    // Write a permissive Base58-form entry that, if it matched, would allow
    // tree:put. Then write a restrictive hex-form entry — only tree:get.
    let permissive = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into(), "put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let restrictive = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];

    let b58_ctx = make_ctx(
        "configure",
        policy_entry_params(&remote_b58, &permissive),
        None,
        identity_hash,
        None,
    );
    assert_eq!(handler.handle(&b58_ctx).await.unwrap().status, STATUS_OK);

    let hex_ctx = make_ctx(
        "configure",
        policy_entry_params(&remote_hex, &restrictive),
        None,
        identity_hash,
        None,
    );
    assert_eq!(handler.handle(&hex_ctx).await.unwrap().status, STATUS_OK);

    // Now request tree:put — caller cap allows it, but the HEX policy entry
    // restricts to get-only. If the resolver mistakenly picked the Base58
    // entry it would allow put; hex precedence MUST kick in → 403.
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        remote_hash,
        None,
    );
    let res = handler.handle(&req_ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_FORBIDDEN,
        "hex form is canonical — Base58 entry MUST be ignored when hex exists"
    );
}

/// POL-DF-5: no specific entry → `default` applies. (POL-DF-4 canonicalization
/// is already proven by POL-DF-2.)
#[tokio::test]
async fn pol_df_5_default_applies_when_no_specific_entry() {
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let remote_kp = Keypair::from_seed([203u8; 32]);
    let (remote_hash, _remote_b58) = insert_remote_peer_in_store(&remote_kp, &store);

    // Only a `default` entry — get-only.
    let default_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let cfg_ctx = make_ctx(
        "configure",
        policy_entry_params(entity_capability::POLICY_FALLBACK_SEGMENT, &default_grants),
        None,
        identity_hash,
        None,
    );
    assert_eq!(handler.handle(&cfg_ctx).await.unwrap().status, STATUS_OK);

    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        remote_hash,
        None,
    );
    let res = handler.handle(&req_ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_OK,
        "`default` MUST apply when no specific entry"
    );
}

/// POL-DF-6: invalid peer_pattern → 400 invalid_peer_pattern.
#[tokio::test]
async fn pol_df_6_invalid_peer_pattern_rejected() {
    let (handler, _kp, _identity_hash, _pid, _store) = make_handler();
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["data/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];

    // Garbage string — not hex (wrong length), not Base58 (contains
    // disallowed `_`), not `default`.
    let ctx = make_ctx(
        "configure",
        policy_entry_params("not_a_peer_id_pattern", &grants),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_BAD_REQUEST,
        "garbage peer_pattern MUST be rejected with 400"
    );
}

/// POL-DF-7, **INVERTED at `0.8.3.24` (U-2)**: a policy `peer_pattern` hex is
/// an **identity** pointer, and §4.5a item 1a pins an identity entity to the
/// ECFv1-SHA-256 floor *unconditionally* — so there is exactly **one** width,
/// 66, and the 98-char SHA-384 spelling names nothing.
///
/// ⛔ **This row asserted the opposite, and its premise — *"a SHA-384 identity
/// hash is 49 wire bytes → 98 hex chars"* — is false under item 1a** (*"on
/// every connection, whatever the active format, and whatever the peer's home
/// format"*; §4.5a item 4: the authored and floor-derived forms *"are the same
/// bytes"*, so `signature.signer`, a cap's `granter`/`grantee` and **the
/// `{peer_id_hex}` path segment** are *"one value"*). The row is not wrong
/// about the world it was written in: it cites **v7.70** §1.2, and item 1a is
/// **v7.77**. It went stale rather than having been mistaken.
///
/// ⚠ **It was also a cross-impl regression fix, so inverting it deserves the
/// explicit check that the cohort moved too — and it has.** The original
/// docstring records *"the cross-impl bug where a Rust SHA-384 peer rejected a
/// valid canonical SHA-384 `peer_pattern`."* `entity-core-go` now *"accepts
/// only 66 characters, and refuses any other width with `invalid_request`"*,
/// derived independently from the same item-1a reasoning
/// (`ROUTING-2026-10-05-a-…` §3 item 8). Two lineages, one width. `entity-core-py`
/// is unmeasured on this cell and is named in the routed packet.
///
/// ⛔ **And this is where we DEPART from the folded text, deliberately and on
/// the record.** §6.2's U-2 clause as folded says the hex must be *"the
/// **active** format's length"* — 98 on a SHA-384 home — which would require a
/// SHA-384 peer to refuse the only width item 1a can produce, leaving it unable
/// to write any policy entry. The two rules cannot both hold; we implement
/// item 1a, because it is the one that keeps a SHA-384 peer working. Filed in
/// `docs/SPEC-AMBIGUITIES.md` and routed.
#[test]
fn pol_df_7_a_policy_peer_pattern_hex_is_the_identity_floor_width_only() {
    // SHA-256 floor: format byte 0x00 + 32-byte digest = 66 hex chars. The
    // only width an identity pointer has.
    let floor_hex = format!("00{}", "ab".repeat(32));
    assert_eq!(floor_hex.len(), 66);
    assert_eq!(
        classify_peer_pattern(&floor_hex),
        PeerPatternVerdict::Valid,
        "the §4.5a item 1a floor width is the valid one"
    );

    // ⛔ The inverted cell: 98 hex declaring SHA-384 is no longer a peer
    // pattern, because no `system/peer` entity is ever authored at `0x01`.
    let sha384_hex = format!("01{}", "cd".repeat(48));
    assert_eq!(sha384_hex.len(), 98);
    assert_eq!(
        classify_peer_pattern(&sha384_hex),
        PeerPatternVerdict::InvalidRequest,
        "98-hex is outside the three §6.2 forms: §4.5a item 1a authors every identity \
         at the SHA-256 floor, so a `0x01`-prefixed identity pointer names nothing"
    );

    assert_eq!(
        classify_peer_pattern(POLICY_FALLBACK_SEGMENT),
        PeerPatternVerdict::Valid
    );

    // The negatives, all `invalid_request` now — outside the three forms
    // rather than a peer-id in a bad form (P-8's split).
    for (label, bad) in [
        ("unallocated format byte", format!("02{}", "ab".repeat(32))),
        ("98 hex declaring SHA-256", format!("00{}", "ab".repeat(48))),
        ("odd length", "00abc".to_string()),
        (
            "non-hex at the right length",
            format!("00{}", "zz".repeat(32)),
        ),
        ("empty", String::new()),
        // P-8's own cells: a wildcard and a slash are forms, not key types.
        ("wildcard", "*".to_string()),
        ("partial prefix", format!("00{}", "ab".repeat(8))),
        ("a slash", "00ab/cd".to_string()),
        ("uppercase hex", format!("00{}", "AB".repeat(32))),
    ] {
        assert_eq!(
            classify_peer_pattern(&bad),
            PeerPatternVerdict::InvalidRequest,
            "{label} is outside the three §6.2 forms → `invalid_request`, never \
             `invalid_peer_pattern` (a code in no spec) and never \
             `unsupported_key_type` (which claims it IS a peer-id)"
        );
    }
}

/// ⭐ **`C-17` / `X-7` — §6.2's classification ORDER, and the hex test sits
/// above the Base58 test `[MUST]`.**
///
/// ⛔ **Before this, the answer was decided by whether the value happened to
/// contain a `0`.** Base58's alphabet excludes `0`, `O`, `I` and `l`, so a
/// wrong-width lowercase-hex string **with** a `0` failed to Base58-decode and
/// came back `invalid_request`, while one **without** a `0` decoded as some
/// `key_type` and came back `unsupported_key_type`. Two values that are the
/// same mistake, two codes, selected by an incidental property of the digits.
///
/// `"ab"×49` is the value go measured red against us (`poldf_c17_sha384_width_hex_refused`):
/// 98 characters, every one a lowercase hex digit, not a single `0`. §6.2's
/// existing MUST already said `invalid_request` for a hex entry of a
/// non-admitted width; we were answering `unsupported_key_type`, which claims
/// the value is a peer-id in a bad form when hex is **no form at all** in a
/// `peers` scope and a form only at this path.
///
/// ⚠ **The paired `0`-bearing row is the whole point of the test.** The two
/// values below differ only in that one contains `0` digits, and a classifier
/// without step 3 answers them differently. **Mutation (drop the all-hex arm):
/// `"ab"×49` goes red and `"ab"×24 + "0" + "ab"×24` stays green** — which is
/// how the defect hid behind a suite that had nine negative rows for this
/// function, every one of them carrying a `0`.
#[test]
fn pol_df_9_c17_the_hex_test_precedes_the_base58_test() {
    // 98 lowercase hex characters, no `0` anywhere — Base58-decodable.
    let no_zero = "ab".repeat(49);
    assert_eq!(no_zero.len(), 98);
    assert!(!no_zero.contains('0'));
    assert!(
        entity_crypto::PeerId::from(no_zero.as_str())
            .decode()
            .is_ok(),
        "premise: this value DOES Base58-decode, which is why step 4 used to claim it"
    );
    assert_eq!(
        classify_peer_pattern(&no_zero),
        PeerPatternVerdict::InvalidRequest,
        "an all-lowercase-hex value that is not `00` + 64 hex is the HEX form, refused \
         `invalid_request` (§6.2's configure MUST) — step 3 decides it, so step 4 never \
         sees it and cannot call it a bad peer-id"
    );

    // The same mistake, with `0`s in it. Identical verdict, and before X-7 it
    // reached that verdict by a different route entirely (Base58 failure).
    let with_zero = format!("{}0{}", "ab".repeat(24), "ab".repeat(24));
    assert_eq!(with_zero.len(), 97);
    assert!(with_zero.contains('0'));
    assert!(
        entity_crypto::PeerId::from(with_zero.as_str())
            .decode()
            .is_err(),
        "premise: this one does NOT Base58-decode — the `0` is the only difference, and \
         it is what used to select the code"
    );
    assert_eq!(
        classify_peer_pattern(&with_zero),
        PeerPatternVerdict::InvalidRequest,
        "one code for both, whatever the digits happen to be"
    );

    // Step 1 and step 2 still come first, and step 2 reads §1.5's TABLES
    // (`X-5`): a declared-form ML-DSA-65 pattern is accepted at `configure`
    // even though this peer cannot verify ML-DSA-65.
    assert_eq!(
        classify_peer_pattern(POLICY_FALLBACK_SEGMENT),
        PeerPatternVerdict::Valid,
        "step 1 — the literal `default`"
    );
    let mldsa = entity_crypto::synthesize_peer_id_for_fixture(0x03, 0x01, &[0x5au8; 32])
        .as_str()
        .to_string();
    assert_eq!(
        classify_peer_pattern(&mldsa),
        PeerPatternVerdict::Valid,
        "step 2 — a policy `peer_pattern` is judged by §1.5's tables, 'never by which \
         algorithms the peer implements' (§1.5 'Where this binds', X-5)"
    );

    // Step 2 cannot be shadowed by step 3: no canonical form in §1.5's table is
    // 66 characters long (46–48 Base58), so a well-formed entry of either kind
    // lands on its own step.
    assert!(
        !(46..=48).contains(&66usize),
        "the orders cannot overlap — stated as an assertion so a future form that IS \
         66 characters trips here rather than silently taking the hex branch"
    );

    // Step 4 still fires for a value that genuinely is a peer-id in a bad form
    // and is not all-hex — the discriminator that keeps the two codes apart.
    let wrong_form = entity_crypto::synthesize_peer_id_for_fixture(0x03, 0x00, &[0x5au8; 32])
        .as_str()
        .to_string();
    assert!(
        matches!(
            classify_peer_pattern(&wrong_form),
            PeerPatternVerdict::UnsupportedKeyType(_)
        ),
        "step 4 — decodes as a peer-id, wrong form → `unsupported_key_type`, got {:?}",
        classify_peer_pattern(&wrong_form)
    );

    // Step 5 — a `/` is neither a hex digit nor a Base58 character.
    assert_eq!(
        classify_peer_pattern("00ab/cd"),
        PeerPatternVerdict::InvalidRequest,
        "step 5"
    );
}

/// P-8's other half: a value that **does** decode as a peer-id, in a form §1.5
/// does not admit, is `unsupported_key_type` — *"the defect is the form of an
/// identity, and the remedy is present the identity in the form this protocol
/// admits."*
///
/// ⚠ **The two codes are not interchangeable and this is the row that keeps
/// them apart.** Answering `invalid_request` here tells the caller its value is
/// malformed when its *key* is the problem; answering `unsupported_key_type`
/// for the garbage above claims a non-peer-id decoded as one.
#[test]
fn pol_df_8_a_peer_id_in_an_unadmitted_form_is_unsupported_key_type() {
    // ⚠ **A pinned literal, and it has to be.** §1.5's construction gate
    // (0.8.3.21) refuses to MINT this spelling —
    // `PeerId::from_public_key_with_hash_type(.., HASH_TYPE_SHA256)` is an
    // `Err` for Ed25519 — which is the correct stronger posture and means the
    // only way to present the input is as bytes somebody else authored. This
    // is the same value `core/capability`'s `A_SHA` pins: the SHA-256 spelling
    // of the Ed25519 key behind `A_ID`.
    const A_SHA: &str = "2KMCSpFu3JwJeo1rPZ5gvGjLZjGtquTFT962uonUEUinA7";

    // Premise check, so this row cannot pass because the value stopped
    // decoding: it must still DECODE as a peer-id (that is what separates
    // `unsupported_key_type` from `invalid_request`) and still be non-canonical.
    let decoded = entity_crypto::PeerId::from(A_SHA)
        .decode()
        .expect("A_SHA must still decode as a peer-id — §1.5's legacy-decode carve-out");
    assert_ne!(
        decoded.classify_form(),
        entity_crypto::PeerIdForm::Supported,
        "A_SHA must still be a NON-canonical form, or this row proves nothing"
    );

    assert!(
        matches!(
            classify_peer_pattern(A_SHA),
            PeerPatternVerdict::UnsupportedKeyType(_)
        ),
        "the SHA-256 spelling of an Ed25519 key decodes as a peer-id in a form §1.5 \
         rejects → `unsupported_key_type`, got {:?}",
        classify_peer_pattern(A_SHA)
    );

    // Control: the canonical spelling of the same identity is Valid, so the row
    // above is measuring the FORM and not the string's shape.
    const A_ID: &str = "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf";
    if entity_crypto::PeerId::from(A_ID)
        .decode()
        .map(|d| d.classify_form() == entity_crypto::PeerIdForm::Supported)
        .unwrap_or(false)
    {
        assert_eq!(
            classify_peer_pattern(A_ID),
            PeerPatternVerdict::Valid,
            "a canonical Base58 PeerID is a valid §6.2 peer_pattern"
        );
    }
}

#[tokio::test]
async fn unknown_operation_returns_501() {
    // V7.62 §6.2: when the capability handler is registered but doesn't
    // implement the named operation, return 501 unsupported_operation.
    // 400 is reserved for malformed input; 404 for handler not registered;
    // 403 for authority failures.
    let (handler, _kp, _identity_hash, _pid, _store) = make_handler();
    let ctx = make_ctx(
        "merge",
        request_params(&[]),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 501);
}

// ---------------------------------------------------------------------------
// §6.2 request step 4 — the mint temporal ceiling
// (PROPOSAL-CAPABILITY-MINT-TEMPORAL-CEILING-AND-THE-WITHDRAWAL-BOUND §3.2)
// ---------------------------------------------------------------------------

fn request_params_ttl(grants: &[GrantEntry], ttl_ms: u64) -> Entity {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (
            entity_ecf::text("ttl_ms"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(ttl_ms)),
        ),
    ]));
    Entity::new("system/capability/request", data).unwrap()
}

fn minted_token(res: &entity_handler::HandlerResult) -> CapabilityToken {
    let e = res
        .included
        .values()
        .find(|e| e.entity_type == "system/capability/token")
        .expect("mint returns its token in `included`");
    CapabilityToken::from_entity(e).unwrap()
}

/// The load-bearing case: a `request`-minted token is a ROOT cap
/// (`parent: null`), so §5.6's parent→child expiry attenuation cannot reach
/// it. Without the step-4 clamp a caller whose own cap dies in an hour mints
/// a token good for a decade — temporal attenuation would be the one
/// dimension a requester can escape.
#[tokio::test]
async fn request_mint_cannot_outlive_the_caller_capability() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let mut caller = caller_cap_tree_get_all(&pid, identity_hash);
    let caller_expiry = now_ms() + 3_600_000; // caller's own cap: one hour
    caller.expires_at = Some(caller_expiry);

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    // Ten years.
    let ctx = make_ctx(
        "request",
        request_params_ttl(&req_grants, 315_360_000_000),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(
        minted_token(&res).expires_at,
        Some(caller_expiry),
        "minted token MUST NOT outlive the capability that authorized the request"
    );
}

/// The policy author's handle on what is minted beneath its own entry — and
/// the number that makes withdrawal a bounded operation (§3.2: the entry's
/// `ttl_ms` IS the withdrawal latency).
#[tokio::test]
async fn request_mint_is_bounded_by_the_policy_entrys_ttl() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash); // no expiry
    let author = caller_author_hash();
    let author_hex = hex_of(&author);

    let policy_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into(), "put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ttl = 60_000u64; // policy ceiling: one minute
    let cfg_ctx = make_ctx(
        "configure",
        policy_entry_params_ttl(&author_hex, &policy_grants, Some(ttl)),
        None,
        author,
        None,
    );
    assert_eq!(handler.handle(&cfg_ctx).await.unwrap().status, STATUS_OK);

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let before = now_ms();
    let ctx = make_ctx(
        "request",
        request_params_ttl(&req_grants, 315_360_000_000), // ten years
        Some(caller),
        author,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    let after = now_ms();
    assert_eq!(res.status, STATUS_OK);
    let exp = minted_token(&res)
        .expires_at
        .expect("policy ttl bounds the mint");
    assert!(
        exp >= before + ttl && exp <= after + ttl,
        "expires_at {exp} must be created_at + policy ttl ({ttl}ms), not the requested ten years"
    );
}

/// No ceiling anywhere defined is still "no expiry" — the clamp bounds, it
/// does not invent an expiry the spec never asked for.
#[tokio::test]
async fn request_mint_with_no_ceiling_anywhere_has_no_expiry() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash); // expires_at: None
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "request",
        request_params(&req_grants), // no ttl_ms; no policy entry written
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(minted_token(&res).expires_at, None);
}

/// The MIN itself, at the unit. Covers the case the spec's formula is silent
/// on — a caller-supplied `ttl_ms` that overflows `created_at + ttl` — where
/// wrapping would mint a token born already-expired and silently invert the
/// requester's intent.
#[test]
fn clamp_mint_expiry_takes_the_min_of_defined_ceilings() {
    let now = 1_000_000u64;
    // Nothing defined → no expiry.
    assert_eq!(clamp_mint_expiry(now, None, None, None, None), None);
    // Each source alone.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 5), None, None, None),
        Some(now + 5)
    );
    assert_eq!(
        clamp_mint_expiry(now, None, Some(5), None, None),
        Some(now + 5)
    );
    assert_eq!(
        clamp_mint_expiry(now, None, None, Some(5), None),
        Some(now + 5)
    );
    // The caller cap wins over a longer request TTL — the §3 case.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 10), None, Some(1_000), None),
        Some(now + 10)
    );
    // The policy TTL wins over a longer request TTL.
    assert_eq!(
        clamp_mint_expiry(now, None, Some(10), Some(1_000), None),
        Some(now + 10)
    );
    // A request narrower than both ceilings is honored as-is.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 900), Some(800), Some(7), None),
        Some(now + 7)
    );
    // `ttl_ms == 0` is a DEFINED bound (expires immediately), not an absent
    // one — reading it as "no bound" would turn the most restrictive request
    // into the most permissive.
    assert_eq!(clamp_mint_expiry(now, None, None, Some(0), None), Some(now));
    assert_eq!(clamp_mint_expiry(now, None, Some(0), None, None), Some(now));
    // Overflow drops the term rather than wrapping; the real ceiling binds.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 10), None, Some(u64::MAX), None),
        Some(now + 10)
    );
    // …and with nothing else defined, an overflowing TTL leaves no bound at
    // all — never a past one.
    assert_eq!(
        clamp_mint_expiry(now, None, None, Some(u64::MAX), None),
        None
    );
    assert_eq!(
        clamp_mint_expiry(now, None, Some(u64::MAX), None, None),
        None
    );
}

// ---------------------------------------------------------------------------
// D2 — an empty `policy-entry.grants` is the withdrawal form
// (PROPOSAL-CAPABILITY-EMPTY-GRANTS-AND-POLICY-WITHDRAWAL §2.2/§3)
// ---------------------------------------------------------------------------

/// Writing `grants: []` for a peer is accepted, and it is a CEILING of
/// nothing at `request`: every non-empty request from that peer fails subset
/// validation. This is the withdrawal operation the app tier needs, and it is
/// only expressible because an exact-match entry suppresses `default` by
/// existing — removal (the distinct third operation) restores the fallback.
#[tokio::test]
async fn an_empty_policy_entry_is_accepted_and_withdraws_future_mints() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let author = caller_author_hash();
    let author_hex = hex_of(&author);

    // A `default` entry wide enough to authorize the request below — the
    // fallback the empty exact entry must suppress rather than fall through to.
    let wide = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into(), "put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let cfg_default = make_ctx(
        "configure",
        policy_entry_params(entity_capability::POLICY_FALLBACK_SEGMENT, &wide),
        None,
        author,
        None,
    );
    assert_eq!(
        handler.handle(&cfg_default).await.unwrap().status,
        STATUS_OK
    );

    // The withdrawal write itself: empty grants, accepted (no count guard).
    let cfg_empty = make_ctx(
        "configure",
        policy_entry_params(&author_hex, &[]),
        None,
        author,
        None,
    );
    assert_eq!(
        handler.handle(&cfg_empty).await.unwrap().status,
        STATUS_OK,
        "an empty policy entry is the withdrawal form, not a malformed write"
    );

    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller.clone()),
        author,
        None,
    );
    assert_eq!(
        handler.handle(&req_ctx).await.unwrap().status,
        STATUS_FORBIDDEN,
        "the empty entry is a ceiling of nothing here, and it MUST suppress `default`"
    );

    // Removal is the distinct third operation: drop the entry and the same
    // request succeeds against `default` again.
    let entry_path = format!("/{}/system/capability/policy/{}", pid, author_hex);
    handler.location_index.remove(&entry_path);
    let req_ctx = make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller),
        author,
        None,
    );
    assert_eq!(
        handler.handle(&req_ctx).await.unwrap().status,
        STATUS_OK,
        "removing the entry restores the `default` fallback — a different operation from writing it empty"
    );
}

// ---------------------------------------------------------------------------
// CAP-6 over the handler seam — the three wire-observable properties core-go's
// `request_ttl_zero_and_overflow` check asserts (validate-peer (u), go 5b5ba0d)
// ---------------------------------------------------------------------------

fn request_grants(pid: &str) -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// CAP-6 rule 1: `ttl_ms: 0` is a DEFINED ceiling meaning *expire immediately*
/// (`created_at`), not the "no bound" spelling. With a caller cap an hour out,
/// the pre-CAP-6 reading (0 == undefined) would clamp to the caller cap — so
/// `minted < caller_exp` is what separates the two readings. core-go's clamp
/// reads `0` as undefined today; this is the assertion that will catch it.
#[tokio::test]
async fn request_ttl_zero_expires_immediately_not_at_the_caller_cap() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let mut caller = caller_cap_tree_get_all(&pid, identity_hash);
    let caller_exp = now_ms() + 3_600_000;
    caller.expires_at = Some(caller_exp);

    let before = now_ms();
    let ctx = make_ctx(
        "request",
        request_params_ttl(&request_grants(&pid), 0),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    let after = now_ms();
    assert_eq!(res.status, STATUS_OK);
    let exp = minted_token(&res)
        .expires_at
        .expect("ttl_ms: 0 is a defined ceiling, not the absent spelling");
    assert!(
        exp < caller_exp,
        "ttl_ms: 0 minted expires_at={exp}, not before the caller cap {caller_exp} — 0 was read as 'no bound'"
    );
    assert!(
        (before..=after).contains(&exp),
        "ttl_ms: 0 must mint at created_at (≈ now), got {exp}"
    );
}

/// CAP-6 rule 2: an overflowing `created_at + ttl_ms` contributes NO ceiling —
/// it drops out and the finite caller cap binds. A wrap would yield a value
/// *earlier* than the caller cap, so asserting the exact caller-cap value
/// proves the term was dropped rather than wrapped.
#[tokio::test]
async fn request_overflowing_ttl_drops_the_term_and_the_caller_cap_binds() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let mut caller = caller_cap_tree_get_all(&pid, identity_hash);
    let caller_exp = now_ms() + 3_600_000;
    caller.expires_at = Some(caller_exp);

    let ctx = make_ctx(
        "request",
        request_params_ttl(&request_grants(&pid), u64::MAX - 10),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(
        minted_token(&res).expires_at,
        Some(caller_exp),
        "an overflowing term MUST drop out, leaving the caller cap exactly — a wrap lands earlier"
    );
}

/// CAP-6 rule 3 — core-go's strengthened probe (u), and the **only** wire
/// condition that tells "term absent" apart from "huge-finite". A finite
/// caller cap masks the defect (both readings clamp to it), so present the
/// §4.4 connection-cap shape (nil expiry) and make the overflowing `ttl_ms`
/// the only candidate ceiling: a correct impl mints NO expiry, while a wrap,
/// a saturate, or an arbitrary-precision `created_at + ttl_ms` (core-py's
/// CAP-6 failure) mints a bounded or undecodable one.
///
/// The `expires_at` key must be **absent** from the token's CBOR, not present
/// as null — absent is the encoding for "no bound".
#[tokio::test]
async fn no_ceiling_overflow_mints_no_expiry_at_all() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash); // §4.4 shape: no expiry

    let ctx = make_ctx(
        "request",
        request_params_ttl(&request_grants(&pid), u64::MAX - 10),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);

    let token_entity = res
        .included
        .values()
        .find(|e| e.entity_type == "system/capability/token")
        .expect("mint returns its token");
    let token = CapabilityToken::from_entity(token_entity).unwrap();
    assert_eq!(
        token.expires_at, None,
        "with no other ceiling, an overflowing ttl_ms MUST leave the token unbounded — \
         a bounded value here is a wrap, a saturate, or arbitrary precision"
    );
    let decoded: ciborium::Value = ciborium::de::from_reader(token_entity.data.as_slice()).unwrap();
    assert!(
        !decoded
            .as_map()
            .unwrap()
            .iter()
            .any(|(k, _)| k.as_text() == Some("expires_at")),
        "an absent bound is an absent key, not a null one"
    );
}

/// Characterization, not a fix: a `ttl_ms` too large for CBOR's integer range
/// arrives as a bignum tag and declares **no bound** — it is neither an error
/// nor a truncation. Pinned because the surrounding rule ("an unrepresentable
/// temporal term is absent, never wrapped") makes this the shape a reader
/// expects to be handled deliberately, and because the mint side of the same
/// value is a hard refusal (`decode_temporal_field`) — the asymmetry is
/// intentional and would otherwise look like an oversight.
#[tokio::test]
async fn a_ttl_ms_that_does_not_fit_u64_declares_no_bound() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let caller = caller_cap_tree_get_all(&pid, identity_hash); // no expiry

    let arr: Vec<entity_ecf::Value> = request_grants(&pid)
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    // The bignum shape: `2^64 + 5`, which CBOR cannot carry as a uint at all.
    let huge = ciborium::Value::Tag(
        2,
        Box::new(ciborium::Value::Bytes(
            (u128::from(u64::MAX) + 6).to_be_bytes().to_vec(),
        )),
    );
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (entity_ecf::text("ttl_ms"), huge),
    ]));
    let params = Entity::new("system/capability/request", data).unwrap();

    let ctx = make_ctx("request", params, Some(caller), caller_author_hash(), None);
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(
        minted_token(&res).expires_at,
        None,
        "an unrepresentable ttl_ms declares no bound; it MUST NOT truncate into a short one"
    );
}

/// ⛔ **`CORE-EXCLUDE-UNMATCHABLE-1`'s second arm (§5.4, §6.2 — 0.8.2.21):
/// minting or delegating a capability with an unmatchable scope pattern MUST be
/// refused, `400 invalid_path`.**
///
/// This is the authoring half of the fail-open, and the reason the ruling made
/// it a MUST rather than a MAY is here rather than at the evaluation site: an
/// unmatchable `exclude` is fail-OPEN, so a peer that honours such a capability
/// and a peer that refuses it reach **different authorization decisions on the
/// same capability bytes**. It is also the only moment the **granter** — the
/// party a silently-wider grant harms — is still present to be told.
///
/// The probe is the plausible spelling, not a contrived one: `*/secret` for
/// *not `secret`, in any peer's namespace*, where the intended form is
/// `/*/secret`.
#[tokio::test]
async fn minting_a_capability_with_an_unmatchable_scope_pattern_is_400_invalid_path() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();

    // Every position the sweep covers: both path scopes, both arrays. The
    // `include` rows are fail-CLOSED on their own (they grant nothing) and are
    // refused anyway, because the ruling is about the capability being invalid,
    // not about which direction this particular pattern happens to fail in.
    let unmatchable: Vec<(&str, GrantEntry)> = vec![
        (
            "resources.exclude — the fail-OPEN direction, and the worked case",
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::with_exclude(
                    vec![canonicalize("data/*", &pid)],
                    vec!["*/secret".into()],
                ),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ),
        (
            "resources.include",
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["../escape/*".into()]),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ),
        (
            "handlers.exclude",
            GrantEntry {
                readable: true,
                handlers: PathScope::with_exclude(
                    vec!["system/tree".into()],
                    vec!["*/sneaky".into()],
                ),
                resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ),
    ];

    for (what, grant) in unmatchable {
        let caller = caller_cap_tree_get_all(&pid, identity_hash);
        let ctx = make_ctx(
            "request",
            request_params(&[grant]),
            Some(caller),
            caller_author_hash(),
            None,
        );
        let res = handler.handle(&ctx).await.unwrap();
        assert_eq!(res.status, 400, "{what}: must be refused at the mint");
        let (code, _) =
            entity_handler::decode_error_entity(&res.result).expect("a system/protocol/error body");
        assert_eq!(
            code.as_deref(),
            Some("invalid_path"),
            "{what}: read the decoded `code` key, never a substring of the body"
        );
    }

    // ⚠ CONTROL, and it is the row that makes the three above mean anything: a
    // WELL-FORMED exclude mints. Without it, "the handler refuses every
    // capability request" passes all three — and 403 and 400 are one word to a
    // reader and two different facts to a check, so this also pins that the
    // refusal above is not the ordinary attenuation denial.
    let caller = caller_cap_tree_get_all(&pid, identity_hash);
    let ok = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::with_exclude(
            vec![canonicalize("data/*", &pid)],
            vec![canonicalize("data/secret", &pid)],
        ),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    };
    let ctx = make_ctx(
        "request",
        request_params(&[ok]),
        Some(caller),
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_OK,
        "a well-formed exclude still mints — the refusals above are not \
         `request` refusing everything"
    );
}

/// The same refusal at `delegate`, which is the surface where the widening
/// compounds: `is_attenuated` reads a child `exclude` as a narrowing, so an
/// unmatchable one passes the subset check as though it narrowed and then
/// carves out nothing at use.
#[tokio::test]
async fn delegating_a_capability_with_an_unmatchable_scope_pattern_is_400_invalid_path() {
    let (handler, _kp, identity_hash, pid, store) = make_handler();
    let parent_token = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(identity_hash),
        grantee: identity_hash,
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let parent_hash = store.put(parent_token.to_entity().unwrap()).unwrap();

    let child = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::with_exclude(
            vec![canonicalize("data/*", &pid)],
            vec!["*/secret".into()],
        ),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &child),
        None,
        identity_hash,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 400);
    let (code, _) = entity_handler::decode_error_entity(&res.result).unwrap();
    assert_eq!(code.as_deref(), Some("invalid_path"));

    // CONTROL: the same delegation with a well-formed exclude succeeds.
    let child = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::with_exclude(
            vec![canonicalize("data/*", &pid)],
            vec![canonicalize("data/secret", &pid)],
        ),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &child),
        None,
        identity_hash,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);
}

// ---------------------------------------------------------------------------
// P-2 — the mint-side ladder, at ALL THREE issuing operations (0.8.3.24)
// ---------------------------------------------------------------------------

/// Params carrying a raw `grants` value verbatim, so the rows below can present
/// shapes `encode_grant_entry` refuses to author — an unreadable grant, a
/// non-array `grants`, an absent one. **This is the whole point of the
/// fixtures**: the ladder exists for bytes our own encoder cannot produce, so a
/// fixture built through `encode_grant_entry` measures nothing.
fn raw_grants_params(
    entity_type: &str,
    grants: Option<ciborium::Value>,
    extra: Vec<(ciborium::Value, ciborium::Value)>,
) -> Entity {
    let mut fields: Vec<(ciborium::Value, ciborium::Value)> = extra;
    if let Some(g) = grants {
        fields.push((entity_ecf::text("grants"), g));
    }
    Entity::new(
        entity_type,
        entity_ecf::to_ecf(&ciborium::Value::Map(fields)),
    )
    .unwrap()
}

/// A grant map with `handlers` missing — unreadable per §3.6 / keystone G-2.
fn unreadable_grant_value() -> ciborium::Value {
    let scope = |inc: &str| {
        ciborium::Value::Map(vec![(
            entity_ecf::text("include"),
            ciborium::Value::Array(vec![entity_ecf::text(inc)]),
        )])
    };
    ciborium::Value::Map(vec![
        (entity_ecf::text("operations"), scope("*")),
        (entity_ecf::text("resources"), scope("*")),
    ])
}

/// A readable grant map, for the controls.
fn readable_grant_value() -> ciborium::Value {
    let scope = |inc: &str| {
        ciborium::Value::Map(vec![(
            entity_ecf::text("include"),
            ciborium::Value::Array(vec![entity_ecf::text(inc)]),
        )])
    };
    ciborium::Value::Map(vec![
        (entity_ecf::text("handlers"), scope("system/tree")),
        (entity_ecf::text("operations"), scope("get")),
        (entity_ecf::text("resources"), scope("*")),
    ])
}

fn result_code(res: &HandlerResult) -> String {
    let val: ciborium::Value =
        ciborium::de::from_reader(res.result.data.as_slice()).unwrap_or(ciborium::Value::Null);
    val.as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or_default()
        .to_string()
}

/// ⛔ **An unreadable grant is refused at every issuing operation, and this row
/// closes a hole `0.8.3.24` OPENED.**
///
/// Before this revision `decode_grant_entry` returned `Err` on a missing
/// dimension, so the decoder refused an unreadable grant — with the wrong code,
/// which is what go measured, but refused. §5.6's per-pair attenuation requires
/// *marking* the grant instead of rejecting it, which means an unreadable grant
/// now decodes successfully and reaches the mint. Without P-2's readability
/// rung we would have **issued** one. A fail-closed defect traded for a
/// fail-open one is not a fix.
#[tokio::test]
async fn p2_an_unreadable_grant_is_refused_at_every_issuing_operation() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let author = caller_author_hash();
    let bad = ciborium::Value::Array(vec![unreadable_grant_value()]);

    // request
    let ctx = make_ctx(
        "request",
        raw_grants_params("system/capability/request", Some(bad.clone()), vec![]),
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        author,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_BAD_REQUEST,
        "request: unreadable grant refused"
    );
    assert_eq!(
        result_code(&res),
        "invalid_request",
        "request: §3.6 — an unreadable grant is `invalid_request` BEFORE the subset \
         bound, never an attenuation 403 and never the decoder's `invalid_params`"
    );

    // delegate — ⚠ `author` must be the LOCAL identity: `delegate` is
    // same-peer-only in v1 and answers `501 unsupported_operation` to any other
    // author, before any of P-2's rungs. A foreign author here would make this
    // row pass for the wrong reason, which is how it was first written.
    let ctx = make_ctx(
        "delegate",
        raw_grants_params(
            "system/capability/delegate-request",
            Some(bad.clone()),
            vec![(
                entity_ecf::text("parent"),
                ciborium::Value::Bytes(Hash::compute("x", &[1]).to_bytes().to_vec()),
            )],
        ),
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        identity_hash,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_BAD_REQUEST,
        "delegate: unreadable grant refused"
    );
    assert_eq!(
        result_code(&res),
        "invalid_request",
        "delegate: the shape refusal precedes the subset bound, so the caller is not \
         told its scope was too wide when its grant was unreadable"
    );

    // ⛔ configure — which had NO grant validation at all before 0.8.3.24.
    let ctx = make_ctx(
        "configure",
        raw_grants_params(
            TYPE_CAP_POLICY_ENTRY,
            Some(bad),
            vec![(
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(POLICY_FALLBACK_SEGMENT),
            )],
        ),
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        author,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_BAD_REQUEST,
        "configure: an unreadable grant MUST NOT be STORED — a policy entry is a \
         CEILING every later mint is bounded by, so storing one that satisfies nothing \
         makes every subsequent `request` from that peer fail the subset bound against \
         an unreadable ceiling, and the caller is told its scope was too wide"
    );
    assert_eq!(
        result_code(&res),
        "invalid_request",
        "configure: P-2's code"
    );
}

/// Rung 1: the `grants` list itself — absent, `null`, or not an array — read on
/// the **raw** params, because a typed decode turns it into the decoder's own
/// code and cannot tell absent from empty.
#[tokio::test]
async fn p2_rung_one_reads_the_grants_list_on_the_raw_params() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let author = caller_author_hash();

    for (label, grants) in [
        ("null", Some(ciborium::Value::Null)),
        ("an integer", Some(ciborium::Value::Integer(7.into()))),
        ("a map", Some(ciborium::Value::Map(vec![]))),
        ("a text string", Some(entity_ecf::text("all"))),
        ("absent", None),
    ] {
        let ctx = make_ctx(
            "request",
            raw_grants_params("system/capability/request", grants, vec![]),
            Some(caller_cap_tree_get_all(&pid, identity_hash)),
            author,
            None,
        );
        let res = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            res.status, STATUS_BAD_REQUEST,
            "`grants` = {label}: §3.6 requires an array at every issuing operation"
        );
        assert_eq!(
            result_code(&res),
            "invalid_request",
            "`grants` = {label}: P-2 names `invalid_request`, read on the raw params"
        );
    }
}

/// ⭐ **The ORDER — rung 2 above rung 3.** A grant that is BOTH unreadable and
/// carries a non-canonical `peers` value answers `invalid_request`, not
/// `unsupported_key_type`: P-2 puts the shape defect first. Without this row a
/// ladder with the two rungs swapped passes every other test here.
#[tokio::test]
async fn p2_readability_outranks_the_peers_value_code() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let author = caller_author_hash();

    // Unreadable (no `handlers`) AND a bogus `peers` value.
    let both = ciborium::Value::Map(vec![
        (
            entity_ecf::text("operations"),
            ciborium::Value::Map(vec![(
                entity_ecf::text("include"),
                ciborium::Value::Array(vec![entity_ecf::text("*")]),
            )]),
        ),
        (
            entity_ecf::text("peers"),
            ciborium::Value::Map(vec![(
                entity_ecf::text("include"),
                ciborium::Value::Array(vec![entity_ecf::text("not-a-peer-id")]),
            )]),
        ),
        (
            entity_ecf::text("resources"),
            ciborium::Value::Map(vec![(
                entity_ecf::text("include"),
                ciborium::Value::Array(vec![entity_ecf::text("*")]),
            )]),
        ),
    ]);
    let ctx = make_ctx(
        "request",
        raw_grants_params(
            "system/capability/request",
            Some(ciborium::Value::Array(vec![both])),
            vec![],
        ),
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        author,
        None,
    );
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_BAD_REQUEST);
    assert_eq!(
        result_code(&res),
        "invalid_request",
        "a grant that fails BOTH rungs is answered by the FIRST — P-2 orders the shape \
         defect above the `peers` value code. If this says `unsupported_key_type` the \
         two rungs are swapped"
    );
}

/// ⛔ **F2 (`-41-C`, row F2-b): `configure` IS AUTHORIZED ON THE PATH IT
/// WRITES.** A caller whose `configure` grant covers only `policy/{X}` wrote
/// any entry, `default` and the owner's included, because the target rides in
/// `params` and the dispatcher's resource dimension saw nothing — `revoke`'s
/// F94, at the operation that sets every later mint's ceiling. Three arms:
/// `Y` is `403 capability_denied` and `Y` stays unbound; a pattern
/// classification refuses is its `400` first (it names no path); the control,
/// `X`, is written — so the refusal is the path, not the caller.
#[tokio::test]
async fn f2_configure_is_authorized_on_the_entry_it_writes() {
    let (handler, kp, identity_hash, pid, _store) = make_handler();
    let x = "00".to_string() + &"ab".repeat(32);
    let y = "00".to_string() + &"cd".repeat(32);
    let mut only_x = caller_cap_tree_get_all(&pid, identity_hash);
    only_x.grants.push(GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/capability".into()]),
        resources: PathScope::new(vec![format!("/{pid}/system/capability/policy/{x}")]),
        operations: IdScope::new(vec!["configure".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    });
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let configure = |pattern: &str| {
        as_configurer(
            make_ctx(
                "configure",
                policy_entry_params(pattern, &grants),
                Some(only_x.clone()),
                caller_author_hash(),
                None,
            ),
            &pid,
            &kp,
        )
    };
    let at = |pattern: &str| format!("/{pid}/system/capability/policy/{pattern}");

    let res = handler.handle(&configure(&y)).await.unwrap();
    assert_eq!(
        (res.status, result_code(&res).as_str()),
        (403, "capability_denied"),
        "F2: a grant covering policy/X does not write policy/Y"
    );
    assert!(
        handler.location_index.get(&at(&y)).is_none(),
        "and Y stays unbound: the bytes, not only the status"
    );

    let res = handler.handle(&configure("00abc*")).await.unwrap();
    assert_eq!(
        (res.status, result_code(&res).as_str()),
        (400, "invalid_request"),
        "classification first: a pattern it refuses names no path to authorize"
    );

    let res = handler.handle(&configure(&x)).await.unwrap();
    assert_eq!(res.status, STATUS_OK, "CONTROL: policy/X is written");
    assert!(handler.location_index.get(&at(&x)).is_some());
}

/// ⛔ **S-15 RULE 1 AT `configure` — AN ENTRY BEYOND THE CONFIGURER'S TOKEN IS
/// `403 scope_exceeds_authority`** (revision 14; K-37's
/// `s15_configure_beyond_caller_refused`).
///
/// ⚠ **A policy entry is the one S-15 mint whose effect OUTLIVES `unregister`.**
/// `register`'s grant dies with the handler; an entry is the ceiling every later
/// mint for that peer is bounded by, and it sits in the tree until an operator
/// removes it. So the confused deputy at `configure` is the more expensive one,
/// which is the opposite of how the two read at a glance.
#[tokio::test]
async fn s15_configure_beyond_the_callers_capability_is_refused() {
    let (handler, kp, identity_hash, pid, _store) = make_handler();
    // The configurer holds `system/tree get/put` on `data/*`, and `configure`
    // on the entry it writes (F2) — so rule 1, not F2, is what refuses.
    let narrow = plus_configure(caller_cap_tree_get_all(&pid, identity_hash), &pid);
    // …and tries to write an entry granting the whole store.
    let wide = entity_capability::unrestricted_handler_scope();
    let ctx = make_ctx(
        "configure",
        policy_entry_params(POLICY_FALLBACK_SEGMENT, &wide),
        Some(narrow),
        caller_author_hash(),
        None,
    );
    let ctx = as_configurer(ctx, &pid, &kp);
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, 403,
        "an entry may not grant more than the configurer's token"
    );
    assert_eq!(
        result_code(&res),
        "scope_exceeds_authority",
        "S-15's code for a mint that exceeds its caller — not `capability_denied`, which \
         is the dispatch check's"
    );
    assert!(
        handler
            .location_index
            .get(&format!(
                "/{}/system/capability/policy/{}",
                pid, POLICY_FALLBACK_SEGMENT
            ))
            .is_none(),
        "and nothing is written — a refused configure leaves no entry, so it cannot \
         become a ceiling nobody authorized"
    );
}

/// ⛔ **S-15 RULES 2 AND 3 AT `configure` — THE PEER SETS `expires_at` AND
/// `minted_under`, AND DROPS WHAT THE CALLER SENT** (revision 14's §3.6 edit;
/// the field is `minted_under` per B C-10, ruled 2026-10-15).
///
/// ⚠ **The dropping arm is the one that matters and it is easy to omit.**
/// Storing the entry verbatim and *also* stamping it would leave a caller's
/// `expires_at` in place whenever it happened to be present — so rule 2 would
/// hold for every test that does not send one, which is every test anybody
/// writes by default.
#[tokio::test]
async fn s15_configure_stamps_the_entry_and_drops_the_callers_values() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    let expiry = 1_900_000_000_000u64;
    let mut presented = wide_caller_cap(identity_hash);
    presented.expires_at = Some(expiry);
    let presented_hash = presented.to_entity().unwrap().content_hash;

    // The caller sends its OWN `expires_at`, `minted_under` **and** the
    // retired `parent` spelling — all three bogus. The third arm is C-10's:
    // `parent` has no meaning on a policy entry at all now, so an entry that
    // kept one would carry a ceiling field every reader ignores.
    let liar = Hash::compute("system/capability/token", b"not-my-parent");
    let params = raw_grants_params(
        TYPE_CAP_POLICY_ENTRY,
        Some(ciborium::Value::Array(vec![readable_grant_value()])),
        vec![
            (
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(POLICY_FALLBACK_SEGMENT),
            ),
            (
                entity_ecf::text("expires_at"),
                entity_ecf::Value::Integer(ciborium::value::Integer::from(9_999_999_999_999u64)),
            ),
            (
                entity_ecf::text("minted_under"),
                entity_ecf::Value::Bytes(liar.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("parent"),
                entity_ecf::Value::Bytes(liar.to_bytes().to_vec()),
            ),
        ],
    );
    let ctx = make_ctx(
        "configure",
        params,
        Some(presented),
        caller_author_hash(),
        None,
    );
    let ctx = as_configurer(ctx, &pid, &kp);
    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK, "{:?}", res.result);

    let h = handler
        .location_index
        .get(&format!(
            "/{}/system/capability/policy/{}",
            pid, POLICY_FALLBACK_SEGMENT
        ))
        .expect("entry written");
    let stored = store.load(&h).await.unwrap().unwrap();
    let value: ciborium::Value = ciborium::from_reader(stored.data.as_slice()).unwrap();
    let field = |k: &str| {
        value
            .as_map()
            .unwrap()
            .iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        field("expires_at").and_then(|v| v.as_integer().and_then(|i| u64::try_from(i).ok())),
        Some(expiry),
        "rule 2: the entry carries the PRESENTED capability's `expires_at`, and the \
         caller's 9_999_999_999_999 is dropped — *the peer sets it, the caller does not*"
    );
    assert_eq!(
        field("minted_under").and_then(|v| v.as_bytes().cloned()),
        Some(presented_hash.to_bytes().to_vec()),
        "rule 3: `minted_under` is the presented capability's content hash, not the one \
         the caller named (B C-10: `parent` keeps §5.5's meaning only)"
    );
    assert!(
        field("parent").is_none(),
        "B C-10: a policy entry carries NO `parent` — the caller's is dropped with its \
         other two, and nothing writes one. An entry that kept it would carry a link \
         every reader of this entity now ignores"
    );
}

/// ⛔ **The positive control for the whole ladder.** A readable grant still
/// reaches the mint at `configure`, and an **absent** `grants` key is still
/// accepted — `lookup_policy_entry` reads a missing one as *"not an entry we
/// can consult"*, so refusing it would break a legitimate shape. Without this
/// row every assertion above passes for a handler that refuses `configure`
/// outright.
#[tokio::test]
async fn p2_a_readable_grant_and_an_absent_grants_key_both_still_configure() {
    let (handler, kp, identity_hash, pid, _store) = make_handler();
    let author = caller_author_hash();

    let ok = make_ctx(
        "configure",
        raw_grants_params(
            TYPE_CAP_POLICY_ENTRY,
            Some(ciborium::Value::Array(vec![readable_grant_value()])),
            vec![(
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(POLICY_FALLBACK_SEGMENT),
            )],
        ),
        Some(wide_caller_cap(identity_hash)),
        author,
        None,
    );
    let ok = as_configurer(ok, &pid, &kp);
    let res = handler.handle(&ok).await.unwrap();
    assert_eq!(
        res.status,
        STATUS_OK,
        "CONTROL: a readable grant still configures — got {} {}",
        res.status,
        result_code(&res)
    );

    // `grants` absent entirely: a policy entry that is not one to consult.
    let absent = make_ctx(
        "configure",
        raw_grants_params(
            TYPE_CAP_POLICY_ENTRY,
            None,
            vec![(
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(POLICY_FALLBACK_SEGMENT),
            )],
        ),
        Some(plus_configure(
            caller_cap_tree_get_all(&pid, identity_hash),
            &pid,
        )),
        author,
        None,
    );
    let absent = as_configurer(absent, &pid, &kp);
    let res = handler.handle(&absent).await.unwrap();
    assert_eq!(
        res.status,
        STATUS_OK,
        "CONTROL: an ABSENT `grants` key is a legitimate policy-entry shape — \
         `lookup_policy_entry` reads it as 'not an entry we can consult'. Rung 1's \
         absent-case applies to `request`/`delegate`, not here. Got {} {}",
        res.status,
        result_code(&res)
    );

    // And `grants: []` — the withdrawal form — is still accepted, which is why
    // `decode_policy_grants` returns three states rather than two.
    let withdrawal = make_ctx(
        "configure",
        raw_grants_params(
            TYPE_CAP_POLICY_ENTRY,
            Some(ciborium::Value::Array(vec![])),
            vec![(
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(POLICY_FALLBACK_SEGMENT),
            )],
        ),
        Some(plus_configure(
            caller_cap_tree_get_all(&pid, identity_hash),
            &pid,
        )),
        author,
        None,
    );
    let withdrawal = as_configurer(withdrawal, &pid, &kp);
    let res = handler.handle(&withdrawal).await.unwrap();
    assert_eq!(
        res.status,
        STATUS_OK,
        "CONTROL: `grants: []` is the WITHDRAWAL form, distinct from absent, and still \
         accepted. Got {} {}",
        res.status,
        result_code(&res)
    );
}

// ---------------------------------------------------------------------------
// ⛔ **The held-group rows are DELETED** — revision 12 withdrew the held group
// with S-11's co-sign exception, and withdrawals with it. Four rows went:
// signer-order independence, a group bound at the wrong path, a root stored
// under a group path, and the genuinely-bound control.
//
// ⭐ **Two of their arguments are general and were earned here.** (1) A
// location index maps a path to a hash and **does not promise the entity there
// is the one the path names**, so a predicate computing a path from
// caller-influenced bytes must re-check the content hash of what it finds. (2)
// Putting the type string inside the hashed bytes is what let the
// *audience-absent* clause be deleted at revision 8 — a root's granter and a
// group definition could no longer hash to each other's path. Both outlive the
// feature.
// ---------------------------------------------------------------------------

/// A wide capability link from `granter` (seed) to [`caller_author_hash`],
/// with `parent`, signed by the granter: `(link, its signature, the granter's
/// identity)`.
fn signed_link(seed: u8, parent: Option<Hash>, created_at: u64) -> (Entity, Entity, Entity) {
    let kp = Keypair::from_seed([seed; 32]);
    let identity = kp.peer_entity().unwrap();
    let link = CapabilityToken {
        minted_under: None,
        grants: entity_capability::unrestricted_handler_scope(),
        granter: Granter::Single(identity.content_hash),
        grantee: caller_author_hash(),
        parent,
        created_at,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let sig = entity_types::SignatureData {
        target: link.content_hash,
        signer: identity.content_hash,
        signature: kp.sign(&link.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    (link, sig, identity)
}

/// ⛔ **A core retention ends at its event — `configure` at one key**
/// (post-`0.8.3.30` C DRAFT 10 §6, item 3c; go's `signature_keep_core_
/// retention_ends_at_removal_or_replacement`). `configure` under a link L
/// nothing else holds → `keep` of L's signature succeeds; the entry's removal
/// by a plain write (CAP-3) → `target_not_held`; a `configure` at the same key
/// whose chain does not contain L → not held; one whose chain contains L → held;
/// replacing THAT by a configure without L → not held. Driven through a
/// notifying index carrying the peer's `RetentionEndHook`, because the removal
/// is a write this handler never sees.
#[tokio::test]
async fn a_policy_entrys_retention_ends_at_removal_and_replacement() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let pid = kp.peer_id().as_str().to_string();
    let retentions = Arc::new(entity_store::Retentions::new());
    let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
        inner,
        Arc::new(|_| {}),
    ));
    notifying.register_hook(Arc::new(entity_store::RetentionEndHook::new(
        retentions.clone(),
        store.clone(),
        &pid,
    )));
    let li: Arc<dyn LocationIndex> = notifying.clone();
    let handler = CapabilityHandler::new(
        store.clone(),
        li.clone(),
        pid.clone(),
        identity_entity.content_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    )
    .with_retentions(retentions.clone());

    let key = "00".to_string() + &"cd".repeat(32);
    let path = format!("/{pid}/system/capability/policy/{key}");
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let (l, l_sig, granter) = signed_link(41, None, 1);
    let (other, other_sig, other_granter) = signed_link(42, None, 2);
    let (child, child_sig, child_granter) = signed_link(43, Some(l.content_hash), 3);
    let configure = |leaf: &Entity, carried: &[&Entity]| {
        let mut ctx = make_ctx(
            "configure",
            policy_entry_params(&key, &grants),
            Some(CapabilityToken::from_entity(leaf).unwrap()),
            caller_author_hash(),
            None,
        );
        ctx.included = std::iter::once(leaf)
            .chain(carried.iter().copied())
            .map(|e| (e.content_hash, e.clone()))
            .collect();
        // F2: row 1's ceiling, as at `revoke` (`as_configurer`).
        ctx.serve_bound = Some(capability_serve_bound(&pid));
        ctx
    };
    let held = async || {
        entity_handler::keep_with_identity_async(
            &l_sig,
            &granter,
            store.as_ref(),
            notifying.as_ref(),
            &retentions,
        )
        .await
        .is_ok()
    };
    let ok = |r: HandlerResult| assert_eq!(r.status, STATUS_OK, "configure answered {}", r.status);

    ok(handler
        .handle(&configure(&l, &[&l_sig, &granter]))
        .await
        .unwrap());
    assert!(
        held().await,
        "the entry configured under L is bound: L is held"
    );
    li.remove(&path);
    assert!(
        !held().await,
        "the entry's removal by a plain write ended its retention"
    );
    ok(handler
        .handle(&configure(&other, &[&other_sig, &other_granter]))
        .await
        .unwrap());
    assert!(
        !held().await,
        "a configure whose chain does not contain L holds nothing of it"
    );
    ok(handler
        .handle(&configure(
            &child,
            &[&child_sig, &child_granter, &l, &l_sig, &granter],
        ))
        .await
        .unwrap());
    assert!(
        held().await,
        "a configure whose chain contains L holds it (per target)"
    );
    ok(handler
        .handle(&configure(&other, &[&other_sig, &other_granter]))
        .await
        .unwrap());
    assert!(
        !held().await,
        "a configure at the same key replaced the entry that relied on L"
    );
}

// --- X-12: a mint at a caller's request is framed per side (§5.5a surface 4) ---
//
// `POST-0.8.3.31-A` DRAFT 2 §1. Each row drives the real handler with a leaf
// whose granter X is NOT this peer, and asserts a pair that the local-both
// reading this handler shipped gets wrong in OPPOSITE directions: the ask
// `data/*` was admitted (minting `/{P}/data/*`, which nobody held) and the ask
// `/{X}/data/sub/*` was refused. A row asserting only one of them passes a
// rule that is wrong the other way.

fn x12_foreign_granter() -> (Entity, String) {
    let x = Keypair::generate();
    (x.peer_entity().unwrap(), x.peer_id().as_str().to_string())
}

fn x12_leaf(x_identity: Hash, handlers: &str, resources: &str, op: &str) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![handlers.into()]),
            resources: PathScope::new(vec![resources.into()]),
            operations: IdScope::new(vec![op.into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::single(x_identity),
        grantee: caller_author_hash(),
        parent: None,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn x12_tree_get(resources: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![resources.into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

#[tokio::test]
async fn x12_request_reads_the_presented_leaf_in_its_granters_frame() {
    let (handler, _kp, _identity_hash, _pid, _store) = make_handler();
    let (x_entity, x_pid) = x12_foreign_granter();
    let leaf = x12_leaf(x_entity.content_hash, "system/tree", "data/*", "get");
    let ask = |resources: &str| {
        let mut ctx = make_ctx(
            "request",
            request_params(&[x12_tree_get(resources)]),
            Some(leaf.clone()),
            caller_author_hash(),
            None,
        );
        ctx.included.insert(x_entity.content_hash, x_entity.clone());
        ctx
    };

    // Arm A — the escalation.
    let res = handler.handle(&ask("data/*")).await.unwrap();
    assert_eq!(
        (res.status, result_code(&res).as_str()),
        (403, "scope_exceeds_authority"),
        "arm A: X's `data/*` is `/{{X}}/data/*`; minting `/{{P}}/data/*` from it is authority \
         nobody in the chain held"
    );

    // Arm B — the false refusal, and the bytes the peer signed.
    let inside = format!("/{x_pid}/data/sub/*");
    let res = handler.handle(&ask(&inside)).await.unwrap();
    assert_eq!(res.status, 200, "arm B: inside X's leaf, read in X's frame");
    assert_eq!(
        minted_token(&res).grants[0].resources.include,
        vec![inside],
        "the signed token names X's namespace, not this peer's"
    );
}

#[tokio::test]
async fn x12_configure_reads_the_presented_leaf_in_its_granters_frame() {
    let (handler, _kp, _identity_hash, pid, _store) = make_handler();
    let (x_entity, x_pid) = x12_foreign_granter();
    // F2: the leaf also covers the entry it writes, so rule 1's frame — this
    // row's subject — is what decides, not F2's path check.
    let leaf = plus_configure(x12_leaf(x_entity.content_hash, "*", "data/*", "*"), &pid);
    let entry_at = format!(
        "/{}/system/capability/policy/{}",
        pid, POLICY_FALLBACK_SEGMENT
    );
    let configure = |resources: &str| {
        let mut ctx = make_ctx(
            "configure",
            policy_entry_params(POLICY_FALLBACK_SEGMENT, &[x12_tree_get(resources)]),
            Some(leaf.clone()),
            caller_author_hash(),
            None,
        );
        ctx.included.insert(x_entity.content_hash, x_entity.clone());
        // F2: row 1's ceiling, as at `revoke` (`as_configurer`).
        ctx.serve_bound = Some(capability_serve_bound(&pid));
        ctx
    };

    let res = handler.handle(&configure("data/*")).await.unwrap();
    assert_eq!(
        (res.status, result_code(&res).as_str()),
        (403, "scope_exceeds_authority"),
        "arm A at configure: the entry would be re-minted at every handshake (E6)"
    );
    assert!(
        handler.location_index.get(&entry_at).is_none(),
        "and nothing is written"
    );

    let res = handler
        .handle(&configure(&format!("/{x_pid}/data/*")))
        .await
        .unwrap();
    assert_eq!(res.status, 200, "arm B′ at configure");
    assert!(handler.location_index.get(&entry_at).is_some());
}

// ---------------------------------------------------------------------------
// -K §5.1 / §6.2 `request` step 4 (post-`0.8.3.33` DRAFT 1)
// ---------------------------------------------------------------------------

fn k_request_ctx(pid: &str, identity_hash: Hash) -> HandlerContext {
    let req_grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/foo", pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    make_ctx(
        "request",
        request_params(&req_grants),
        Some(caller_cap_tree_get_all(pid, identity_hash)),
        caller_author_hash(),
        None,
    )
}

/// ⛔ **`request` writes the token's issuance record before it returns it**
/// (§6.2 step 4 as -K amends it): the token in `included` is bound at
/// `system/capability/issued/{hex(h)}` by the time the handler answers.
#[tokio::test]
async fn request_writes_the_issuance_record_before_it_returns_the_token() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = identity_entity.content_hash;
    let pid = kp.peer_id().as_str().to_string();
    let handler = CapabilityHandler::new(
        store,
        li.clone(),
        pid.clone(),
        identity_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    );
    let res = handler
        .handle(&k_request_ctx(&pid, identity_hash))
        .await
        .unwrap();
    assert_eq!(res.status, STATUS_OK);
    let token = res
        .included
        .values()
        .find(|e| e.entity_type == "system/capability/token")
        .expect("the token is returned");
    assert!(
        entity_handler::holds_issuance_record_async(&pid, &token.content_hash, li.as_ref())
            .await
            .unwrap(),
        "-K: the returned token's issuance record is held"
    );
}

/// ⛔ **A `request` whose record write fails delivers no token** (-K §5.1: *"If
/// the write fails, the operation fails (`500 storage_error`, `507
/// storage_full`) and delivers nothing"*). Written against an injected store
/// failure, per -K §8 — never from a kernel's observed behaviour. The pair is
/// asserted, and `included` carries no token.
#[tokio::test]
async fn request_whose_record_write_fails_delivers_no_token() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let store: Arc<dyn ContentStore> = cold.clone();
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = identity_entity.content_hash;
    let pid = kp.peer_id().as_str().to_string();
    // The identity is held before the store fills; only the new token is refused.
    store.put(identity_entity.clone()).unwrap();
    let handler = CapabilityHandler::new(
        store,
        li.clone(),
        pid.clone(),
        identity_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    );
    cold.set_full(true);
    let res = handler
        .handle(&k_request_ctx(&pid, identity_hash))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    assert_eq!(
        (res.status, code.as_deref()),
        (507, Some("storage_full")),
        "-K: a record that does not land fails the mint"
    );
    assert!(
        !res.included
            .values()
            .any(|e| e.entity_type == "system/capability/token"),
        "-K: and nothing is delivered"
    );
    assert!(
        li.list(&format!("/{pid}/system/capability/issued/"))
            .is_empty(),
        "and no record is bound"
    );
}

/// ⛔ **A restricting policy entry that is held and cannot be read is not an
/// absent one** (F98's fail-open shape, reached by a failed read;
/// PLAN-2026-11-18-a step 3). A wide `default` entry (tree:get + tree:put)
/// and a narrow entry for this author (tree:get only); the author's entry
/// is made unreadable; the author requests tree:put. Read with `get`, the
/// entry was `None`, the walk fell through to `default`, and the request
/// MINTED a token the author's own entry forbids. Now `(500, storage_error)`,
/// and nothing is minted.
#[tokio::test]
async fn an_unreadable_restricting_policy_entry_is_a_storage_error_not_the_wider_default() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let store: Arc<dyn ContentStore> = cold.clone();
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = Hash::compute(entity_crypto::TYPE_PEER, &identity_entity.data);
    let pid = kp.peer_id().as_str().to_string();
    let handler = CapabilityHandler::new(
        store.clone(),
        li.clone(),
        pid.clone(),
        identity_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    );
    let author = caller_author_hash();
    let author_hex = hex_of(&author);
    let grant = |op: &str| GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec![op.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    };
    for (pattern, grants) in [
        ("default", vec![grant("get"), grant("put")]),
        (author_hex.as_str(), vec![grant("get")]),
    ] {
        let cfg = make_ctx(
            "configure",
            policy_entry_params(pattern, &grants),
            None,
            identity_hash,
            None,
        );
        assert_eq!(handler.handle(&cfg).await.unwrap().status, STATUS_OK);
    }
    let req = || {
        make_ctx(
            "request",
            request_params(&[grant("put")]),
            Some(wide_caller_cap(identity_hash)),
            author,
            None,
        )
    };
    // Control: the author's own entry is the ceiling, and it refuses `put`.
    assert_eq!(
        handler.handle(&req()).await.unwrap().status,
        STATUS_FORBIDDEN,
        "control: the narrow entry refuses tree:put"
    );
    let entry = li
        .get(&format!("/{pid}/system/capability/policy/{author_hex}"))
        .expect("the author's entry is bound");
    cold.make_unreadable(entry);
    let res = handler.handle(&req()).await.unwrap();
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    assert_eq!(
        (res.status, code.as_deref()),
        (500, Some("storage_error")),
        "an unreadable restricting entry lapsed into the wider default"
    );
    assert!(
        res.included.is_empty(),
        "nothing is minted on a failed read"
    );
}

/// ⛔ **A policy entry whose `minted_under` cannot be READ is a storage error,
/// not a dead entry** (step 5 (d2)). The entry's liveness walks its
/// `minted_under` (S-15 rule 3, B C-10) from durable state. The synchronous
/// walk read a held, unreadable link as *unresolvable* — revoked — so the entry
/// was dead and granted nothing: a failed read answered as a revocation, `403`.
/// Now the awaited walk answers `(500, storage_error)`, and nothing is minted.
#[tokio::test]
async fn a_policy_entry_whose_minted_under_cannot_be_read_is_a_storage_error_not_dead() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let store: Arc<dyn ContentStore> = cold.clone();
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = Hash::compute(entity_crypto::TYPE_PEER, &identity_entity.data);
    let pid = kp.peer_id().as_str().to_string();
    let handler = CapabilityHandler::new(
        store.clone(),
        li.clone(),
        pid.clone(),
        identity_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    );
    let author = caller_author_hash();
    let author_hex = hex_of(&author);
    let get = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    };
    // The configurer's token the entry was minted under, held here — a root
    // this peer granted, with the issuance record its mint left (-K §5.5).
    let configurer = wide_caller_cap(identity_hash).to_entity().unwrap();
    let minted_under = store.put(configurer).unwrap();
    li.set(
        &entity_hash::issuance_record_path(&pid, &minted_under),
        minted_under,
    );
    let entry = stamp_policy_entry(
        &policy_entry_params(&author_hex, std::slice::from_ref(&get)),
        None,
        Some(minted_under),
    )
    .unwrap();
    let entry_hash = store.put(entry).unwrap();
    li.set(
        &format!("/{pid}/system/capability/policy/{author_hex}"),
        entry_hash,
    );
    let req = || {
        make_ctx(
            "request",
            request_params(std::slice::from_ref(&get)),
            Some(wide_caller_cap(identity_hash)),
            author,
            None,
        )
    };
    // Control: the entry is live, and its ceiling admits `get`.
    assert_eq!(
        handler.handle(&req()).await.unwrap().status,
        STATUS_OK,
        "control: a live entry mints"
    );
    cold.make_unreadable(minted_under);
    let res = handler.handle(&req()).await.unwrap();
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    assert_eq!(
        (res.status, code.as_deref()),
        (500, Some("storage_error")),
        "an unreadable `minted_under` read as a revoked one: the entry died"
    );
    assert!(
        res.included.is_empty(),
        "nothing is minted on a failed read"
    );
}

/// ⛔ **`-41-C` F9 on the policy-entry road: an entry minted under a token is
/// live only while that token's persisted chain is — its root's issuance
/// record included** (`entity_protocol::persisted_chain_async`, the one
/// statement `stored_authority_live_async` and the handler-grant check share).
/// It read held-and-unrevoked only, so an entry outlived a dropped record.
/// Dead, it still matches and grants nothing: `request` mints nothing.
/// **Control:** the record held, the same entry mints.
#[tokio::test]
async fn a_policy_entry_whose_root_record_was_dropped_grants_nothing() {
    for recorded in [true, false] {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::generate();
        let identity_entity = kp.peer_entity().unwrap();
        let identity_hash = Hash::compute(entity_crypto::TYPE_PEER, &identity_entity.data);
        let pid = kp.peer_id().as_str().to_string();
        let handler = CapabilityHandler::new(
            store.clone(),
            li.clone(),
            pid.clone(),
            identity_hash,
            identity_entity,
            entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
        );
        let author = caller_author_hash();
        let author_hex = hex_of(&author);
        let get = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let configurer = wide_caller_cap(identity_hash).to_entity().unwrap();
        let minted_under = store.put(configurer).unwrap();
        if recorded {
            li.set(
                &entity_hash::issuance_record_path(&pid, &minted_under),
                minted_under,
            );
        }
        let entry = stamp_policy_entry(
            &policy_entry_params(&author_hex, std::slice::from_ref(&get)),
            None,
            Some(minted_under),
        )
        .unwrap();
        let entry_hash = store.put(entry).unwrap();
        li.set(
            &format!("/{pid}/system/capability/policy/{author_hex}"),
            entry_hash,
        );
        let res = handler
            .handle(&make_ctx(
                "request",
                request_params(std::slice::from_ref(&get)),
                Some(wide_caller_cap(identity_hash)),
                author,
                None,
            ))
            .await
            .unwrap();
        if recorded {
            assert_eq!(res.status, STATUS_OK, "control: a live entry mints");
        } else {
            assert_eq!(res.status, 403, "a dropped root record left the entry live");
            assert!(res.included.is_empty(), "a dead entry mints nothing");
        }
    }
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 4: the write path can wait
// ---------------------------------------------------------------------------

// The double lives in a `#[cfg(test)]` module of its own: this file is
// included only under `cfg(test)`, which a source scanner cannot see
// (`every_location_index_states_its_waiting_reads.rs` reads a file's
// production part as everything above its first `#[cfg(test)] mod`).
#[cfg(test)]
mod doubles_failsafter {
    use super::*;

    /// A medium whose waiting reads under `prefix` answer the first `allow`
    /// reads there and fail every one after; synchronous reads and writes answer.
    pub(super) struct FailsAfter {
        pub(super) inner: MemoryLocationIndex,
        pub(super) prefix: String,
        pub(super) allow: std::sync::atomic::AtomicUsize,
    }

    impl FailsAfter {
        pub(super) fn refuses(&self, path: &str) -> bool {
            use std::sync::atomic::Ordering;
            if !path.starts_with(&self.prefix) && !self.prefix.starts_with(path) {
                return false;
            }
            self.allow
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_err()
        }
        pub(super) fn refusal<'a, T: Send + 'a>() -> entity_store::IndexFuture<'a, T> {
            entity_store::index_ready(Err(entity_store::StoreError::Internal(
                "the index could not be read (a test double)".into(),
            )))
        }
    }

    impl LocationIndex for FailsAfter {
        fn set(&self, path: &str, hash: Hash) {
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
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            self.inner.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.inner.len_prefix(prefix)
        }
        fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
            if self.refuses(path) {
                return Self::refusal();
            }
            self.inner.lookup(path)
        }
        fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
            if self.refuses(path) {
                return Self::refusal();
            }
            self.inner.probe(path)
        }
        fn scan<'a>(
            &'a self,
            prefix: &'a str,
            after: Option<&'a str>,
            limit: usize,
        ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
            if self.refuses(prefix) {
                return Self::refusal();
            }
            self.inner.scan(prefix, after, limit)
        }
    }
}
use doubles_failsafter::FailsAfter;

/// [`make_handler`] over a dispatcher whose medium answers the first `allow`
/// waiting reads under `/{pid}/{unreadable}` and fails the rest — so the
/// pipeline refuses a bind there (it cannot read the binding it would
/// replace) after the handler's own reads have been answered.
fn handler_refusing_binds_under(
    unreadable: &str,
    allow: usize,
) -> (
    CapabilityHandler,
    Keypair,
    Hash,
    String,
    Arc<dyn LocationIndex>,
) {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let kp = Keypair::generate();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = Hash::compute(entity_crypto::TYPE_PEER, &identity_entity.data);
    let pid = kp.peer_id().as_str().to_string();
    let medium: Arc<dyn LocationIndex> = Arc::new(FailsAfter {
        inner: MemoryLocationIndex::new(),
        prefix: format!("/{pid}/{unreadable}"),
        allow: std::sync::atomic::AtomicUsize::new(allow),
    });
    let d = Arc::new(entity_store::NotifyingLocationIndex::new(
        medium.clone(),
        Arc::new(|_| {}),
    ));
    let handler = CapabilityHandler::new(
        store,
        d.clone(),
        pid.clone(),
        identity_hash,
        identity_entity,
        entity_crypto::IdentityKeypair::Ed25519(kp.clone_inner()),
    )
    .with_pipeline(d);
    (handler, kp, identity_hash, pid, medium)
}

fn pair(r: &HandlerResult) -> (u32, Option<String>) {
    (
        r.status,
        entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
    )
}

/// ⛔ **Step 4 — a `revoke` whose marker did not bind revoked nothing, and
/// says so** (S-7: the marker IS the revocation). The synchronous `set` had no
/// answer, so a refused bind answered `200` and the marker as its result over
/// a token still live. Now `(500, storage_error)`, nothing bound.
#[tokio::test]
async fn step4_a_revoke_whose_marker_does_not_bind_is_a_storage_error() {
    let (handler, kp, identity_hash, pid, medium) =
        // One read answered: `revoke`'s own check for an existing marker.
        handler_refusing_binds_under("system/capability/revocations/", 1);
    let target = Hash::compute("system/capability/token", b"some token");
    let r = handler
        .handle(&revoke_ctx(
            target,
            &pid,
            identity_hash,
            kp.peer_entity().unwrap(),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        pair(&r),
        (500, Some("storage_error".into())),
        "a marker that did not bind was answered as a revocation"
    );
    assert!(medium
        .list(&format!("/{pid}/system/capability/revocations/"))
        .is_empty());
}

/// ⛔ **Step 4 — a `configure` whose policy entry did not bind is the store's
/// answer**, never `200` over a policy that is not in force.
#[tokio::test]
async fn step4_a_configure_whose_entry_does_not_bind_is_a_storage_error() {
    let (handler, _kp, _identity_hash, pid, medium) =
        handler_refusing_binds_under("system/capability/policy/", 0);
    let peer_hex = "00".to_string() + &"ab".repeat(32);
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![canonicalize("data/*", &pid)]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let r = handler
        .handle(&make_ctx(
            "configure",
            policy_entry_params(&peer_hex, &grants),
            None,
            caller_author_hash(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(
        pair(&r),
        (500, Some("storage_error".into())),
        "an entry that did not bind was answered as configured"
    );
    assert!(medium
        .get(&format!("/{pid}/system/capability/policy/{peer_hex}"))
        .is_none());
}

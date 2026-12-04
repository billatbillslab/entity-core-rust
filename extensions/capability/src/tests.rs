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
        b = b.caller_capability(c);
    }
    if let Some(r) = resource {
        b = b.resource_target(r);
    }
    b.build()
}

fn caller_author_hash() -> Hash {
    Hash::compute("system/peer", &[1, 2, 3])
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
    assert!(store.get(&parent_hash).is_some());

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

    let del_ctx = make_ctx(
        "delegate",
        delegate_params(parent_hash, &req_grants),
        None,
        identity_hash,
        None,
    );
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

    // Parent's signature should resolve via the §3.5 invariant pointer
    // path (handler binds sigs there at mint time).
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
    let (handler, _kp, identity_hash, pid, store) = make_handler();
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
    let _ = store.get(&token_hash).unwrap();

    let rev_ctx = make_ctx(
        "revoke",
        revocation_params(token_hash),
        None,
        caller_author_hash(),
        None,
    );
    let rev_res = handler.handle(&rev_ctx).await.unwrap();
    assert_eq!(rev_res.status, STATUS_OK);
    // rev 7 (G-3): `revoke` answers a `system/capability/revoke-result`, with
    // the marker itself in `included` — *"a case-(b) revoker usually cannot
    // read `system/capability/`, so without it the caller cannot learn what
    // its revoke did."*
    assert_eq!(
        rev_res.result.entity_type,
        "system/capability/revoke-result"
    );
    assert!(
        rev_res
            .included
            .values()
            .any(|e| e.entity_type == "system/capability/revocation"),
        "the bound marker rides in the result's `included`"
    );

    let rev_path = format!(
        "/{}/system/capability/revocations/{}",
        pid,
        hex_of(&token_hash)
    );
    let rev_hash = handler.location_index.get(&rev_path).unwrap();
    let rev_entity = store.get(&rev_hash).unwrap();
    assert_eq!(rev_entity.entity_type, "system/capability/revocation");
}

/// ⛔ **A REVOKE OF A HASH THIS PEER CANNOT RESOLVE IS `cached: true`, NOT A
/// BOUND MARKER `[MUST]`** (S-7 rev 9; go's row
/// `revocation_case_a_unresolvable_cached`).
///
/// ⚠ **This row USED TO ASSERT THE OPPOSITE, and the inversion is the rule.**
/// It read: *"for wire-only / unknown tokens, the handler writes the marker
/// only … no requirement that the token be present in the local store. The
/// dispatcher's cap check is the only gate."* That was landed §6.2 and revisions
/// 4 to 8 kept it, because a case-(a) marker is `revoke`'s own authorized
/// effect — which left *"wherever the floor or `default` covers `revoke`, every
/// fresh identity wrote a permanent marker, on its own token **or on any hash it
/// named**."*
///
/// ⛔ **Rev 10: it is REFUSED, and nothing is recorded.** *"Any other revoke
/// whose target does not resolve here to a chain rooted at this peer is refused
/// `404 target_unresolved`: the revoker learns at once that nothing was
/// recorded, and its remedy is to present the chain."*
///
/// ⚠ **This row INVERTED twice in two revisions, and that is the finding.** Rev
/// 7 bound such a revoke permanently (case (a) was `revoke`'s own authorized
/// effect); rev 9 held it in a bounded cache and answered `200 cached: true`;
/// rev 10 refuses it. Each inversion was an improvement on a real defect, and
/// each left the previous assertion reading as a specification quote. **The
/// quote in the doc comment is the half that goes stale**, so it is dated here.
#[tokio::test]
async fn a_revoke_of_a_hash_that_resolves_to_no_chain_here_is_refused_404() {
    let (handler, _kp, _identity_hash, pid, _store) = make_handler();
    let token_hash = Hash::compute("system/capability/token", &[9, 9, 9]);

    let rev_ctx = make_ctx(
        "revoke",
        revocation_params(token_hash),
        None,
        caller_author_hash(),
        None,
    );
    let res = handler.handle(&rev_ctx).await.unwrap();
    assert_eq!(
        res.status, 404,
        "S-7 rev 10: a revoke whose target does not resolve here is refused, not cached"
    );
    let value: ciborium::Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let code = value
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some("code"))
        .and_then(|(_, v)| v.as_text().map(|s| s.to_string()));
    assert_eq!(
        code.as_deref(),
        Some("target_unresolved"),
        "§6.2 defines `target_unresolved` for exactly this case, and a `code` with no \
         definition is non-conformant whatever status carries it"
    );

    let rev_path = format!(
        "/{}/system/capability/revocations/{}",
        pid,
        hex_of(&token_hash)
    );
    assert!(
        handler.location_index.get(&rev_path).is_none(),
        "nothing is bound in the grow-only subtree for a lifetime nobody can compute"
    );
}

/// ⛔ **…AND THE SAME REVOKE, PRESENTING THE CHAIN, BINDS** (S-7 rev 10; go's
/// row `revocation_unresolvable_404_then_presented_bound`).
///
/// *"The revoker learns at once that nothing was recorded, and its remedy is to
/// present the chain."* The `404` above is only honest if the remedy works, and
/// the pair is the row: same handler, same target hash, the one difference
/// being that the chain and its signature ride in `included`.
///
/// ⚠ **Without this arm the 404 row passes for a handler that refuses every
/// case-(a) revoke**, which is the fail-closed mistake in the other direction —
/// a revoker with the chain in hand unable to revoke anything at all.
#[tokio::test]
async fn the_same_revoke_presenting_the_chain_is_bound() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    // The granter's identity has to resolve: the rootedness check derives the
    // signer's peer-id from its `system/peer`.
    store.put(kp.peer_entity().unwrap()).unwrap();

    let token = CapabilityToken {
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
    };
    let token_entity = token.to_entity().unwrap();
    let token_hash = token_entity.content_hash;
    // ⚠ **Carried, NOT stored.** Rev 9 makes carriage persist nothing, so the
    // chain is in `included` and nowhere else — which is exactly the shape a
    // revoker with only the bytes in hand presents.
    let sig = entity_types::SignatureData {
        target: token_hash,
        signer: identity_hash,
        algorithm: kp.key_type().label().to_string(),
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

    let exec_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("operation"),
        entity_ecf::text("revoke"),
    )]));
    let execute = Entity::new("system/protocol/execute", exec_data).unwrap();
    let ctx = HandlerContext::builder(execute, revocation_params(token_hash))
        .pattern("system/capability".to_string())
        .operation("revoke".to_string())
        .author(caller_author_hash())
        .included(included)
        .build();

    let res = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        res.status, STATUS_OK,
        "presenting the chain is the documented remedy for the 404: {:?}",
        res.result
    );
    let rev_path = format!(
        "/{}/system/capability/revocations/{}",
        pid,
        hex_of(&token_hash)
    );
    let bound = handler
        .location_index
        .get(&rev_path)
        .expect("a 200 always means a record is bound (rev 10)");
    let marker = store.get(&bound).unwrap();
    let value: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).unwrap();
    let fields = value.as_map().unwrap();
    assert_eq!(
        fields
            .iter()
            .find(|(k, _)| k.as_text() == Some("expires_at"))
            .and_then(|(_, v)| v.as_integer())
            .map(|i| u64::try_from(i).unwrap()),
        Some(1_900_000_000_000),
        "S-7: the marker's lifetime is the chain's earliest `expires_at` — which is \
         what made the record bindable at all"
    );
    // And the result shape: `path` and `record` are required now, `cached` gone.
    let result: ciborium::Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let keys: Vec<String> = result
        .as_map()
        .unwrap()
        .iter()
        .filter_map(|(k, _)| k.as_text().map(String::from))
        .collect();
    assert_eq!(
        keys,
        vec!["path".to_string(), "record".to_string()],
        "rev 10's `revoke-result` is exactly `{{path, record}}` — `cached` went with \
         the cache, and with it the only `200` that had no record to name"
    );
}

/// ⛔ **A MARKER'S `expires_at` IS ITS TARGET'S CHAIN'S EARLIEST `[MUST]`**
/// (S-7, rev 5's rule under rev 9's bound; go's row
/// `revocation_case_b_marker_lifetime_is_the_chain_s`).
///
/// *"because the chain dies when its first link does."* This is the whole of
/// the record bound now: the quota and `charged_to` are withdrawn (rev 9 §15),
/// so if this field is wrong the store is wrong — too late and a revoked
/// capability comes back; absent and the marker is permanent.
///
/// ⚠ **The row is driven on a chain whose LEAF outlives its parent**, which go
/// says explicitly (*"a valid chain's earliest is always its leaf's"*): a
/// fixture where the leaf expires first passes for an implementation that reads
/// `token.expires_at` and never walks at all.
#[tokio::test]
async fn a_markers_expiry_is_the_earliest_on_the_targets_chain_not_the_leafs() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    // The granter's own identity has to resolve: the signature bind derives the
    // signer's peer-id from its `system/peer`, and the chain's rootedness check
    // compares that peer-id with this one.
    store.put(kp.peer_entity().unwrap()).unwrap();

    // The root, granted by this peer, expiring SOON.
    let root_expiry = 1_700_000_000_000u64;
    let root = CapabilityToken {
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
        expires_at: Some(root_expiry),
        not_before: None,
        delegation_caveats: None,
    };
    let root_entity = root.to_entity().unwrap();
    let root_hash = root_entity.content_hash;
    store.put(root_entity.clone()).unwrap();

    // The child, expiring LATER than its parent — the discriminating shape.
    let child = CapabilityToken {
        parent: Some(root_hash),
        expires_at: Some(root_expiry + 10_000_000),
        ..root.clone()
    };
    let child_entity = child.to_entity().unwrap();
    let child_hash = child_entity.content_hash;
    store.put(child_entity).unwrap();

    // This peer's own signature over each link, so the chain verifies here and
    // the record's lifetime is known (rev 9).
    for target in [root_hash, child_hash] {
        let sig = entity_types::SignatureData {
            target,
            signer: identity_hash,
            algorithm: kp.key_type().label().to_string(),
            signature: kp.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        assert!(
            entity_handler::bind_verified_signature(
                &sig,
                store.as_ref(),
                handler.location_index.as_ref(),
                |h| store.get(h),
            )
            .counts(),
            "the fixture's own signatures bind through the S-10 choke point"
        );
    }

    let rev_ctx = make_ctx(
        "revoke",
        revocation_params(child_hash),
        None,
        // Authored by this peer, so the lifetime is known by the first of rev
        // 9's three ways and the row is about the VALUE, not the tier.
        identity_hash,
        None,
    );
    let res = handler.handle(&rev_ctx).await.unwrap();
    assert_eq!(res.status, STATUS_OK);

    let rev_path = format!(
        "/{}/system/capability/revocations/{}",
        pid,
        hex_of(&child_hash)
    );
    let marker = store
        .get(&handler.location_index.get(&rev_path).expect("bound"))
        .unwrap();
    let value: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).unwrap();
    let expires_at = value
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some("expires_at"))
        .and_then(|(_, v)| v.as_integer())
        .map(|i| u64::try_from(i).unwrap());
    assert_eq!(
        expires_at,
        Some(root_expiry),
        "S-7: the marker's `expires_at` is the EARLIEST on the chain — the root's here, \
         not the leaf's later one. Reading the leaf alone makes the marker outlive the \
         chain it cancels, which is harmless, and reading nothing makes it permanent, \
         which is the unbounded store rev 9 bounds by lifetime."
    );
}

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
/// ⛔ **REV 10 FORCED THE FIXTURE TO CHANGE, AND THE OLD ONE WOULD NOW PASS FOR
/// THE WRONG REASON.** It revoked 1,100 **bare hashes**, which rev 10 refuses
/// `404 target_unresolved` — so a seat that reinstated a quota would be
/// indistinguishable from a conformant one, both refusing. Under rev 10 the
/// row must drive revokes the peer *can* record (A-36: *"no
/// revocation-specific limit sits below the peer's declared write bounds"*), so
/// each target is a real link this peer granted and signed.
#[tokio::test]
async fn a_thousand_recordable_revokes_by_one_caller_are_all_accepted() {
    let (handler, kp, identity_hash, pid, store) = make_handler();
    store.put(kp.peer_entity().unwrap()).unwrap();

    let base = CapabilityToken {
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
            algorithm: kp.key_type().label().to_string(),
            signature: kp.sign(&token_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        assert!(entity_handler::bind_verified_signature(
            &sig,
            store.as_ref(),
            handler.location_index.as_ref(),
            |h| store.get(h),
        )
        .counts());

        let ctx = make_ctx(
            "revoke",
            revocation_params(token_hash),
            None,
            caller_author_hash(),
            None,
        );
        let res = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            res.status, STATUS_OK,
            "revoke #{i} was refused {} — a revocation is never refused for want of a \
             budget, and `429 rate_limited` is withdrawn with the quota (rev 9 §15)",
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
        store.get(&h).unwrap().entity_type,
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
    assert_eq!(clamp_mint_expiry(now, None, None, None), None);
    // Each source alone.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 5), None, None),
        Some(now + 5)
    );
    assert_eq!(clamp_mint_expiry(now, None, Some(5), None), Some(now + 5));
    assert_eq!(clamp_mint_expiry(now, None, None, Some(5)), Some(now + 5));
    // The caller cap wins over a longer request TTL — the §3 case.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 10), None, Some(1_000)),
        Some(now + 10)
    );
    // The policy TTL wins over a longer request TTL.
    assert_eq!(
        clamp_mint_expiry(now, None, Some(10), Some(1_000)),
        Some(now + 10)
    );
    // A request narrower than both ceilings is honored as-is.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 900), Some(800), Some(7)),
        Some(now + 7)
    );
    // `ttl_ms == 0` is a DEFINED bound (expires immediately), not an absent
    // one — reading it as "no bound" would turn the most restrictive request
    // into the most permissive.
    assert_eq!(clamp_mint_expiry(now, None, None, Some(0)), Some(now));
    assert_eq!(clamp_mint_expiry(now, None, Some(0), None), Some(now));
    // Overflow drops the term rather than wrapping; the real ceiling binds.
    assert_eq!(
        clamp_mint_expiry(now, Some(now + 10), None, Some(u64::MAX)),
        Some(now + 10)
    );
    // …and with nothing else defined, an overflowing TTL leaves no bound at
    // all — never a past one.
    assert_eq!(clamp_mint_expiry(now, None, None, Some(u64::MAX)), None);
    assert_eq!(clamp_mint_expiry(now, None, Some(u64::MAX), None), None);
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

/// ⛔ **The positive control for the whole ladder.** A readable grant still
/// reaches the mint at `configure`, and an **absent** `grants` key is still
/// accepted — `lookup_policy_entry` reads a missing one as *"not an entry we
/// can consult"*, so refusing it would break a legitimate shape. Without this
/// row every assertion above passes for a handler that refuses `configure`
/// outright.
#[tokio::test]
async fn p2_a_readable_grant_and_an_absent_grants_key_both_still_configure() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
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
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        author,
        None,
    );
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
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        author,
        None,
    );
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
        Some(caller_cap_tree_get_all(&pid, identity_hash)),
        author,
        None,
    );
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
// S-7 rev 6 #2 / rev 7 R-4 — the held group, and who pays for a withdrawal
// ---------------------------------------------------------------------------

/// Build a `system/capability/multi-granter` GROUP entity — `{signers,
/// threshold}`, **no `audience`** — and bind it at
/// `system/capability/multi-granters/{hex(h)}`.
fn bind_group(handler: &CapabilityHandler, signers: &[Hash], threshold: u64) -> Hash {
    let mut sorted = signers.to_vec();
    sorted.sort_by_key(|a| a.to_bytes());
    let group = entity_capability::MultiGranter {
        signers: sorted,
        threshold,
        audience: None,
    };
    let value = entity_capability::encode_granter(&entity_capability::Granter::Multi(group));
    // **The GROUP type** (rev 8 R-e) — `{signers, threshold}`, never the root's
    // granter type. A fixture that writes the granter type binds an entity this
    // peer does not hold as a group, which is the whole point of the split.
    let entity = Entity::new(
        entity_types::TYPE_CAP_MULTI_GRANTER_GROUP,
        entity_ecf::to_ecf(&value),
    )
    .unwrap();
    let h = entity.content_hash;
    handler.content_store.put(entity).unwrap();
    handler.location_index.set(
        &entity_hash::multi_granter_group_path(&handler.local_peer_id, &h),
        h,
    );
    h
}

/// ⛔ **The group hash a ROOT computes must equal the one a bound group gets,
/// or the "one lookup, no scan" rule is a lookup that never finds anything.**
///
/// The root's `signers` arrive in whatever order its issuer wrote them; the
/// group is bound sorted. A seat that hashed the root's order would find
/// nothing for a root whose set happened to be unsorted — and would pass every
/// test whose fixture wrote them sorted already.
#[tokio::test]
async fn a_root_finds_its_bound_group_whatever_order_its_signers_arrive_in() {
    let (handler, _kp, identity_hash, _pid, _store) = make_handler();
    let a = Hash::compute("system/peer", b"aaa");
    let b = Hash::compute("system/peer", b"bbb");
    let group_hash = bind_group(&handler, &[a, b, identity_hash], 2);

    // The same set in a different order, as a root's granter.
    let mut reversed = vec![a, b, identity_hash];
    reversed.sort_by_key(|y| std::cmp::Reverse(y.to_bytes()));
    let multi = entity_capability::MultiGranter {
        signers: reversed,
        threshold: 2,
        audience: Some(identity_hash),
    };
    assert_eq!(
        entity_protocol::multi_granter_group_hash(&multi),
        Some(group_hash),
        "the group is found by hashing the root's own signers SORTED — an unsorted hash \
         finds nothing, and a fixture that wrote them sorted could never see it"
    );
}

/// ⛔ **A group entity bound under a path whose hash it does not match is NO
/// GROUP** (rev 7, the minor item).
///
/// A location index maps a path to a hash and does not promise the entity there
/// is the one the path names — and the path is computed from caller-influenced
/// bytes. Without the re-check, anything bound at a computed path is a group.
#[tokio::test]
async fn a_group_bound_at_the_wrong_path_is_not_a_group() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let a = Hash::compute("system/peer", b"aaa");
    let b = Hash::compute("system/peer", b"bbb");
    let signers = vec![a, b, identity_hash];

    // The right entity, at a path for a DIFFERENT group.
    let real = bind_group(&handler, &signers, 2);
    let other = Hash::compute("t", b"some-other-group");
    handler
        .location_index
        .set(&entity_hash::multi_granter_group_path(&pid, &other), real);

    let multi = entity_capability::MultiGranter {
        signers: signers.clone(),
        threshold: 3,
        audience: Some(identity_hash),
    };
    // threshold 3 ≠ the bound group's 2, so its own hash differs and the lookup
    // lands nowhere; the mis-bound path must not rescue it.
    assert!(
        !handler.operator_choices().holds_group(&multi),
        "the bound entity's hash MUST equal its path's — otherwise any entity bound at a \
         computed path is a group, and the path is caller-influenced"
    );
    let _ = real;
}

/// ⛔ **A ROOT stored under a group path is not a group** — and since rev 8 R-e
/// the **type string** is what says so.
///
/// Revision 6 made a group *"the existing type with `audience` absent"*, so this
/// had to be refused by a predicate on the field: an entity carrying `audience`
/// is a root, and a root may not vouch for its own group. Rev 8 gives a group
/// its own type, and the type is inside the hashed bytes — so a root can no
/// longer even hash to a group's path. The row stays: it is the regression that
/// would fire if a seat went back to one type for both shapes.
#[tokio::test]
async fn a_root_stored_under_a_group_path_is_not_a_group() {
    let (handler, _kp, identity_hash, pid, _store) = make_handler();
    let a = Hash::compute("system/peer", b"aaa");
    let mut signers = vec![a, identity_hash];
    signers.sort_by_key(|x| x.to_bytes());

    // Same `{signers, threshold}` but WITH an audience: a root.
    let rootish = entity_capability::MultiGranter {
        signers: signers.clone(),
        threshold: 2,
        audience: Some(identity_hash),
    };
    let value =
        entity_capability::encode_granter(&entity_capability::Granter::Multi(rootish.clone()));
    let entity = Entity::new(
        entity_types::TYPE_CAP_MULTI_GRANTER,
        entity_ecf::to_ecf(&value),
    )
    .unwrap();
    let h = entity.content_hash;
    handler.content_store.put(entity).unwrap();
    // Bound at ITS OWN hash, so the path/hash re-check passes — the only thing
    // that can refuse it is `audience`'s presence.
    handler
        .location_index
        .set(&entity_hash::multi_granter_group_path(&pid, &h), h);

    assert!(
        !handler.operator_choices().holds_group(&rootish),
        "the bound entity is a `system/capability/multi-granter` — a ROOT's granter, not \
         a group: admitting it would let a root vouch for its own group, which is the \
         unbounded durable write rev 6 closed"
    );
}

/// The control: with the group genuinely bound, `holds_group` says yes. Without
/// this, the three rows above pass for a predicate that answers `false` always.
#[tokio::test]
async fn the_control_a_genuinely_bound_group_is_held() {
    let (handler, _kp, identity_hash, _pid, _store) = make_handler();
    let a = Hash::compute("system/peer", b"aaa");
    let signers = vec![a, identity_hash];
    bind_group(&handler, &signers, 2);
    let multi = entity_capability::MultiGranter {
        signers,
        threshold: 2,
        audience: Some(identity_hash),
    };
    assert!(
        handler.operator_choices().holds_group(&multi),
        "CONTROL: a `system/capability/multi-granter-group` bound at its own hash, \
         signers sorted, M3 satisfied — this must be held, or the three refusals above \
         prove nothing"
    );
}

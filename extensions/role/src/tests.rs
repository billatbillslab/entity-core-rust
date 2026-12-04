//! Integration tests for the role handler — v1.6 wire shapes.
//!
//! Each test assignee is constructed as a real `Keypair` → identity
//! entity → identity-hash, then the path segment is `hex(hash)` per
//! SI-1. Tokens have `grantee = identity_hash` (raw bytes) per SI-8.

// Rows plant and read fixtures through the index's synchronous primitives
// (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{
    encode_grant_entry, CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget,
};
use entity_crypto::Keypair;
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_OK};
use entity_hash::{invariant_signature_path, Hash};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

use crate::data::{RoleAssignmentData, RoleData, RoleDerivedTokenLinkData, RoleExclusionData};
use crate::handler::RoleHandler;
use crate::paths::{
    path_role_assignment, path_role_definition, path_role_derived_link, path_role_exclusion,
    peer_segment_from_hash, prefix_role_derived_peer,
};

const TEST_SEED: [u8; 32] = [0x42; 32];

#[allow(clippy::type_complexity)] // test fixture tuple; naming it adds nothing
fn fixture() -> (
    Arc<RoleHandler>,
    Arc<dyn ContentStore>,
    Arc<dyn LocationIndex>,
    String,
    Hash,
) {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::from_seed(TEST_SEED);
    let pid = kp.peer_id().as_str().to_string();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = identity_entity.content_hash;
    cs.put(identity_entity).unwrap();
    let handler = Arc::new(RoleHandler::new(
        cs.clone(),
        li.clone(),
        pid.clone(),
        identity_hash,
        entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed(TEST_SEED)),
    ));
    (handler, cs, li, pid, identity_hash)
}

/// Build an assignee identity (keypair → identity entity → content_hash)
/// and persist the entity in the content store. Returns the identity hash
/// AND its hex path segment (peer_segment_from_hash).
fn make_assignee(cs: &Arc<dyn ContentStore>, seed: u8) -> (Hash, String) {
    let kp = Keypair::from_seed([seed; 32]);
    let id = kp.peer_entity().unwrap();
    let h = id.content_hash;
    cs.put(id).unwrap();
    (h, peer_segment_from_hash(&h))
}

fn put_role_definition(
    cs: &Arc<dyn ContentStore>,
    li: &Arc<dyn LocationIndex>,
    pid: &str,
    context: &str,
    role_name: &str,
    grants: Vec<GrantEntry>,
) {
    let role = RoleData {
        name: role_name.into(),
        grants,
        metadata: None,
    };
    let entity = role.to_entity().unwrap();
    let hash = cs.put(entity).unwrap();
    let path = format!("/{}/{}", pid, path_role_definition(context, role_name));
    li.set(&path, hash);
}

fn execute_entity_stub() -> Entity {
    Entity::new(entity_types::TYPE_EXECUTE, to_ecf(&Value::Map(vec![]))).unwrap()
}

fn empty_params() -> Entity {
    Entity::new("primitive/any", to_ecf(&Value::Map(vec![]))).unwrap()
}

fn assign_params(role: &str) -> Entity {
    Entity::new(
        "system/role/assign-request",
        to_ecf(&Value::Map(vec![(text("role"), text(role))])),
    )
    .unwrap()
}

fn make_caller_cap(grants: Vec<GrantEntry>, identity_hash: Hash) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(identity_hash),
        grantee: identity_hash,
        parent: None,
        created_at: 1_700_000_000_000,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn wildcard_cap(identity_hash: Hash) -> CapabilityToken {
    make_caller_cap(
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::all(),
            operations: IdScope::all(),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        identity_hash,
    )
}

fn build_ctx(
    operation: &str,
    resource: &str,
    params: Entity,
    caller: Option<CapabilityToken>,
    pid: &str,
    identity_hash: Hash,
) -> HandlerContext {
    HandlerContext {
        handler_grant: None,
        caller_capability: caller,
        // Row-1 defaults for a hand-built context: no principal and no
        // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
        // needs row 1 to pass arms both, the way the dispatcher does.
        principal_capability: None,
        serve_bound: None,
        peer_root: false,
        execute: execute_entity_stub(),
        params,
        pattern: format!("/{}/system/role", pid),
        suffix: String::new(),
        resource_target: Some(ResourceTarget {
            targets: vec![resource.to_string()],
            exclude: vec![],
        }),
        author: Some(identity_hash),
        request_id: "test-req".into(),
        operation: operation.into(),
        execute_fn: None,
        included: HashMap::new(),
        matching_grant: None,
        capability_hash: None,
        handler_grant_hash: None,
        bounds: None,
        is_external: false,
        reactive_trigger: false,
        session_peer_id: None,
        admit_carried: None,
    }
}

/// Count only role-derived cap entries under `prefix`. Since V7 §3.5
/// v7.44, signatures live at the invariant pointer path (a different
/// subtree), not as siblings here — so this prefix holds caps + linkage
/// entities; we count the caps. Cap removal also unbinds the invariant
/// sig (`revoke_via_linkage` / sweep paths).
fn count_caps(li: &Arc<dyn LocationIndex>, cs: &Arc<dyn ContentStore>, prefix: &str) -> usize {
    li.list(prefix)
        .iter()
        .filter(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .count()
}

fn shared_template_grant() -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/{context}/*".into()]),
        operations: IdScope::new(vec!["get".into(), "put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

// ---------------------------------------------------------------------------
// MVP ops
// ---------------------------------------------------------------------------

#[tokio::test]
async fn assign_writes_assignment_and_derives_token_with_real_grantee() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );
    let (alice_hash, alice_seg) = make_assignee(&cs, 0xA1);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &alice_seg, "member")
    );
    let ctx = build_ctx(
        "assign",
        &assignment_path,
        assign_params("member"),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );

    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        result.status, STATUS_OK,
        "expected 200, got {}",
        result.status
    );

    // Assignment entity is bound at the expected path.
    let assignment_hash = li.get(&assignment_path).expect("assignment bound");
    let assignment_entity = cs
        .load(&assignment_hash)
        .await
        .unwrap()
        .expect("assignment in store");
    let decoded = RoleAssignmentData::from_entity(&assignment_entity).unwrap();
    assert_eq!(decoded.role, "member");

    // Exactly one role-derived token landed under the pinned R4 path.
    let prefix = format!(
        "/{}/{}",
        pid,
        prefix_role_derived_peer("group/team-alpha", &alice_seg)
    );
    assert_eq!(count_caps(&li, &cs, &prefix), 1);

    // V7 §3.5 (v7.44 MUST): signature bound at the invariant pointer
    // path, NOT a sibling — role-derived caps are transportable chain
    // roots and must be discoverable cross-peer.
    let entries = li.list(&prefix);
    let cap_entry = entries
        .iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .expect("cap entry");
    assert!(
        li.get(&invariant_signature_path(&pid, &cap_entry.hash))
            .is_some(),
        "v7.44: role-derived cap sig MUST be at the invariant pointer path"
    );
    assert!(
        li.get(&format!("{}/signature", cap_entry.path)).is_none(),
        "v7.44 cleanup: no sibling `{{capPath}}/signature` copy"
    );

    // Decode the token and confirm template substitution + SI-8 grantee.
    let token_hash = cap_entry.hash;
    let token_entity = cs.load(&token_hash).await.unwrap().expect("token in store");
    let token = CapabilityToken::from_entity(&token_entity).unwrap();
    assert_eq!(token.grants.len(), 1);
    assert_eq!(
        token.grants[0].resources.include[0],
        "shared/group/team-alpha/*"
    );
    assert_eq!(
        token.grantee, alice_hash,
        "SI-8: grantee MUST be raw bytes of the identity hash"
    );

    // SI-5 linkage entity at sibling subtree.
    let link_path = format!(
        "/{}/{}",
        pid,
        path_role_derived_link("group/team-alpha", &alice_seg, "member")
    );
    let link_hash = li.get(&link_path).expect("linkage entity bound");
    let link = RoleDerivedTokenLinkData::from_entity(&cs.load(&link_hash).await.unwrap().unwrap())
        .unwrap();
    assert_eq!(link.token_hash, token_hash);
}

#[tokio::test]
async fn assign_returns_404_when_role_not_defined() {
    let (handler, cs, _li, pid, identity_hash) = fixture();
    let (_, alice_seg) = make_assignee(&cs, 0xA2);
    let path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );
    let ctx = build_ctx(
        "assign",
        &path,
        assign_params("operator"),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_NOT_FOUND);
}

#[tokio::test]
async fn assign_rejects_malformed_assignee_segment() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    // Garbage hex segment that isn't a valid hash.
    let path = format!(
        "/{}/system/role/admin/assignment/notreallyhex/operator",
        pid
    );
    let ctx = build_ctx(
        "assign",
        &path,
        assign_params("operator"),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, 400, "malformed hex segment must 400");
}

#[tokio::test]
async fn assign_rejected_when_role_path_mismatches_params() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA3);
    let path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );
    let ctx = build_ctx(
        "assign",
        &path,
        assign_params("auditor"),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, 400);
}

#[tokio::test]
async fn assign_rl2_fails_closed_when_caller_authority_insufficient() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA4);
    let path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &alice_seg, "member")
    );
    let narrow_cap = make_caller_cap(
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::all(),
            operations: IdScope::new(vec!["get".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        identity_hash,
    );
    let ctx = build_ctx(
        "assign",
        &path,
        assign_params("member"),
        Some(narrow_cap),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
    assert!(li.get(&path).is_none());
}

#[tokio::test]
async fn assign_rejected_when_caller_capability_missing() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA5);
    let path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );
    let ctx = build_ctx(
        "assign",
        &path,
        assign_params("operator"),
        None,
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn assign_blocked_by_layer2_exclusion() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA6);
    let dummy = Hash::compute("system/role/exclusion", b"x");
    let exclusion_path = format!(
        "/{}/{}",
        pid,
        path_role_exclusion("group/team-alpha", &alice_seg)
    );
    li.set(&exclusion_path, dummy);

    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &alice_seg, "member")
    );
    let ctx = build_ctx(
        "assign",
        &assignment_path,
        assign_params("member"),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn unassign_removes_assignment_and_revokes_via_linkage() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA7);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    assert_eq!(count_caps(&li, &cs, &prefix), 1);

    let unassign_ctx = build_ctx(
        "unassign",
        &assignment_path,
        empty_params(),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&unassign_ctx).await.unwrap();
    assert_eq!(result.status, STATUS_OK);
    assert!(li.get(&assignment_path).is_none());
    assert!(
        li.list(&prefix).is_empty(),
        "role-derived tokens must be revoked on unassign per IA12 (via SI-5 linkage)"
    );
    let link_path = format!(
        "/{}/{}",
        pid,
        path_role_derived_link("admin", &alice_seg, "operator")
    );
    assert!(li.get(&link_path).is_none(), "linkage entity removed too");
}

/// ⛔ **S-7: every ROLE operation that revokes writes a MARKER `[MUST]`**, and
/// **this is the test that had to be written for the fix to mean anything.**
///
/// `EXTENSION-ROLE`'s unassign, exclude and re-derive are named in S-7's list
/// beside `revoke`. Before S-7 they revoked **only by unbinding the derived
/// token's path**, and the *old* `is_revoked` honoured that through the
/// path-binding rule S-7 deletes — so landing the chain walk without markers
/// made all three **accept their request and revoke nothing**.
///
/// ⚠ **Every pre-existing role test still passed through that change.** They
/// assert that `li.list(&prefix)` is empty — i.e. that the *index entry* went
/// — which is true of a no-op revocation too. `entity-core-go` found the same
/// four paths at its own seat and said so in terms: *"no existing test noticed
/// until go added `TestRoleSweepWritesMarker_*`"* (`-06-g` §2.1). This is that
/// test, and the assertion it adds is on the **marker**, which is the only
/// thing `is_revoked` now reads.
///
/// All three sweeps are driven in one test, from one assignment, because the
/// failure mode is *one of them was missed* — and a per-path test is exactly
/// what makes that easy to leave out.
#[tokio::test]
async fn every_role_revocation_path_writes_a_marker_not_only_an_unbind() {
    for (what, drive_unassign) in [("unassign", true), ("exclude", false)] {
        let (handler, cs, li, pid, identity_hash) = fixture();
        put_role_definition(
            &cs,
            &li,
            &pid,
            "admin",
            "operator",
            vec![shared_template_grant()],
        );
        let (_alice_id, alice_seg) = make_assignee(&cs, 0xB4);
        let assignment_path = format!(
            "/{}/{}",
            pid,
            path_role_assignment("admin", &alice_seg, "operator")
        );
        handler
            .handle(&build_ctx(
                "assign",
                &assignment_path,
                assign_params("operator"),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();

        // Capture the derived token's hash BEFORE the sweep — it is what the
        // marker has to name, and after the sweep the index no longer resolves
        // it. (A test that looked the hash up afterwards would find nothing and
        // pass vacuously, which is this class of test's own failure mode.)
        let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
        let derived: Vec<Hash> = li
            .list(&prefix)
            .into_iter()
            .filter(|e| {
                cs.header(&e.hash)
                    .is_some_and(|x| x.entity_type == "system/capability/token")
            })
            .map(|e| e.hash)
            .collect();
        assert_eq!(
            derived.len(),
            1,
            "{what}: one derived token before the sweep"
        );
        let token = derived[0];
        assert!(
            li.get(&entity_hash::revocation_marker_path(&pid, &token))
                .is_none(),
            "{what}: control — no marker before the revocation"
        );

        let result = if drive_unassign {
            handler
                .handle(&build_ctx(
                    "unassign",
                    &assignment_path,
                    empty_params(),
                    Some(wildcard_cap(identity_hash)),
                    &pid,
                    identity_hash,
                ))
                .await
                .unwrap()
        } else {
            let exclusion_path = format!("/{}/{}", pid, path_role_exclusion("admin", &alice_seg));
            handler
                .handle(&build_ctx(
                    "exclude",
                    &exclusion_path,
                    empty_params(),
                    Some(wildcard_cap(identity_hash)),
                    &pid,
                    identity_hash,
                ))
                .await
                .unwrap()
        };
        assert_eq!(result.status, STATUS_OK, "{what} succeeds");

        // ⭐ The assertion the old tests did not make.
        assert!(
            li.get(&entity_hash::revocation_marker_path(&pid, &token))
                .is_some(),
            "{what} unbound the token's path and wrote NO marker. Under S-7 markers are \
             the sole revocation authority, so this request was accepted and revoked \
             nothing — and `li.list(&prefix).is_empty()`, which is what the pre-existing \
             tests assert, is true either way."
        );
        // And the signature stays: S-10 never displaces a verified binding,
        // and S-7's `unregister` ruling makes an orphan harmless.
        assert!(
            li.get(&invariant_signature_path(&pid, &token)).is_some(),
            "{what}: the derived cap's signature is NOT unbound (S-10)"
        );
    }
}

#[tokio::test]
async fn exclude_writes_exclusion_no_peer_id_field_and_sweeps_tokens() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );
    let (_, dave_seg) = make_assignee(&cs, 0xD4);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &dave_seg, "member")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("member"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let derived_prefix = format!(
        "/{}/{}",
        pid,
        prefix_role_derived_peer("group/team-alpha", &dave_seg)
    );
    assert_eq!(count_caps(&li, &cs, &derived_prefix), 1);

    let exclusion_path = format!(
        "/{}/{}",
        pid,
        path_role_exclusion("group/team-alpha", &dave_seg)
    );
    let result = handler
        .handle(&build_ctx(
            "exclude",
            &exclusion_path,
            empty_params(),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_OK);
    assert!(
        li.list(&derived_prefix).is_empty(),
        "exclude broad sweep removes the role-derived cap (its invariant \
         pointer sig is unbound separately, V7 §3.5 v7.44)"
    );

    // SI-3: exclusion entity has no peer_id body field.
    let exclusion_hash = li.get(&exclusion_path).unwrap();
    let exclusion_entity = cs.load(&exclusion_hash).await.unwrap().unwrap();
    let decoded = RoleExclusionData::from_entity(&exclusion_entity).unwrap();
    assert_eq!(decoded.excluded_by, identity_hash);
}

#[tokio::test]
async fn unexclude_removes_entity_does_not_restore_tokens() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    let (_, dave_seg) = make_assignee(&cs, 0xD5);
    let exclusion_path = format!(
        "/{}/{}",
        pid,
        path_role_exclusion("group/team-alpha", &dave_seg)
    );
    let dummy = Hash::compute("system/role/exclusion", b"x");
    li.set(&exclusion_path, dummy);
    assert!(li.get(&exclusion_path).is_some());

    let ctx = build_ctx(
        "unexclude",
        &exclusion_path,
        empty_params(),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_OK);
    assert!(li.get(&exclusion_path).is_none());
}

#[tokio::test]
async fn multi_role_per_peer_creates_distinct_assignments() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    // Different grants for auditor so the resolved cap hashes differ
    // (otherwise content-addressed dedup would collapse them — correct
    // V7 behavior, but obscures the multi-role assertion).
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "auditor",
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/{context}/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA8);
    let op_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );
    let aud_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "auditor")
    );

    handler
        .handle(&build_ctx(
            "assign",
            &op_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    handler
        .handle(&build_ctx(
            "assign",
            &aud_path,
            assign_params("auditor"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();

    assert!(li.get(&op_path).is_some());
    assert!(li.get(&aud_path).is_some());
    let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    assert_eq!(count_caps(&li, &cs, &prefix), 2);

    // Both linkage entities must be present (one per role).
    for role in ["operator", "auditor"] {
        let link_path = format!(
            "/{}/{}",
            pid,
            path_role_derived_link("admin", &alice_seg, role)
        );
        assert!(li.get(&link_path).is_some(), "linkage for {} missing", role);
    }
}

#[tokio::test]
async fn unassign_role_omitted_form_removes_all_roles_for_peer() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "auditor",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA9);
    for role in ["operator", "auditor"] {
        let p = format!(
            "/{}/{}",
            pid,
            path_role_assignment("admin", &alice_seg, role)
        );
        handler
            .handle(&build_ctx(
                "assign",
                &p,
                assign_params(role),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
    }
    let all_roles_path = format!("/{}/system/role/admin/assignment/{}", pid, alice_seg);
    let result = handler
        .handle(&build_ctx(
            "unassign",
            &all_roles_path,
            empty_params(),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_OK);
    for role in ["operator", "auditor"] {
        let p = format!(
            "/{}/{}",
            pid,
            path_role_assignment("admin", &alice_seg, role)
        );
        assert!(li.get(&p).is_none(), "assignment {} still present", role);
    }
    let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    assert!(li.list(&prefix).is_empty());
}

// ---------------------------------------------------------------------------
// define + re-derive
// ---------------------------------------------------------------------------

fn define_params(grants: &[GrantEntry]) -> Entity {
    let arr: Vec<Value> = grants
        .iter()
        .map(encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    Entity::new(
        "system/role/define-request",
        to_ecf(&Value::Map(vec![(text("grants"), Value::Array(arr))])),
    )
    .unwrap()
}

#[tokio::test]
async fn define_writes_role_definition_at_resource_path() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "operator"));
    let ctx = build_ctx(
        "define",
        &role_path,
        define_params(&[shared_template_grant()]),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_OK);
    let role_hash = li.get(&role_path).expect("role bound");
    let entity = cs.load(&role_hash).await.unwrap().unwrap();
    let decoded = RoleData::from_entity(&entity).unwrap();
    assert_eq!(decoded.name, "operator");
}

#[tokio::test]
async fn define_rl2_fails_closed_when_caller_authority_insufficient() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "operator"));
    let narrow = make_caller_cap(
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::all(),
            operations: IdScope::new(vec!["get".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        identity_hash,
    );
    let ctx = build_ctx(
        "define",
        &role_path,
        define_params(&[shared_template_grant()]),
        Some(narrow),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn define_rejects_reserved_role_names() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    let role_path = format!("/{}/system/role/admin/assignment", pid);
    let ctx = build_ctx(
        "define",
        &role_path,
        define_params(&[shared_template_grant()]),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, 400);
}

#[tokio::test]
async fn define_cascades_re_derive_for_existing_assignees() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/{context}/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
    );
    let assignees: Vec<(Hash, String)> = (0..2).map(|i| make_assignee(&cs, 0xB0 + i)).collect();
    for (_, seg) in &assignees {
        let p = format!(
            "/{}/{}",
            pid,
            path_role_assignment("admin", seg, "operator")
        );
        handler
            .handle(&build_ctx(
                "assign",
                &p,
                assign_params("operator"),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
    }
    // Now `define` to broaden (add `put`).
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "operator"));
    let result = handler
        .handle(&build_ctx(
            "define",
            &role_path,
            define_params(&[shared_template_grant()]),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_OK);

    for (_, seg) in &assignees {
        let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", seg));
        assert_eq!(
            count_caps(&li, &cs, &prefix),
            1,
            "single token after re-derive cascade"
        );
        let entries = li.list(&prefix);
        let cap_entry = entries
            .iter()
            .find(|e| {
                cs.header(&e.hash)
                    .is_some_and(|ent| ent.entity_type == "system/capability/token")
            })
            .unwrap();
        let token_entity = cs.load(&cap_entry.hash).await.unwrap().unwrap();
        let token = CapabilityToken::from_entity(&token_entity).unwrap();
        assert!(
            token.grants[0]
                .operations
                .include
                .iter()
                .any(|op| op == "put"),
            "broadened grant must include put after re-derive"
        );
    }
}

#[tokio::test]
async fn re_derive_skips_excluded_assignees() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xC1);
    let (_, bob_seg) = make_assignee(&cs, 0xC2);
    for seg in [&alice_seg, &bob_seg] {
        let p = format!(
            "/{}/{}",
            pid,
            path_role_assignment("admin", seg, "operator")
        );
        handler
            .handle(&build_ctx(
                "assign",
                &p,
                assign_params("operator"),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
    }
    // Exclude bob.
    let bob_exclusion = format!("/{}/{}", pid, path_role_exclusion("admin", &bob_seg));
    handler
        .handle(&build_ctx(
            "exclude",
            &bob_exclusion,
            empty_params(),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();

    // Re-derive: alice gets a token; bob does not.
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "operator"));
    let req = Entity::new(
        "system/role/re-derive-request",
        to_ecf(&Value::Map(vec![(text("role"), text("operator"))])),
    )
    .unwrap();
    let result = handler
        .handle(&build_ctx(
            "re-derive",
            &role_path,
            req,
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_OK);

    let alice_prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    assert_eq!(count_caps(&li, &cs, &alice_prefix), 1);
    let bob_prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &bob_seg));
    assert!(li.list(&bob_prefix).is_empty());
}

#[tokio::test]
async fn re_derive_404_when_role_not_defined() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "ghost"));
    let req = Entity::new(
        "system/role/re-derive-request",
        to_ecf(&Value::Map(vec![(text("role"), text("ghost"))])),
    )
    .unwrap();
    let result = handler
        .handle(&build_ctx(
            "re-derive",
            &role_path,
            req,
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_NOT_FOUND);
}

// ---------------------------------------------------------------------------
// delegate (v1.6: locality, scope-literal, parent-via-linkage)
// ---------------------------------------------------------------------------

fn delegate_params(
    delegate: Hash,
    context: &str,
    role: &str,
    scope: &[GrantEntry],
    expires_at: Option<u64>,
) -> Entity {
    let scope_arr: Vec<Value> = scope
        .iter()
        .map(encode_grant_entry)
        .collect::<Result<_, _>>()
        .expect("test fixtures are readable grants");
    let mut fields = vec![
        (text("context"), text(context)),
        (text("delegate"), Value::Bytes(delegate.to_bytes().to_vec())),
        (text("role"), text(role)),
        (text("scope"), Value::Array(scope_arr)),
    ];
    if let Some(e) = expires_at {
        fields.push((text("expires_at"), entity_ecf::integer(e as i64)));
    }
    Entity::new("system/role/delegate-request", to_ecf(&Value::Map(fields))).unwrap()
}

/// SI-19: in v1.6, `:delegate` runs on the delegator's own peer. The
/// fixture's local peer IS the delegator, so we assign the local peer to
/// the role, then issue a delegation to a separate peer.
#[tokio::test]
async fn delegate_issues_subset_cap_rooted_at_local_peer() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );
    // Assign the LOCAL peer (delegator) to the member role.
    let local_seg = peer_segment_from_hash(&identity_hash);
    let local_assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &local_seg, "member")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &local_assignment_path,
            assign_params("member"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();

    let (carol_hash, carol_seg) = make_assignee(&cs, 0xC0);

    // Literal scope (no template variables — SI-20).
    let scope = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/group/team-alpha/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];

    let ctx = build_ctx(
        "delegate",
        "ignored",
        delegate_params(carol_hash, "group/team-alpha", "member", &scope, None),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        result.status, STATUS_OK,
        "delegate failed: {}",
        result.status
    );

    let prefix = format!(
        "/{}/{}",
        pid,
        prefix_role_derived_peer("group/team-alpha", &carol_seg)
    );
    assert_eq!(count_caps(&li, &cs, &prefix), 1);
    let entries = li.list(&prefix);
    let cap_entry = entries
        .iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .unwrap();
    let token =
        CapabilityToken::from_entity(&cs.load(&cap_entry.hash).await.unwrap().unwrap()).unwrap();
    match token.granter {
        Granter::Single(h) => assert_eq!(h, identity_hash, "granter is delegator (= local peer)"),
        _ => panic!("expected single-sig granter"),
    }
    assert_eq!(token.grantee, carol_hash);
    assert!(
        token.parent.is_some(),
        "delegation cap parent must be linkage cap"
    );
    assert_eq!(token.grants[0].operations.include, vec!["get".to_string()]);

    // v7.44: delegation cap sig at the invariant pointer path (no sibling).
    assert!(
        li.get(&invariant_signature_path(&pid, &cap_entry.hash))
            .is_some(),
        "delegation cap sig MUST be at the invariant pointer path"
    );
    assert!(
        li.get(&format!("{}/signature", cap_entry.path)).is_none(),
        "v7.44 cleanup: no sibling sig copy for delegation cap"
    );
}

#[tokio::test]
async fn delegate_locality_invariant_rejects_remote_caller() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let local_seg = peer_segment_from_hash(&identity_hash);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &local_seg, "operator")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let (carol_hash, _) = make_assignee(&cs, 0xC4);
    let (foreign_hash, _) = make_assignee(&cs, 0xF0);

    let scope = vec![shared_template_grant()];
    let mut ctx = build_ctx(
        "delegate",
        "ignored",
        delegate_params(carol_hash, "admin", "operator", &scope, None),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    // SI-19: caller is `foreign_hash` (NOT the local peer).
    ctx.author = Some(foreign_hash);
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        result.status, 400,
        "SI-19: must be 400 (precondition), not 403 (permission)"
    );
}

#[tokio::test]
async fn delegate_rejected_when_delegator_does_not_hold_role() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    // Local peer (delegator) does NOT have an assignment.
    let (carol_hash, _) = make_assignee(&cs, 0xC5);
    // SI-20: scope must be literal (no `{context}` substrings).
    let scope = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/admin/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = build_ctx(
        "delegate",
        "ignored",
        delegate_params(carol_hash, "admin", "operator", &scope, None),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn delegate_rejected_when_scope_amplifies_delegator_authority() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/{context}/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
    );
    let local_seg = peer_segment_from_hash(&identity_hash);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &local_seg, "operator")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let (carol_hash, _) = make_assignee(&cs, 0xC6);

    // Try to delegate `put` (delegator only has `get`).
    let bigger_scope = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/admin/*".into()]),
        operations: IdScope::new(vec!["get".into(), "put".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = build_ctx(
        "delegate",
        "ignored",
        delegate_params(carol_hash, "admin", "operator", &bigger_scope, None),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn delegate_rejected_when_delegate_excluded() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let local_seg = peer_segment_from_hash(&identity_hash);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &local_seg, "operator")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let (carol_hash, carol_seg) = make_assignee(&cs, 0xC7);
    // Pre-exclude carol.
    let dummy = Hash::compute("system/role/exclusion", b"x");
    let exclusion_path = format!("/{}/{}", pid, path_role_exclusion("admin", &carol_seg));
    li.set(&exclusion_path, dummy);

    // SI-20: scope must be literal.
    let scope = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/admin/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let ctx = build_ctx(
        "delegate",
        "ignored",
        delegate_params(carol_hash, "admin", "operator", &scope, None),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, STATUS_FORBIDDEN);
}

#[tokio::test]
async fn delegate_rejected_when_scope_contains_template() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let local_seg = peer_segment_from_hash(&identity_hash);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &local_seg, "operator")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let (carol_hash, _) = make_assignee(&cs, 0xC8);

    // SI-20: scope contains `{context}` template — must reject 400.
    let templated = vec![shared_template_grant()];
    let ctx = build_ctx(
        "delegate",
        "ignored",
        delegate_params(carol_hash, "admin", "operator", &templated, None),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(
        result.status, 400,
        "SI-20: scope_must_be_literal returns 400"
    );
}

// ---------------------------------------------------------------------------
// v1.7 regressions (PROPOSAL-ROLE-V1.7-SPEC-FIXES + V7 v7.38 §5.6)
// ---------------------------------------------------------------------------

/// SI-15 v1.7: re-derive surfaces both successes and skipped grantees in
/// one call. The cascade MUST NOT abort just because some assignees fail
/// per-peer RL2.
///
/// Setup: two assignees with different identity hashes. Caller cap is a
/// wildcard (so both pass per-peer RL2 — proves the cascade completes).
/// We deliberately don't construct a partial-coverage caller cap because
/// the existing per-assignee RL2 already routes failures through
/// `skipped_grantees` and the surface here is "no cascade-wide abort".
#[tokio::test]
async fn re_derive_does_not_abort_cascade_when_some_assignees_skipped() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xE1);
    let (_, bob_seg) = make_assignee(&cs, 0xE2);
    for seg in [&alice_seg, &bob_seg] {
        let p = format!(
            "/{}/{}",
            pid,
            path_role_assignment("admin", seg, "operator")
        );
        handler
            .handle(&build_ctx(
                "assign",
                &p,
                assign_params("operator"),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
    }

    // Re-derive — both assignees should land at exactly one cap each.
    // The key v1.7 assertion: status is 200, NOT 403, even though we're
    // exercising the cascade path that previously aborted.
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "operator"));
    let req = Entity::new(
        "system/role/re-derive-request",
        to_ecf(&Value::Map(vec![(text("role"), text("operator"))])),
    )
    .unwrap();
    let result = handler
        .handle(&build_ctx(
            "re-derive",
            &role_path,
            req,
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        result.status, STATUS_OK,
        "v1.7 SI-15: cascade MUST NOT abort"
    );
    for seg in [&alice_seg, &bob_seg] {
        let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", seg));
        assert_eq!(
            count_caps(&li, &cs, &prefix),
            1,
            "{} got their re-derived cap",
            seg
        );
    }
}

/// V7 §3.5 (v7.44 MUST) cross-impl: every issued role-derived cap MUST
/// have its signature discoverable at the invariant pointer path
/// `/{signer}/system/signature/{cap_hash_hex}` (role-derived caps are
/// transportable chain roots, ROLE PR-1). Negative control: the legacy
/// extension-private sibling `{capPath}/signature` MUST be absent (v7.44
/// cleanup — invariant pointer is the sole canonical location).
#[tokio::test]
async fn role_derived_cap_has_invariant_signature_binding() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xE3);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();

    let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    let entries = li.list(&prefix);
    let cap_entry = entries
        .iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .expect("cap binding present");
    let sig_hash = li
        .get(&invariant_signature_path(&pid, &cap_entry.hash))
        .expect("v7.44: signature MUST be bound at the invariant pointer path");
    let sig_entity = cs
        .load(&sig_hash)
        .await
        .unwrap()
        .expect("sig entity in store");
    assert_eq!(sig_entity.entity_type, "system/signature");
    // Negative control: the legacy sibling copy MUST be gone.
    assert!(
        li.get(&format!("{}/signature", cap_entry.path)).is_none(),
        "v7.44 cleanup: extension-private sibling sig path MUST be absent"
    );
}

/// §5.3 v1.7 MIN_DEFINED: when caller has finite expires_at, the issued
/// cap's expires_at MUST be ≤ caller's expires_at (and not nil).
/// Without this, V7 §5.6 chain validation rejects the cap at use-time
/// even though RL2 grant-coverage passed at issue-time.
#[tokio::test]
async fn issued_cap_inherits_caller_expires_at() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xE4);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );

    // Caller cap with explicit finite expires_at.
    let caller_expires = 1_900_000_000_000u64;
    let mut caller = wildcard_cap(identity_hash);
    caller.expires_at = Some(caller_expires);

    let result = handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(caller),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_OK);

    let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    let entries = li.list(&prefix);
    let cap_entry = entries
        .iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .unwrap();
    let token =
        CapabilityToken::from_entity(&cs.load(&cap_entry.hash).await.unwrap().unwrap()).unwrap();
    let exp = token
        .expires_at
        .expect("v1.7 §5.3: cap MUST have finite expires_at when caller cap is finite (not nil)");
    assert!(
        exp <= caller_expires,
        "v1.7 §5.3 MIN_DEFINED: cap.expires_at ({}) MUST NOT exceed caller.expires_at ({})",
        exp,
        caller_expires
    );
}

/// §5.3 v1.7 MIN_DEFINED with role TTL: when role.metadata.ttl is set
/// and is shorter than the caller's expires_at, the issued cap inherits
/// the role's TTL bound (now + ttl).
#[tokio::test]
async fn issued_cap_respects_role_ttl_when_shorter_than_caller() {
    let (handler, cs, li, pid, identity_hash) = fixture();

    // Role definition with explicit metadata.ttl = 1 hour (3,600,000 ms).
    let one_hour_ms = 3_600_000u64;
    let role = RoleData {
        name: "operator".into(),
        grants: vec![shared_template_grant()],
        metadata: Some(vec![(
            entity_ecf::text("ttl"),
            entity_ecf::integer(one_hour_ms as i64),
        )]),
    };
    let entity = role.to_entity().unwrap();
    let hash = cs.put(entity).unwrap();
    let role_path = format!("/{}/{}", pid, path_role_definition("admin", "operator"));
    li.set(&role_path, hash);

    let (_, alice_seg) = make_assignee(&cs, 0xE5);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("admin", &alice_seg, "operator")
    );

    // Caller cap with very-far-future expires_at — role TTL should
    // dominate via MIN_DEFINED.
    let mut caller = wildcard_cap(identity_hash);
    caller.expires_at = Some(9_999_999_999_999u64);

    let now_before = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(caller),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let now_after = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("admin", &alice_seg));
    let entries = li.list(&prefix);
    let cap_entry = entries
        .iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .unwrap();
    let token =
        CapabilityToken::from_entity(&cs.load(&cap_entry.hash).await.unwrap().unwrap()).unwrap();
    let exp = token.expires_at.expect("role TTL forces finite expires_at");
    assert!(
        exp >= now_before + one_hour_ms && exp <= now_after + one_hour_ms,
        "v1.7 §5.3: cap.expires_at must be ~now+ttl (got {})",
        exp
    );
}

/// ⛔ **REFUSES — and this row's verdict has now flipped TWICE** (revision 14:
/// *"Landed §5.6's nil-vs-finite rule stands unchanged"*).
///
/// | revision | name this row carried | verdict |
/// |---|---|---|
/// | landed §5.6 | `is_attenuated_rejects_nil_child_against_finite_parent` | refused |
/// | 5 (ruling Q-13) | `..._accepts_a_nil_child_expiry_under_a_finite_parent` | accepted |
/// | **14** | this one | **refused again** |
///
/// Revision 5's argument stands on its facts — S-7 does check every link and
/// S-8 does run the validity predicate on each, so the parent's own expiry
/// kills the chain however the child's field reads. Revision 14 keeps landed's
/// refusal anyway, and go's `-10-12-a` §2.1 explicitly withdraws the
/// revision-13 advice to accept it.
///
/// ⚠ **The name is deliberately NOT flipped back.** Renaming it a third time
/// would make the git history unsearchable for the thing that actually matters
/// here — that this row is a weathervane. The doc table is the record.
///
/// ⚠ **`max_delegation_ttl` refuses it too**, in `check_delegation_caveats`,
/// and that is a different question tested where it lives. Under revision 14
/// both paths refuse, so a seat could pass this row with only the caveat
/// implemented — which is why the control below drives plain attenuation with
/// no caveat present.
#[test]
fn is_attenuated_accepts_a_nil_child_expiry_under_a_finite_parent() {
    use entity_capability::is_attenuated;
    let parent = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::all(),
            operations: IdScope::all(),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(Hash::zero()),
        grantee: Hash::zero(),
        parent: None,
        created_at: 0,
        expires_at: Some(1_000_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let mut child = parent.clone();
    child.expires_at = None;
    assert!(
        !is_attenuated(&child, &parent, "test_peer"),
        "revision 14: landed §5.6's nil-vs-finite rule stands — a link with no \
         `expires_at` under a parent that has one is refused. No caveat is present on \
         this fixture, so this is plain attenuation and not `max_delegation_ttl`."
    );

    // CONTROL: a child expiry genuinely LATER than the parent's is still a
    // widening. Two fields, compared exactly, no clock — so the inversion
    // above has not turned the comparison off.
    child.expires_at = Some(2_000_000);
    assert!(
        !is_attenuated(&child, &parent, "test_peer"),
        "control: a later `expires_at` than the parent's is refused"
    );
}

// -------------------------------------------------------------------
// PR-2 / PR-6 conformance — PROPOSAL-ROLE-V2.0-PRODUCTION-READINESS
// SEC-2 assign↔exclude atomicity (TV-RD-RACE-AE)
// -------------------------------------------------------------------

/// TV-RD-RACE-AE: concurrent :assign + :exclude must NEVER leave a state
/// where an exclusion entity is bound AND a role-derived cap for the same
/// (context, peer) is also bound. The forbidden state is the
/// privilege-escalation outcome the SEC-2 race produced before the
/// post-issue rollback landed.
///
/// Multi-thread runtime is required to surface the race — a single-threaded
/// runtime would serialize the two `.await` points and never interleave the
/// `is_excluded` pre-check with the `:exclude` sweep. 100 iterations matches
/// Go's `TestSEC2_AssignExcludeRace` shape from
/// `entity-core-go/ext/role/security_test.go`.
///
/// Future work: complementary loom-based concurrency-permutation testing —
/// see `docs/BACKLOG.md`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pr2_tv_rd_race_ae_assign_vs_exclude_atomicity() {
    const ITERATIONS: usize = 100;
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "race-ctx",
        "operator",
        vec![shared_template_grant()],
    );

    for i in 0..ITERATIONS {
        // Fresh assignee per iteration so prior iterations' state can't mask
        // the bug. Seed bytes = iteration counter spread across a 32-byte key.
        let seed_byte = (i as u8).wrapping_add(0x10);
        let (alice_hash, alice_seg) = make_assignee(&cs, seed_byte);

        let assignment_path = format!(
            "/{}/{}",
            pid,
            path_role_assignment("race-ctx", &alice_seg, "operator")
        );
        let exclusion_path = format!("/{}/{}", pid, path_role_exclusion("race-ctx", &alice_seg));
        let cap_prefix = format!(
            "/{}/{}",
            pid,
            prefix_role_derived_peer("race-ctx", &alice_seg)
        );

        // Two contending tasks. Race the dispatch through the role handler
        // on independent worker threads.
        let h1 = handler.clone();
        let h2 = handler.clone();
        let pid1 = pid.clone();
        let pid2 = pid.clone();
        let assignment_path_for_assign = assignment_path.clone();
        let exclusion_path_for_exclude = exclusion_path.clone();

        let assign_task = tokio::spawn(async move {
            let ctx = build_ctx(
                "assign",
                &assignment_path_for_assign,
                assign_params("operator"),
                Some(wildcard_cap(identity_hash)),
                &pid1,
                identity_hash,
            );
            let _ = h1.handle(&ctx).await;
        });
        let exclude_task = tokio::spawn(async move {
            let ctx = build_ctx(
                "exclude",
                &exclusion_path_for_exclude,
                empty_params(),
                Some(wildcard_cap(identity_hash)),
                &pid2,
                identity_hash,
            );
            let _ = h2.handle(&ctx).await;
        });
        let _ = tokio::join!(assign_task, exclude_task);

        // Invariant: exclusion bound ⇒ no role-derived cap for this peer.
        let exclusion_bound = li.get(&exclusion_path).is_some();
        let cap_count = count_caps(&li, &cs, &cap_prefix);
        if exclusion_bound {
            assert_eq!(
                cap_count, 0,
                "iteration {i}: SEC-2 violation — exclusion bound at {exclusion_path} \
                 but {cap_count} role-derived cap(s) survive at {cap_prefix} \
                 (assignee hash: {alice_hash:?})"
            );
        }
        // The reverse is allowed: cap exists with no exclusion (assign won).
    }
}

// -------------------------------------------------------------------
// PR-1 / PR-6 conformance — PROPOSAL-ROLE-V2.0-PRODUCTION-READINESS
// (role-derived caps as root caps; delegation chain depth)
// -------------------------------------------------------------------

/// TV-RD-NON-DEV-PEER (unit-level): role-derived caps issued by `:assign`
/// MUST be root caps (`parent: null`). This is the structural property that
/// makes use-time chain validation succeed under a narrowed handler grant —
/// pre-PR-1 the cap had `parent: handler_grant_hash` and chain-walk would
/// reject it on a non-dev peer where `is_attenuated(role_grants, handler_grant)`
/// returns false. The wire-level non-dev-peer round-trip is exercised by the
/// Go validator suite; this test pins the local invariant.
#[tokio::test]
async fn pr1_assign_role_derived_cap_is_root_cap() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );
    let (_, alice_seg) = make_assignee(&cs, 0xA1);
    let assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &alice_seg, "member")
    );
    let result = handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("member"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(result.status, STATUS_OK);

    let prefix = format!(
        "/{}/{}",
        pid,
        prefix_role_derived_peer("group/team-alpha", &alice_seg)
    );
    let entries = li.list(&prefix);
    let cap_entry = entries
        .iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .expect("role-derived cap entry");
    let token =
        CapabilityToken::from_entity(&cs.load(&cap_entry.hash).await.unwrap().unwrap()).unwrap();
    assert_eq!(
        token.parent, None,
        "PR-1: role-derived cap MUST be a root cap (parent: null) — see \
         PROPOSAL-ROLE-V2.0-PRODUCTION-READINESS §2.4"
    );
    match token.granter {
        Granter::Single(h) => assert_eq!(
            h, identity_hash,
            "granter is the local peer's identity-entity content hash (§2.2)"
        ),
        _ => panic!("expected single-sig granter"),
    }
}

// ⛔ **The two role-derived seam rows are DELETED** — revision 11 withdrew the
// seam rule (`entity-core-protocol` `42ee763`). This was go's "door 4"; both
// seats built it and both deleted it. The authority check on a derivation is
// RL2 alone again.
//
// ⭐ **What the pair demonstrated is worth keeping in words:** the deny row
// needed the admit twin, because a derivation that stripped every seam
// *unconditionally* would have satisfied the deny row while implementing a
// different and unruled rule. Every deny row owes an admit twin — see
// `docs/agents/memory/TESTING-AND-EVIDENCE.md`.

/// TV-RD-DELEGATE-CHAIN-DEPTH: with PR-1, delegation chains collapse to
/// depth 2 (delegation cap → role-derived root cap). Depth convention per
/// PR-6: link count from leaf to root, root has depth 1. Pre-PR-1 was
/// depth 3 (delegation → role-derived → handler-grant root).
#[tokio::test]
async fn pr1_delegate_chain_depth_is_two() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(
        &cs,
        &li,
        &pid,
        "group/team-alpha",
        "member",
        vec![shared_template_grant()],
    );

    // Assign the LOCAL peer (delegator) to the member role.
    let local_seg = peer_segment_from_hash(&identity_hash);
    let local_assignment_path = format!(
        "/{}/{}",
        pid,
        path_role_assignment("group/team-alpha", &local_seg, "member")
    );
    handler
        .handle(&build_ctx(
            "assign",
            &local_assignment_path,
            assign_params("member"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();

    let (carol_hash, carol_seg) = make_assignee(&cs, 0xC0);
    let scope = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/group/team-alpha/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    handler
        .handle(&build_ctx(
            "delegate",
            "ignored",
            delegate_params(carol_hash, "group/team-alpha", "member", &scope, None),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();

    // Walk the delegation cap's parent chain: delegation → role-derived → null.
    let carol_prefix = format!(
        "/{}/{}",
        pid,
        prefix_role_derived_peer("group/team-alpha", &carol_seg)
    );
    let delegation_cap_hash = li
        .list(&carol_prefix)
        .into_iter()
        .find(|e| {
            cs.header(&e.hash)
                .is_some_and(|ent| ent.entity_type == "system/capability/token")
        })
        .expect("delegation cap")
        .hash;

    let mut depth = 0;
    let mut cursor = Some(delegation_cap_hash);
    while let Some(h) = cursor {
        depth += 1;
        let entity = cs.load(&h).await.unwrap().expect("cap in store");
        let token = CapabilityToken::from_entity(&entity).unwrap();
        cursor = token.parent;
        assert!(depth <= 8, "chain depth runaway — guard against cycles");
    }
    assert_eq!(
        depth, 2,
        "PR-1: delegation chain depth MUST be 2 (delegation → role-derived root)"
    );
}

#[tokio::test]
async fn unknown_op_returns_400() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    let ctx = build_ctx(
        "frobnicate",
        "system/role/admin/assignment/00aa/operator",
        empty_params(),
        Some(wildcard_cap(identity_hash)),
        &pid,
        identity_hash,
    );
    let result = handler.handle(&ctx).await.unwrap();
    assert_eq!(result.status, 501);
    // §3.3's 501 row (0.8.2.7): the unit of conformance is the code SLOT, so
    // the pair is pinned. This asserted the status alone, which is what let
    // five spellings share one slot across the cohort.
    assert!(
        result
            .result
            .data
            .windows(21)
            .any(|w| w == b"unsupported_operation"),
        "the 501 slot carries exactly one spelling"
    );
}

// ===========================================================================
// EXTENSION-ROLE §4.7 — initial-grant-policy resolver dispatch
// (recognize-on-attestation).
// ===========================================================================

mod policy_tests {
    use super::*;
    use crate::data::{
        RoleInitialGrantPolicyData, MODE_ANONYMOUS_ALLOW, MODE_RECOGNIZE_ON_ATTESTATION,
    };
    use crate::policy::PolicyResolverDeps;
    use entity_attestation::{AttestationData, AttestationIndex};

    /// §4.7's resolution over a fixture's ready stores (step 5 (d2) deleted
    /// the synchronous form these rows drove): the awaited resolution, polled
    /// to completion, and a read that failed is a fixture error.
    fn resolve_grants(deps: &PolicyResolverDeps, connecting: &Hash) -> Option<Vec<GrantEntry>> {
        use std::future::Future;
        let mut f = std::pin::pin!(crate::policy::resolve_grants_awaited(
            deps, connecting, None
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(r) => r.expect("the fixture's stores are readable"),
            std::task::Poll::Pending => panic!("the fixture's stores would wait"),
        }
    }

    fn make_deps(
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn LocationIndex>,
        pid: String,
    ) -> (PolicyResolverDeps, Arc<AttestationIndex>) {
        let idx = Arc::new(AttestationIndex::new());
        let deps = PolicyResolverDeps {
            content_store: cs,
            location_index: li,
            attestation_index: idx.clone(),
            local_peer_id: pid,
        };
        (deps, idx)
    }

    fn put_policy(
        cs: &Arc<dyn ContentStore>,
        li: &Arc<dyn LocationIndex>,
        pid: &str,
        policy: &RoleInitialGrantPolicyData,
    ) {
        let entity = policy.to_entity().unwrap();
        let hash = cs.put(entity).unwrap();
        li.set(&format!("/{}/system/role/initial-grant-policy", pid), hash);
    }

    fn put_peer_config_with_quorum(
        cs: &Arc<dyn ContentStore>,
        li: &Arc<dyn LocationIndex>,
        pid: &str,
        trusts_quorum: Hash,
    ) {
        let data = to_ecf(&Value::Map(vec![
            (text("bindings"), Value::Array(vec![])),
            (text("controller_grants"), Value::Array(vec![])),
            (
                text("trusts_quorum"),
                Value::Bytes(trusts_quorum.to_bytes().to_vec()),
            ),
        ]));
        let entity = Entity::new("system/identity/peer-config", data).unwrap();
        let hash = cs.put(entity).unwrap();
        li.set(&format!("/{}/system/identity/peer-config", pid), hash);
    }

    fn guest_grants() -> Vec<GrantEntry> {
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/public/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }]
    }

    fn put_identity_cert(
        cs: &Arc<dyn ContentStore>,
        idx: &Arc<AttestationIndex>,
        attesting: Hash,
        attested: Hash,
        function: &str,
    ) -> Hash {
        let att = AttestationData {
            attesting,
            attested,
            properties: vec![
                (
                    ciborium::Value::Text("function".into()),
                    ciborium::Value::Text(function.into()),
                ),
                (
                    ciborium::Value::Text("kind".into()),
                    ciborium::Value::Text("identity-cert".into()),
                ),
                (
                    ciborium::Value::Text("mode".into()),
                    ciborium::Value::Text("public".into()),
                ),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let hash = entity.content_hash;
        cs.put(entity).unwrap();
        idx.insert(hash, att);
        hash
    }

    #[test]
    fn anonymous_deny_returns_none_when_policy_absent() {
        let (_h, cs, li, pid, _ih) = fixture();
        let (deps, _idx) = make_deps(cs, li, pid);
        let connecting = Hash::compute("system/peer", b"some-peer");
        assert!(resolve_grants(&deps, &connecting).is_none());
    }

    #[test]
    fn anonymous_allow_returns_role_grants_for_unknown_peer() {
        let (_h, cs, li, pid, _ih) = fixture();
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_ANONYMOUS_ALLOW.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: false,
            },
        );
        let (deps, _idx) = make_deps(cs, li, pid);
        let connecting = Hash::compute("system/peer", b"unknown");
        let grants = resolve_grants(&deps, &connecting).unwrap();
        assert_eq!(grants, guest_grants());
    }

    /// ⛔ **§4.7's awaited resolution answers a read it could not make as
    /// `Err`** (step 5 (d1)) — the connect handler's to refuse, never the
    /// static fallback, which is another key's grants. Control: readable, it
    /// answers the role's grants. (Step 5 (d2) deleted the synchronous form
    /// this row also drove, which answered the failed read as absent.)
    #[tokio::test]
    async fn d1_the_awaited_resolution_is_an_error_on_a_failed_read() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let pid = Keypair::from_seed(TEST_SEED).peer_id().as_str().to_string();
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_ANONYMOUS_ALLOW.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: false,
            },
        );
        let role_def = li
            .get(&format!(
                "/{}/{}",
                pid,
                path_role_definition("public", "guest")
            ))
            .unwrap();
        let (deps, _idx) = make_deps(cs, li, pid);
        let connecting = Hash::compute("system/peer", b"unknown");
        assert_eq!(
            crate::policy::resolve_grants_awaited(&deps, &connecting, None)
                .await
                .unwrap(),
            Some(guest_grants()),
            "control: awaited"
        );
        cold.make_unreadable(role_def);
        assert!(
            crate::policy::resolve_grants_awaited(&deps, &connecting, None)
                .await
                .is_err(),
            "a role definition the store could not read was answered as none"
        );
    }

    #[test]
    fn anonymous_allow_falls_through_when_role_def_missing() {
        let (_h, cs, li, pid, _ih) = fixture();
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_ANONYMOUS_ALLOW.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: false,
            },
        );
        let (deps, _idx) = make_deps(cs, li, pid);
        let connecting = Hash::compute("system/peer", b"unknown");
        assert!(resolve_grants(&deps, &connecting).is_none());
    }

    /// Real keys for the recognition rows: a 2-of-3 quorum bound at its
    /// canonical path, a controller and a connecting agent — and QUORUM's
    /// attesting verifier installed on the index, as `QuorumHandler::new`
    /// does at a peer (item 26).
    struct Signed {
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn LocationIndex>,
        idx: Arc<AttestationIndex>,
        deps: PolicyResolverDeps,
        quorum: Hash,
        members: Vec<Keypair>,
        controller: Keypair,
        agent: Keypair,
    }

    fn signed_fixture() -> Signed {
        let (_h, cs, li, pid, _ih) = fixture();
        let identity = |seed: u8| {
            let kp = Keypair::from_seed([seed; 32]);
            cs.put(kp.peer_entity().unwrap()).unwrap();
            kp
        };
        let members: Vec<Keypair> = (1..=3).map(identity).collect();
        let controller = identity(20);
        let agent = identity(30);
        let q = entity_quorum::QuorumData {
            signers: members
                .iter()
                .map(|k| k.peer_entity().unwrap().content_hash)
                .collect(),
            threshold: 2,
            signer_resolution: None,
            name: None,
            metadata: None,
        };
        let qe = q.to_entity().unwrap();
        let quorum = qe.content_hash;
        cs.put(qe).unwrap();
        li.set(
            &format!("/{}/{}", pid, entity_quorum::path_quorum(&quorum)),
            quorum,
        );
        put_peer_config_with_quorum(&cs, &li, &pid, quorum);
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_RECOGNIZE_ON_ATTESTATION.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: true,
            },
        );
        let (deps, idx) = make_deps(cs.clone(), li.clone(), pid);
        entity_quorum::register_attesting_verifier(
            &idx,
            entity_quorum::ResolverRegistry::new(),
            Arc::new(entity_quorum::SignerSetCache::new()),
        );
        Signed {
            cs,
            li,
            idx,
            deps,
            quorum,
            members,
            controller,
            agent,
        }
    }

    impl Signed {
        fn hash(kp: &Keypair) -> Hash {
            kp.peer_entity().unwrap().content_hash
        }

        fn sign(&self, target: &Hash, by: &[&Keypair]) {
            for kp in by {
                let sig = entity_types::SignatureData {
                    target: *target,
                    signer: Self::hash(kp),
                    signature: kp.sign(&target.to_bytes()).to_vec(),
                };
                let e = sig.to_entity().unwrap();
                let h = e.content_hash;
                self.cs.put(e).unwrap();
                self.li
                    .set(&invariant_signature_path(kp.peer_id().as_str(), target), h);
            }
        }

        fn revoke(&self, target: Hash, by: &[&Keypair]) {
            let att = AttestationData {
                attesting: self.quorum,
                attested: target,
                properties: vec![(
                    ciborium::Value::Text("kind".into()),
                    ciborium::Value::Text(entity_attestation::KIND_REVOCATION.into()),
                )],
                supersedes: None,
                not_before: None,
                expires_at: None,
            };
            let e = att.to_entity().unwrap();
            let h = e.content_hash;
            self.cs.put(e).unwrap();
            self.idx.insert(h, att);
            self.sign(&h, by);
        }

        fn recognized(&self) -> bool {
            resolve_grants(&self.deps, &Self::hash(&self.agent)).is_some()
        }
    }

    #[test]
    fn recognize_on_attest_positive_returns_role_grants() {
        let f = signed_fixture();
        let ctrl = Signed::hash(&f.controller);
        let ccert = put_identity_cert(&f.cs, &f.idx, f.quorum, ctrl, "controller");
        f.sign(&ccert, &[&f.members[0], &f.members[1]]);
        let acert = put_identity_cert(&f.cs, &f.idx, ctrl, Signed::hash(&f.agent), "agent");
        f.sign(&acert, &[&f.controller]);
        let grants = resolve_grants(&f.deps, &Signed::hash(&f.agent)).unwrap();
        assert_eq!(grants, guest_grants());
    }

    /// ⛔ go `-11-02-b` §3a (`role_recognition_counts_only_signed_certs`):
    /// an UNSIGNED agent cert under a genuine controller recognized the
    /// connecting peer and bypassed `identity_required` (ROLE §4.7 says
    /// *signed*). This row's positive twin passed on two unsigned certs.
    #[test]
    fn recognition_refuses_an_unsigned_agent_cert() {
        let f = signed_fixture();
        let ctrl = Signed::hash(&f.controller);
        let ccert = put_identity_cert(&f.cs, &f.idx, f.quorum, ctrl, "controller");
        f.sign(&ccert, &[&f.members[0], &f.members[1]]);
        put_identity_cert(&f.cs, &f.idx, ctrl, Signed::hash(&f.agent), "agent");
        assert!(
            !f.recognized(),
            "an unsigned agent cert recognized the peer"
        );
    }

    /// The same, one link up: an unsigned controller cert from the trusted
    /// quorum, and a genuinely signed agent cert under it.
    #[test]
    fn recognition_refuses_an_unsigned_controller_cert() {
        let f = signed_fixture();
        let ctrl = Signed::hash(&f.controller);
        put_identity_cert(&f.cs, &f.idx, f.quorum, ctrl, "controller");
        let acert = put_identity_cert(&f.cs, &f.idx, ctrl, Signed::hash(&f.agent), "agent");
        f.sign(&acert, &[&f.controller]);
        assert!(
            !f.recognized(),
            "an unsigned controller cert recognized the peer"
        );
    }

    /// ⛔ **S-34** (go `-10-29-d` §3; companion §4 *a quorum's revocation
    /// counts at every reader*): a 2-of-3 quorum revokes the controller cert
    /// with 2 signatures → the agent is not recognized. This reader's
    /// liveness was the single-sig default, which counted no K-of-N
    /// revocation; item 26 fixes the default, not ROLE. Control: K − 1 → the
    /// cert stays live and the agent is recognized.
    #[test]
    fn a_quorums_revocation_of_the_controller_counts_at_recognition() {
        let f = signed_fixture();
        let ctrl = Signed::hash(&f.controller);
        let ccert = put_identity_cert(&f.cs, &f.idx, f.quorum, ctrl, "controller");
        f.sign(&ccert, &[&f.members[0], &f.members[1]]);
        let acert = put_identity_cert(&f.cs, &f.idx, ctrl, Signed::hash(&f.agent), "agent");
        f.sign(&acert, &[&f.controller]);
        f.revoke(ccert, &[&f.members[2]]);
        assert!(f.recognized(), "control: K − 1 signatures revoke nothing");
        f.revoke(ccert, &[&f.members[0], &f.members[1]]);
        assert!(
            !f.recognized(),
            "a K-of-N revocation of the controller cert"
        );
    }

    #[test]
    fn recognize_on_attest_bare_keypair_fails_when_identity_required() {
        let (_h, cs, li, pid, _ih) = fixture();
        let quorum_id = Hash::compute("system/quorum", b"quorum-A");
        put_peer_config_with_quorum(&cs, &li, &pid, quorum_id);
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_RECOGNIZE_ON_ATTESTATION.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: true,
            },
        );
        let (deps, _idx) = make_deps(cs, li, pid);
        let connecting = Hash::compute("system/peer", b"bare-keypair");
        assert!(resolve_grants(&deps, &connecting).is_none());
    }

    #[test]
    fn recognize_on_attest_unrelated_controller_is_rejected() {
        let (_h, cs, li, pid, _ih) = fixture();
        let trusted_quorum = Hash::compute("system/quorum", b"quorum-A");
        let rogue_quorum = Hash::compute("system/quorum", b"rogue");
        put_peer_config_with_quorum(&cs, &li, &pid, trusted_quorum);
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_RECOGNIZE_ON_ATTESTATION.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: true,
            },
        );

        let rogue_controller = Hash::compute("system/peer", b"rogue-controller");
        let connecting = Hash::compute("system/peer", b"rogue-agent");
        let (deps, idx) = make_deps(cs.clone(), li.clone(), pid.clone());
        put_identity_cert(&cs, &idx, rogue_quorum, rogue_controller, "controller");
        put_identity_cert(&cs, &idx, rogue_controller, connecting, "agent");

        assert!(resolve_grants(&deps, &connecting).is_none());
    }

    #[test]
    fn layer2_exclusion_blocks_anonymous_allow() {
        let (_h, cs, li, pid, _ih) = fixture();
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: MODE_ANONYMOUS_ALLOW.into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: false,
            },
        );
        let connecting = Hash::compute("system/peer", b"excluded-peer");
        let peer_seg = peer_segment_from_hash(&connecting);
        let exclusion = RoleExclusionData {
            excluded_by: Hash::compute("system/peer", b"admin"),
            excluded_at: 1,
            reason: None,
        };
        let entity = exclusion.to_entity().unwrap();
        let hash = cs.put(entity).unwrap();
        li.set(
            &format!("/{}/{}", pid, path_role_exclusion("public", &peer_seg)),
            hash,
        );
        let (deps, _idx) = make_deps(cs, li, pid);
        assert!(resolve_grants(&deps, &connecting).is_none());
    }

    #[test]
    fn unknown_mode_fails_closed() {
        let (_h, cs, li, pid, _ih) = fixture();
        put_role_definition(&cs, &li, &pid, "public", "guest", guest_grants());
        put_policy(
            &cs,
            &li,
            &pid,
            &RoleInitialGrantPolicyData {
                unknown_peer: "unknown-mode".into(),
                default_role: Some("guest".into()),
                default_context: Some("public".into()),
                identity_required: false,
            },
        );
        let (deps, _idx) = make_deps(cs, li, pid);
        let connecting = Hash::compute("system/peer", b"any");
        assert!(resolve_grants(&deps, &connecting).is_none());
    }
}

// ===========================================================================
// ENTITY-CORE-PROTOCOL §3.3 (0.8.2.18) — absent is `path_required`, more than
// one is `ambiguous_resource`. EXTENSION-ROLE §4.3 v2.2 swept `assign`'s
// pseudocode; the §3.3 rule is general, so it binds all six ops that derive a
// path from `resource.targets[0]`.
// ===========================================================================

/// The six role operations that read `EXECUTE.resource.targets[0]`. `delegate`
/// is deliberately absent — it takes its target from params and binds no path,
/// which is §3.3's own *"an operation that targets no entity binding carries no
/// requirement."*
const PATH_OPS: [&str; 6] = [
    "assign",
    "unassign",
    "exclude",
    "unexclude",
    "define",
    "re-derive",
];

fn ctx_with_resource(
    operation: &str,
    resource_target: Option<ResourceTarget>,
    pid: &str,
    identity_hash: Hash,
) -> HandlerContext {
    let mut ctx = build_ctx(
        operation,
        "system/role/admin/assignment/00aa/operator",
        empty_params(),
        Some(wildcard_cap(identity_hash)),
        pid,
        identity_hash,
    );
    ctx.resource_target = resource_target;
    ctx
}

fn code_of(result: &entity_handler::HandlerResult) -> String {
    entity_handler::decode_error_entity(&result.result)
        .and_then(|(code, _)| code)
        .unwrap_or_default()
}

/// **The absent arm.** Every path-taking op answers `400 path_required` — the
/// remedy is *supply a resource*, which is a different instruction from *fix
/// your request*, and the code is what selects it.
///
/// **This is not a code-widening, it is an inversion being corrected.**
/// `RoleHandler::resource_path` used to be `targets.first().cloned()`, so `None`
/// meant *absent* and every call site answered `ambiguous_resource` for it — the
/// one code §3.3 assigns to the other input.
///
/// **Mutation RUN, not predicted** — restoring the pre-sweep body
/// (`targets.first().cloned()` with one collapsed `ambiguous_resource`) scored
/// `72 passed; 2 failed`: **this row and the discriminator below**. Both, and
/// that is the finding — the old guard was wrong in *both* directions at once,
/// so a single reddened row would have understated it.
#[tokio::test]
async fn an_absent_resource_is_path_required_on_every_path_taking_op() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    for op in PATH_OPS {
        for (label, rt) in [
            ("absent", None),
            (
                "empty targets",
                Some(ResourceTarget {
                    targets: vec![],
                    exclude: vec![],
                }),
            ),
        ] {
            let ctx = ctx_with_resource(op, rt, &pid, identity_hash);
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, 400, "{op} / {label}");
            assert_eq!(
                code_of(&r),
                "path_required",
                "{op} / {label}: §3.3 — an operation whose spec requires a \
                 resource answers ABSENT with path_required"
            );
        }
    }
}

/// **The discriminating control, and it is the half the old code could never
/// answer.** More than one target is `ambiguous_resource` — and before this
/// sweep `resource_path` took `targets.first()`, so a two-target request was
/// **silently accepted** and acted on the first one. So this row is not merely
/// the other half of a relabel: it is a refusal that did not exist.
///
/// Without it, "absent is now `path_required`" is indistinguishable from
/// "`ambiguous_resource` was deleted from this handler" — the two edits are one
/// line apart, and only a row that still demands the *other* code tells them
/// apart.
///
/// **Mutation RUN, not predicted** — relabelling the ambiguous arm
/// `path_required` (the relabel-instead-of-discriminate edit) scored `73 passed;
/// 1 failed`: **this row only**, with the absent row above green. Disjoint from
/// the mutation above, which is what makes the pair orthogonal rather than two
/// spellings of one assertion.
#[tokio::test]
async fn more_than_one_resource_target_is_ambiguous_resource_and_is_refused() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    for op in PATH_OPS {
        let ctx = ctx_with_resource(
            op,
            Some(ResourceTarget {
                targets: vec![
                    "system/role/admin/assignment/00aa/operator".to_string(),
                    "system/role/admin/assignment/00bb/operator".to_string(),
                ],
                exclude: vec![],
            }),
            &pid,
            identity_hash,
        );
        let r = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, 400,
            "{op}: two targets is not a request this handler may act on — it \
             used to take the first one and proceed"
        );
        assert_eq!(code_of(&r), "ambiguous_resource", "{op}");
    }
}

// ---------------------------------------------------------------------------
// X-12 / E7: ROLE's mints read the caller's capability in its granter's frame
// ---------------------------------------------------------------------------
//
// `POST-0.8.3.31-A` DRAFT 2 §1.4 E7: the synthetic capability is this peer's
// and read locally; `caller_capability` is read in its granter's frame — at
// assign, and "by reference" at define and re-derive. The discriminating pair
// is arm E's shape: a FOREIGN-granted `*` is `/{X}/*` and covers nothing here
// (local-both read it as `/{P}/*` and admitted the role), while a foreign
// `/*/*` is the control that shows the refusal is the frame, not the cap.

fn x12_foreign_cap(resources: &str) -> (CapabilityToken, Entity) {
    let x = Keypair::from_seed([0x5A; 32]);
    let x_entity = x.peer_entity().unwrap();
    let mut cap = make_caller_cap(
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::all(),
            resources: PathScope::new(vec![resources.into()]),
            operations: IdScope::all(),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        x_entity.content_hash,
    );
    cap.granter = Granter::Single(x_entity.content_hash);
    (cap, x_entity)
}

fn x12_ctx(
    op: &str,
    resource: &str,
    params: Entity,
    resources: &str,
    pid: &str,
    identity_hash: Hash,
) -> HandlerContext {
    let (cap, x_entity) = x12_foreign_cap(resources);
    let mut ctx = build_ctx(op, resource, params, Some(cap), pid, identity_hash);
    ctx.included.insert(x_entity.content_hash, x_entity);
    ctx
}

#[tokio::test]
async fn x12_assign_reads_the_assigners_capability_in_its_granters_frame() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(&cs, &li, &pid, "g", "member", vec![shared_template_grant()]);
    let (_, alice) = make_assignee(&cs, 0xB1);
    let path = format!("/{}/{}", pid, path_role_assignment("g", &alice, "member"));

    let r = handler
        .handle(&x12_ctx(
            "assign",
            &path,
            assign_params("member"),
            "*",
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (STATUS_FORBIDDEN, "scope_exceeds_authority"),
        "a foreign `*` is the granter's namespace and covers no role grant here"
    );
    assert!(li.get(&path).is_none());

    let r = handler
        .handle(&x12_ctx(
            "assign",
            &path,
            assign_params("member"),
            "/*/*",
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(r.status, STATUS_OK, "control: a foreign `/*/*` covers it");
}

#[tokio::test]
async fn x12_define_reads_the_definers_capability_in_its_granters_frame() {
    let (handler, _cs, _li, pid, identity_hash) = fixture();
    let role_path = format!("/{}/{}", pid, path_role_definition("g", "op"));
    let params = || define_params(&[shared_template_grant()]);

    let r = handler
        .handle(&x12_ctx(
            "define",
            &role_path,
            params(),
            "*",
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        (r.status, code_of(&r).as_str()),
        (STATUS_FORBIDDEN, "scope_exceeds_authority")
    );
    let r = handler
        .handle(&x12_ctx(
            "define",
            &role_path,
            params(),
            "/*/*",
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        r.status, STATUS_OK,
        "control arm: a foreign `/*/*` covers it"
    );
}

#[tokio::test]
async fn x12_re_derive_reads_the_callers_capability_in_its_granters_frame() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    put_role_definition(&cs, &li, &pid, "g", "op", vec![shared_template_grant()]);
    let (_, alice) = make_assignee(&cs, 0xB2);
    let assignment = format!("/{}/{}", pid, path_role_assignment("g", &alice, "op"));
    handler
        .handle(&build_ctx(
            "assign",
            &assignment,
            assign_params("op"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    let role_path = format!("/{}/{}", pid, path_role_definition("g", "op"));
    let req = || {
        Entity::new(
            "system/role/re-derive-request",
            to_ecf(&Value::Map(vec![(text("role"), text("op"))])),
        )
        .unwrap()
    };
    let skipped = |r: &entity_handler::HandlerResult| {
        r.result
            .data
            .windows(b"skipped_grantees".len())
            .any(|w| w == b"skipped_grantees")
    };

    let r = handler
        .handle(&x12_ctx(
            "re-derive",
            &role_path,
            req(),
            "*",
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        r.status, STATUS_OK,
        "SI-15: a skip never aborts the cascade"
    );
    assert!(skipped(&r), "a foreign `*` re-mints nothing for alice");

    let r = handler
        .handle(&x12_ctx(
            "re-derive",
            &role_path,
            req(),
            "/*/*",
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert!(!skipped(&r), "control: a foreign `/*/*` re-mints");
}

async fn linked_token(
    cs: &Arc<dyn ContentStore>,
    li: &Arc<dyn LocationIndex>,
    pid: &str,
    context: &str,
    seg: &str,
    role: &str,
) -> Option<Hash> {
    let h = li.get(&format!(
        "/{}/{}",
        pid,
        path_role_derived_link(context, seg, role)
    ))?;
    RoleDerivedTokenLinkData::from_entity(&cs.load(&h).await.unwrap()?)
        .ok()
        .map(|l| l.token_hash)
}

fn marked(li: &Arc<dyn LocationIndex>, pid: &str, token: &Hash) -> bool {
    li.get(&entity_hash::revocation_marker_path(pid, token))
        .is_some()
}

/// ⛔ **RD-MULTI / N3: re-deriving R1 revokes ONLY R1's T_old.** B holds R1 and
/// R2 in one context, and holds a third token there it did not get from R1;
/// all three live under `role-derived/{ctx}/{B}/`. Re-derive used to sweep
/// that whole prefix, marking R2's token and the third one too. Judged by the
/// MARKER, which is what `is_revoked` reads, never by whether a path is bound.
#[tokio::test]
async fn rd_multi_re_deriving_one_role_leaves_the_peers_other_tokens_live() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    let ctxn = "admin";
    put_role_definition(&cs, &li, &pid, ctxn, "r1", vec![shared_template_grant()]);
    // R2's grants differ from R1's, so B's two tokens are two entities.
    let mut r2_grant = shared_template_grant();
    r2_grant.operations = IdScope::new(vec!["get".into()]);
    put_role_definition(&cs, &li, &pid, ctxn, "r2", vec![r2_grant]);
    let (_, b_seg) = make_assignee(&cs, 0xA2);
    for role in ["r1", "r2"] {
        let r = handler
            .handle(&build_ctx(
                "assign",
                &format!("/{}/{}", pid, path_role_assignment(ctxn, &b_seg, role)),
                assign_params(role),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK);
    }
    let b_r1_old = linked_token(&cs, &li, &pid, ctxn, &b_seg, "r1")
        .await
        .unwrap();
    let b_r2 = linked_token(&cs, &li, &pid, ctxn, &b_seg, "r2")
        .await
        .unwrap();
    assert_ne!(b_r2, b_r1_old, "fixture: distinct tokens");
    // A token under B's prefix that no linkage of B's names (a delegation B
    // received has this shape).
    let other = cs
        .put(
            Entity::new(
                "system/capability/token",
                to_ecf(&Value::Map(vec![(text("other"), text("token"))])),
            )
            .unwrap(),
        )
        .unwrap();
    li.set(
        &format!(
            "/{}/{}{}",
            pid,
            prefix_role_derived_peer(ctxn, &b_seg),
            "other"
        ),
        other,
    );

    // Re-derive R1 only, after the clock moves.
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    let r = handler
        .handle(&build_ctx(
            "re-derive",
            &format!("/{}/{}", pid, path_role_definition(ctxn, "r1")),
            empty_params(),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(r.status, STATUS_OK);

    assert!(marked(&li, &pid, &b_r1_old), "R1's T_old is revoked");
    let b_r1_new = linked_token(&cs, &li, &pid, ctxn, &b_seg, "r1")
        .await
        .unwrap();
    assert_ne!(b_r1_new, b_r1_old);
    assert!(!marked(&li, &pid, &b_r1_new), "R1's T_new is live");
    assert!(
        !marked(&li, &pid, &b_r2),
        "N3: re-deriving R1 revoked B's R2 token — the whole prefix was swept"
    );
    assert!(
        !marked(&li, &pid, &other),
        "N3: re-deriving R1 revoked a token no R1 linkage names"
    );
}

/// ⛔ **A millisecond does not make a role mint unique.** Two roles with
/// EQUAL resolved grants, assigned to one peer back to back, minted
/// byte-identical tokens whenever the two `created_at`s fell in one
/// millisecond — one entity under two linkages, so unassigning R1 marked the
/// token R2's linkage names. Twenty peers raise the odds that an unfixed tree
/// collides at least once (the identity cascade measured 26 of 40 in-process).
#[tokio::test]
async fn two_roles_with_equal_grants_assigned_in_one_millisecond_are_two_tokens() {
    let (handler, cs, li, pid, identity_hash) = fixture();
    let ctxn = "admin";
    put_role_definition(&cs, &li, &pid, ctxn, "r1", vec![shared_template_grant()]);
    put_role_definition(&cs, &li, &pid, ctxn, "r2", vec![shared_template_grant()]);
    for seed in 0x10u8..0x24 {
        let (_, seg) = make_assignee(&cs, seed);
        for role in ["r1", "r2"] {
            let r = handler
                .handle(&build_ctx(
                    "assign",
                    &format!("/{}/{}", pid, path_role_assignment(ctxn, &seg, role)),
                    assign_params(role),
                    Some(wildcard_cap(identity_hash)),
                    &pid,
                    identity_hash,
                ))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK);
        }
        let t1 = linked_token(&cs, &li, &pid, ctxn, &seg, "r1")
            .await
            .unwrap();
        let t2 = linked_token(&cs, &li, &pid, ctxn, &seg, "r2")
            .await
            .unwrap();
        assert_ne!(t1, t2, "seed {seed:#x}: R1 and R2 minted ONE token");
        let r = handler
            .handle(&build_ctx(
                "unassign",
                &format!("/{}/{}", pid, path_role_assignment(ctxn, &seg, "r1")),
                empty_params(),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert!(
            !marked(&li, &pid, &t2),
            "seed {seed:#x}: unassigning R1 revoked R2"
        );
    }
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 3: a read that fails is never answered as absent
// ---------------------------------------------------------------------------

/// [`fixture`] over a store whose bodies a row can make unreadable.
#[allow(clippy::type_complexity)] // test fixture tuple; naming it adds nothing
fn cold_fixture() -> (
    Arc<RoleHandler>,
    Arc<entity_store::testing::ColdBodiesStore>,
    Arc<dyn ContentStore>,
    Arc<dyn LocationIndex>,
    String,
    Hash,
) {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let cs: Arc<dyn ContentStore> = cold.clone();
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let kp = Keypair::from_seed(TEST_SEED);
    let pid = kp.peer_id().as_str().to_string();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = identity_entity.content_hash;
    cs.put(identity_entity).unwrap();
    let handler = Arc::new(RoleHandler::new(
        cs.clone(),
        li.clone(),
        pid.clone(),
        identity_hash,
        entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed(TEST_SEED)),
    ));
    (handler, cold, cs, li, pid, identity_hash)
}

fn status_and_code(r: &entity_handler::HandlerResult) -> (u32, Option<String>) {
    (
        r.status,
        entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
    )
}

/// ⛔ **A T_old link that is bound and cannot be read is not "no T_old"**
/// (K-46, PLAN-2026-11-18-a step 3). B holds R1; B's link is made unreadable;
/// R1 is re-derived. Read with `get`, the link was `None`, so T_new was issued
/// and linked and T_old — which may be WIDER — stayed live with no marker and
/// nothing left that names it. Now `(500, storage_error)`, T_new is not
/// issued, and the link still names T_old.
#[tokio::test]
async fn re_derive_over_an_unreadable_t_old_link_is_a_storage_error_not_a_t_new_beside_a_live_t_old(
) {
    let (handler, cold, cs, li, pid, identity_hash) = cold_fixture();
    let ctxn = "admin";
    put_role_definition(&cs, &li, &pid, ctxn, "r1", vec![shared_template_grant()]);
    let (_, b_seg) = make_assignee(&cs, 0xB7);
    let r = handler
        .handle(&build_ctx(
            "assign",
            &format!("/{}/{}", pid, path_role_assignment(ctxn, &b_seg, "r1")),
            assign_params("r1"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(r.status, STATUS_OK);
    let link_path = format!("/{}/{}", pid, path_role_derived_link(ctxn, &b_seg, "r1"));
    let link_hash = li.get(&link_path).expect("the link is bound");
    let t_old = linked_token(&cs, &li, &pid, ctxn, &b_seg, "r1")
        .await
        .unwrap();
    cold.make_unreadable(link_hash);

    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    let r = handler
        .handle(&build_ctx(
            "re-derive",
            &format!("/{}/{}", pid, path_role_definition(ctxn, "r1")),
            empty_params(),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        status_and_code(&r),
        (500, Some("storage_error".to_string())),
        "an unreadable T_old link was answered as no T_old"
    );
    assert_eq!(
        li.get(&link_path),
        Some(link_hash),
        "no T_new was linked on a failed read"
    );
    assert!(
        !marked(&li, &pid, &t_old),
        "T_old is untouched, for a retry"
    );
}

/// ⛔ **A delegator's role-derived cap that is held and cannot be read is
/// `500`, not `403 no_parent_cap`** — that code names a cause (*no parent*)
/// that is not this one, and sends the caller to re-assign a role it holds.
#[tokio::test]
async fn delegate_over_an_unreadable_parent_cap_is_a_storage_error_not_no_parent_cap() {
    let (handler, cold, cs, li, pid, identity_hash) = cold_fixture();
    let ctxn = "group/team-alpha";
    put_role_definition(
        &cs,
        &li,
        &pid,
        ctxn,
        "member",
        vec![shared_template_grant()],
    );
    let local_seg = peer_segment_from_hash(&identity_hash);
    let r = handler
        .handle(&build_ctx(
            "assign",
            &format!(
                "/{}/{}",
                pid,
                path_role_assignment(ctxn, &local_seg, "member")
            ),
            assign_params("member"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(r.status, STATUS_OK);
    let parent = linked_token(&cs, &li, &pid, ctxn, &local_seg, "member")
        .await
        .unwrap();
    cold.make_unreadable(parent);
    let (carol_hash, _) = make_assignee(&cs, 0xC7);
    let scope = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["shared/group/team-alpha/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    let r = handler
        .handle(&build_ctx(
            "delegate",
            "ignored",
            delegate_params(carol_hash, ctxn, "member", &scope, None),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        status_and_code(&r),
        (500, Some("storage_error".to_string())),
        "an unreadable parent cap was answered as no parent"
    );
}

/// ⛔ **A role definition that is held and cannot be read is `500`, not
/// `404 role_not_found`.**
#[tokio::test]
async fn assign_over_an_unreadable_role_definition_is_a_storage_error_not_role_not_found() {
    let (handler, cold, cs, li, pid, identity_hash) = cold_fixture();
    let ctxn = "admin";
    put_role_definition(&cs, &li, &pid, ctxn, "r1", vec![shared_template_grant()]);
    let def = li
        .get(&format!("/{}/{}", pid, path_role_definition(ctxn, "r1")))
        .unwrap();
    cold.make_unreadable(def);
    let (_, b_seg) = make_assignee(&cs, 0xB8);
    let assignment = format!("/{}/{}", pid, path_role_assignment(ctxn, &b_seg, "r1"));
    let r = handler
        .handle(&build_ctx(
            "assign",
            &assignment,
            assign_params("r1"),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(
        status_and_code(&r),
        (500, Some("storage_error".to_string())),
        "an unreadable role definition was answered as no role"
    );
    assert_eq!(li.get(&assignment), None, "nothing is assigned");
}

// ---------------------------------------------------------------------------
// PLAN-2026-11-18-a step 4: the write path can wait, and a read that fails is
// never an absence
// ---------------------------------------------------------------------------

// The double lives in a `#[cfg(test)]` module of its own: this file is
// included only under `cfg(test)`, which a source scanner cannot see
// (`every_location_index_states_its_waiting_reads.rs` reads a file's
// production part as everything above its first `#[cfg(test)] mod`).
#[cfg(test)]
mod doubles_flaky {
    use super::*;

    /// An index whose WAITING reads fail under the prefixes a row arms — each
    /// after `allow` successful reads there — while the synchronous reads and
    /// every write answer from `inner`.
    pub(super) struct Flaky {
        inner: MemoryLocationIndex,
        armed: std::sync::Mutex<Vec<(String, usize)>>,
        /// Prefixes refused exactly once, then read as normal.
        once: std::sync::Mutex<Vec<String>>,
    }

    impl Flaky {
        pub(super) fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: MemoryLocationIndex::new(),
                armed: std::sync::Mutex::new(Vec::new()),
                once: std::sync::Mutex::new(Vec::new()),
            })
        }
        pub(super) fn arm(&self, prefix: impl Into<String>) {
            self.arm_after(prefix, 0)
        }
        pub(super) fn arm_once(&self, prefix: impl Into<String>) {
            self.once.lock().unwrap().push(prefix.into());
        }
        pub(super) fn arm_after(&self, prefix: impl Into<String>, allow: usize) {
            self.armed.lock().unwrap().push((prefix.into(), allow));
        }
        /// Whether this read is refused (counting down an arm's allowance).
        pub(super) fn refuses(&self, path: &str, scan: bool) -> bool {
            let mut once = self.once.lock().unwrap();
            if let Some(i) = once
                .iter()
                .position(|p| path.starts_with(p.as_str()) || (scan && p.starts_with(path)))
            {
                once.remove(i);
                return true;
            }
            drop(once);
            let mut armed = self.armed.lock().unwrap();
            for (p, allow) in armed.iter_mut() {
                let hit = path.starts_with(p.as_str()) || (scan && p.starts_with(path));
                if hit {
                    if *allow == 0 {
                        return true;
                    }
                    *allow -= 1;
                }
            }
            false
        }
        pub(super) fn refusal<'a, T: Send + 'a>() -> entity_store::IndexFuture<'a, T> {
            entity_store::index_ready(Err(entity_store::StoreError::Internal(
                "the index could not be read (a test double)".into(),
            )))
        }
    }

    impl LocationIndex for Flaky {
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
            if self.refuses(path, false) {
                return Self::refusal();
            }
            self.inner.lookup(path)
        }
        fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
            if self.refuses(path, false) {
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
            if self.refuses(prefix, true) {
                return Self::refusal();
            }
            self.inner.scan(prefix, after, limit)
        }
    }
}
use doubles_flaky::Flaky;

/// [`fixture`] over a [`Flaky`] index, the handler writing through a
/// dispatcher over it (the peer's wiring). The returned index is the
/// dispatcher; `flaky` is the medium under it.
#[allow(clippy::type_complexity)]
fn flaky_fixture() -> (
    Arc<RoleHandler>,
    Arc<dyn ContentStore>,
    Arc<dyn LocationIndex>,
    Arc<Flaky>,
    Arc<entity_store::NotifyingLocationIndex>,
    String,
    Hash,
) {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let flaky = Flaky::new();
    let d = Arc::new(entity_store::NotifyingLocationIndex::new(
        flaky.clone(),
        Arc::new(|_| {}),
    ));
    let li: Arc<dyn LocationIndex> = d.clone();
    let kp = Keypair::from_seed(TEST_SEED);
    let pid = kp.peer_id().as_str().to_string();
    let identity_entity = kp.peer_entity().unwrap();
    let identity_hash = identity_entity.content_hash;
    cs.put(identity_entity).unwrap();
    let handler = Arc::new(
        RoleHandler::new(
            cs.clone(),
            li.clone(),
            pid.clone(),
            identity_hash,
            entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed(TEST_SEED)),
        )
        .with_pipeline(d.clone()),
    );
    (handler, cs, li, flaky, d, pid, identity_hash)
}

fn pair_of(r: &entity_handler::HandlerResult) -> (u32, Option<String>) {
    (
        r.status,
        entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
    )
}

async fn assign_alice(
    handler: &RoleHandler,
    cs: &Arc<dyn ContentStore>,
    li: &Arc<dyn LocationIndex>,
    pid: &str,
    identity_hash: Hash,
) -> (String, String, entity_handler::HandlerResult) {
    put_role_definition(
        cs,
        li,
        pid,
        "admin",
        "operator",
        vec![shared_template_grant()],
    );
    let (_, alice) = make_assignee(cs, 0xC1);
    let assignment_path = format!(
        "/{pid}/{}",
        path_role_assignment("admin", &alice, "operator")
    );
    let r = handler
        .handle(&build_ctx(
            "assign",
            &assignment_path,
            assign_params("operator"),
            Some(wildcard_cap(identity_hash)),
            pid,
            identity_hash,
        ))
        .await
        .unwrap();
    (alice, assignment_path, r)
}

/// ⛔ **Step 4 — `:assign` cannot read the exclusion subtree: `500`, nothing
/// assigned** (layer 2 refuses what it cannot establish). And ⛔ **the
/// post-issue re-check that cannot be read rolls the mint back**: the cap is
/// marked, the answer is `500` — *not excluded* on a failed read left a cap
/// that may have landed after an `:exclude` swept.
#[tokio::test]
async fn step4_assign_refuses_an_exclusion_check_it_cannot_read_and_rolls_back_on_the_recheck() {
    let (handler, cs, li, flaky, _, pid, identity_hash) = flaky_fixture();
    let (_, alice) = make_assignee(&cs, 0xC1);
    flaky.arm(format!("/{pid}/{}", path_role_exclusion("admin", &alice)));
    let (_, assignment_path, r) = assign_alice(&handler, &cs, &li, &pid, identity_hash).await;
    assert_eq!(
        pair_of(&r),
        (500, Some("storage_error".into())),
        "pre-check"
    );
    assert!(li.get(&assignment_path).is_none(), "nothing assigned");
    assert!(
        li.list(&format!("/{pid}/{}", entity_hash::REVOCATIONS_PREFIX))
            .is_empty(),
        "nothing minted, so nothing rolled back"
    );

    let (handler, cs, li, flaky, _, pid, identity_hash) = flaky_fixture();
    let (_, alice) = make_assignee(&cs, 0xC1);
    flaky.arm_after(
        format!("/{pid}/{}", path_role_exclusion("admin", &alice)),
        1,
    );
    let (alice, _, r) = assign_alice(&handler, &cs, &li, &pid, identity_hash).await;
    assert_eq!(pair_of(&r), (500, Some("storage_error".into())), "re-check");
    let prefix = format!("/{pid}/{}", prefix_role_derived_peer("admin", &alice));
    assert_eq!(
        count_caps(&li, &cs, &prefix),
        0,
        "the rolled-back cap is unbound"
    );
    assert_eq!(
        li.list(&format!("/{pid}/{}", entity_hash::REVOCATIONS_PREFIX))
            .len(),
        1,
        "the rolled-back cap carries its marker"
    );
}

/// ⛔ **Step 4 — a store that could not do the mint's writes is `500`, not
/// `400 token_derivation_failed`**: the cap's bind did not commit.
#[tokio::test]
async fn step4_assign_whose_token_bind_does_not_commit_is_a_storage_error() {
    let (handler, cs, li, flaky, _, pid, identity_hash) = flaky_fixture();
    let (_, alice) = make_assignee(&cs, 0xC1);
    flaky.arm(format!(
        "/{pid}/{}",
        prefix_role_derived_peer("admin", &alice)
    ));
    let (_, _, r) = assign_alice(&handler, &cs, &li, &pid, identity_hash).await;
    assert_eq!(
        pair_of(&r),
        (500, Some("storage_error".into())),
        "a mint the store could not do was answered as the caller's bad request"
    );
}

/// ⛔ **Step 4 — `:define` and `:exclude` whose bind did not commit answer the
/// store's failure; `:exclude` whose sweep cannot list the tokens is `500`.**
/// The synchronous `set` had no answer, so `:define` re-derived over a
/// definition never bound; and `list` answered *no tokens*, so `:exclude`
/// swept nothing and said `200`.
#[tokio::test]
async fn step4_define_and_exclude_answer_a_bind_and_a_sweep_the_store_could_not_do() {
    // :define
    let (handler, _, li, flaky, _, pid, identity_hash) = flaky_fixture();
    let def_path = format!("/{pid}/{}", path_role_definition("admin", "operator"));
    // Once: the bind's read of what it replaces; the re-derive after it reads.
    flaky.arm_once(def_path.clone());
    let params = define_params(&[shared_template_grant()]);
    let r = handler
        .handle(&build_ctx(
            "define",
            &def_path,
            params,
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        ))
        .await
        .unwrap();
    assert_eq!(pair_of(&r), (500, Some("storage_error".into())), ":define");
    assert!(li.get(&def_path).is_none());

    // :exclude, the bind
    let (handler, cs, li, flaky, _, pid, identity_hash) = flaky_fixture();
    let (alice, _, r) = assign_alice(&handler, &cs, &li, &pid, identity_hash).await;
    assert_eq!(r.status, STATUS_OK, "fixture: assigned");
    let exclusion_path = format!("/{pid}/{}", path_role_exclusion("admin", &alice));
    let exclude = |p: &str| {
        build_ctx(
            "exclude",
            p,
            empty_params(),
            Some(wildcard_cap(identity_hash)),
            &pid,
            identity_hash,
        )
    };
    flaky.arm(exclusion_path.clone());
    let r = handler.handle(&exclude(&exclusion_path)).await.unwrap();
    assert_eq!(
        pair_of(&r),
        (500, Some("storage_error".into())),
        ":exclude bind"
    );
    assert!(li.get(&exclusion_path).is_none());

    // :exclude, the sweep
    let (handler, cs, li, flaky, _, pid, identity_hash) = flaky_fixture();
    let (alice, _, _) = assign_alice(&handler, &cs, &li, &pid, identity_hash).await;
    let exclusion_path = format!("/{pid}/{}", path_role_exclusion("admin", &alice));
    let prefix = format!("/{pid}/{}", prefix_role_derived_peer("admin", &alice));
    flaky.arm(prefix.clone());
    let r = handler.handle(&exclude(&exclusion_path)).await.unwrap();
    assert_eq!(
        pair_of(&r),
        (500, Some("storage_error".into())),
        ":exclude — a token set the sweep could not list was swept as empty"
    );
    assert_eq!(
        count_caps(&li, &cs, &prefix),
        1,
        "the token stays bound, for the next sweep"
    );
}

/// ⛔ **-K Amendment 5: the marker is written BEFORE any index of the token is
/// removed, and a marker that did not land leaves the token bound and
/// uncounted** (`ROUTING-2026-11-21-r` SA-PY-137; go `-20-c` §3 item 1: *"a
/// sweep never reports revoked when its marker write failed"*). The token's
/// marker path refuses; `:exclude` answers `500 storage_error`, the token is
/// still bound where the next sweep finds it, and no marker is held. The
/// reverse order — unbind, then fail to mark — leaves a live token no index
/// can find, which is K1's violation exactly. Control: the same exclude with
/// the marker path readable revokes and unbinds.
#[tokio::test]
async fn k_am5_an_exclude_whose_marker_does_not_land_leaves_the_token_bound_and_uncounted() {
    for refuse in [false, true] {
        let (handler, cs, li, flaky, _, pid, identity_hash) = flaky_fixture();
        let (alice, _, r) = assign_alice(&handler, &cs, &li, &pid, identity_hash).await;
        assert_eq!(r.status, STATUS_OK, "fixture: assigned");
        let prefix = format!("/{pid}/{}", prefix_role_derived_peer("admin", &alice));
        let tokens: Vec<Hash> = li.list(&prefix).iter().map(|e| e.hash).collect();
        assert_eq!(tokens.len(), 1, "fixture: one role-derived token");
        let token = tokens[0];
        if refuse {
            flaky.arm(entity_hash::revocation_marker_path(&pid, &token));
        }
        let exclusion_path = format!("/{pid}/{}", path_role_exclusion("admin", &alice));
        let r = handler
            .handle(&build_ctx(
                "exclude",
                &exclusion_path,
                empty_params(),
                Some(wildcard_cap(identity_hash)),
                &pid,
                identity_hash,
            ))
            .await
            .unwrap();
        if refuse {
            assert_eq!(
                pair_of(&r),
                (500, Some("storage_error".into())),
                "a marker that did not land is the store's failure"
            );
            assert_eq!(
                count_caps(&li, &cs, &prefix),
                1,
                "-K Am. 5: the token stays bound, for the next sweep"
            );
            assert!(!marked(&li, &pid, &token), "and nothing claims it revoked");
        } else {
            assert_eq!(r.status, STATUS_OK, "control: the exclude completes");
            assert!(marked(&li, &pid, &token), "control: the token is marked");
            assert_eq!(count_caps(&li, &cs, &prefix), 0, "control: and unbound");
        }
    }
}

/// ⛔ **Step 4 — the exclusion sweep hook's AWAITED form, on the real write
/// road**: an exclusion bound by an awaited write whose token set cannot be
/// listed halts the write `500 storage_error`, naming `role/exclusion-sweep`.
/// Control: readable, the planted token is marked and the write completes.
#[tokio::test]
async fn step4_the_exclusion_hook_that_cannot_list_halts_the_write_naming_it() {
    use entity_store::WritePipeline as _;
    for armed in [false, true] {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let flaky = Flaky::new();
        let d = Arc::new(entity_store::NotifyingLocationIndex::new(
            flaky.clone(),
            Arc::new(|_| {}),
        ));
        let pid = Keypair::from_seed(TEST_SEED).peer_id().as_str().to_string();
        let li: Arc<dyn LocationIndex> = d.clone();
        d.register_hook(Arc::new(
            crate::RoleExclusionSweepHook::new(
                cs.clone(),
                li.clone(),
                pid.clone(),
                Hash::compute("system/peer", b"this-peer"),
            )
            .with_pipeline(d.clone()),
        ));
        let (_, alice) = make_assignee(&cs, 0xC2);
        let token = cs
            .put(Entity::new("system/capability/token", to_ecf(&Value::Map(vec![]))).unwrap())
            .unwrap();
        let prefix = format!("/{pid}/{}", prefix_role_derived_peer("admin", &alice));
        flaky.set(&format!("{prefix}t1"), token);
        if armed {
            flaky.arm(prefix.clone());
        }
        let exclusion = cs
            .put(
                RoleExclusionData {
                    excluded_by: Hash::zero(),
                    excluded_at: 1,
                    reason: None,
                }
                .to_entity()
                .unwrap(),
            )
            .unwrap();
        let r = d
            .set_async(
                &format!("/{pid}/{}", path_role_exclusion("admin", &alice)),
                exclusion,
                entity_store::ExecutionContext::default(),
            )
            .await;
        assert!(r.binding_committed);
        let errored: Vec<_> = r
            .consumers_errored
            .iter()
            .map(|c| (c.consumer_name.as_str(), c.error_code, c.wire_code.as_str()))
            .collect();
        let marked = flaky
            .get(&entity_hash::revocation_marker_path(&pid, &token))
            .is_some();
        if armed {
            assert_eq!(
                errored,
                vec![("role/exclusion-sweep", 500, "storage_error")],
                "a token set the hook could not list was swept as empty"
            );
            assert!(!marked);
        } else {
            assert!(errored.is_empty(), "control: {errored:?}");
            assert!(marked, "control: the token is marked");
        }
    }
}

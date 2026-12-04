//! ⛔ **S-7's case (b) — a granter may revoke what it granted, with no
//! capability `[MUST]`** (post-`0.8.3.25`), plus **§5.5 M6 rev 4's
//! `audience`**.
//!
//! **The defect.** §6.2 said *"The caller MUST hold a cap covering
//! `system/capability:revoke` on the target token … A caller who is the
//! granter of a cap they want to disavow holds revoke authority over it
//! naturally"* — true only of the **root's own operator**. A delegator B that
//! granted C a link under A's root holds no revoke capability at A, and **A is
//! the only verifier of that chain**, so B could not revoke what it granted.
//! Measured red at this seat and at `entity-core-go` as
//! `security.revocation_by_granter_without_revoke_cap` (`403 capability_denied`).
//!
//! ⚠ **The ordering is the whole item, and getting it wrong is SILENT.** The
//! ordinary §5.2 path checks `grantee == author` and the target's expiry, and
//! **either one refuses a granter's revoke before any case-(b) logic could
//! run**: B is not the grantee of the link it granted to C, and revoking an
//! already-expired link is the common case. A seat that implements case (b)
//! *after* those checks has written code that never executes, and its tests
//! pass as long as they drive case (a). `a_granter_revoking_a_link_it_granted`
//! and `_of_an_expired_link` are the two rows that would catch it; go hit this
//! exactly (`-07-c` §3.1).

use std::collections::BTreeMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, MultiGranter, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{verify_request, ProtocolError};
use entity_types::{PeerData, SignatureData};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

struct Id {
    kp: Keypair,
    entity: Entity,
    hash: Hash,
    peer_id: String,
}

fn id(seed: u8) -> Id {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    let kp = Keypair::from_seed(bytes);
    let peer_id = kp.peer_id().to_string();
    let entity = PeerData {
        public_key: kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap();
    let hash = entity.content_hash;
    Id {
        kp,
        entity,
        hash,
        peer_id,
    }
}

fn full_grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

fn sign(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    SignatureData {
        target,
        signer,
        algorithm: "ed25519".into(),
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

fn link(
    granter: &Id,
    grantee: &Id,
    parent: Option<Hash>,
    expires_at: Option<u64>,
) -> (Entity, Entity) {
    let token = CapabilityToken {
        grants: full_grants(),
        granter: Granter::Single(granter.hash),
        grantee: grantee.hash,
        parent,
        created_at: 0,
        expires_at,
        not_before: None,
        delegation_caveats: None,
    };
    let cap = token.to_entity().unwrap();
    let sig = sign(&granter.kp, granter.hash, cap.content_hash);
    (cap, sig)
}

/// A `revoke` EXECUTE whose `capability` is `token` — case (b)'s carriage.
///
/// *"§3.2 requires `capability` on every non-connect EXECUTE. In a case-(b)
/// revoke it is the **target** — the link being revoked."*
fn revoke_execute(
    author: &Id,
    target: Hash,
    capability: Hash,
    local_peer_id: &str,
    included: Vec<Entity>,
) -> Envelope {
    let params_inner = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("token"),
        entity_ecf::Value::Bytes(target.to_bytes().to_vec()),
    )]));
    let params = Entity::new("system/capability/revoke-request", params_inner).unwrap();

    // ⛔ **`params` is spliced through `entity_wire::encode_entity`, exactly as
    // `core/peer`'s outbound encoder does — NOT hand-built as a CBOR map.**
    //
    // ⚠ **The first version of this fixture hand-built `{type, data,
    // content_hash}` and the implementation hand-read it the same way, so the
    // two agreed with each other and these four rows passed — while the
    // case-(b) predicate never fired on a real wire, because
    // `entity-core-go` sends the form `entity_wire::decode_entity` reads.**
    // Same-side round-trip tests pass with the wrong shape too; only a
    // cross-impl validator catches it, and go's did
    // (`security.revocation_by_granter_*`, three rows, `403
    // capability_denied` with the whole predicate green).
    //
    // So the fixture goes through the **encoder** and the implementation
    // through the **decoder**, which is the only arrangement in which this
    // test is evidence about the wire.
    let base = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(author.hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(capability.to_bytes().to_vec()),
        ),
        (entity_ecf::text("operation"), entity_ecf::text("revoke")),
        (entity_ecf::text("request_id"), entity_ecf::text("revoke-1")),
        (
            entity_ecf::text("uri"),
            entity_ecf::text(format!("/{local_peer_id}/system/capability")),
        ),
    ]));
    let execute_data =
        entity_wire::cbor_map_set_raw(&base, "params", &entity_wire::encode_entity(&params))
            .expect("splice params");
    let execute = Entity::new("system/protocol/execute", execute_data).unwrap();
    let exec_sig = sign(&author.kp, author.hash, execute.content_hash);

    let mut env = Envelope::new(execute);
    for e in included {
        env.include(e);
    }
    env.include(exec_sig);
    env
}

/// The verifying peer's frame — peer-id **and** `system/peer` hash (rev 6 #13,
/// which made a multi-granter `audience` a hash, so M6 is a hash compare).
fn frame(id: &Id) -> entity_protocol::LocalPeer<'_> {
    entity_protocol::LocalPeer::new(&id.peer_id, id.hash)
}

fn verify(env: &Envelope, local: &Id) -> Result<entity_protocol::VerifiedRequest, ProtocolError> {
    verify_request(env, &frame(local))
}

// ---------------------------------------------------------------------------
// Case (b)
// ---------------------------------------------------------------------------

/// ⭐ **The row the whole item exists for.** A→B→C at peer A; **B** revokes
/// C's link, presenting the chain, holding no revoke capability at A.
#[test]
fn a_granter_revoking_a_link_it_granted_is_authorized_with_no_capability() {
    let a = id(1); // the root peer, and the verifier
    let b = id(2);
    let c = id(3);

    let (root, root_sig) = link(&a, &b, None, None);
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), None);

    let env = revoke_execute(
        &b,
        leaf.content_hash,
        leaf.content_hash, // `capability` IS the target
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            root.clone(),
            root_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );

    let verified = verify(&env, &a).expect(
        "S-7 case (b): B granted this link, so B may revoke it at A with no revoke \
         capability — *it is self-certifying, and a granter can only shrink authority \
         it conferred*",
    );
    assert!(
        verified.case_b_revoke,
        "the verdict must be CARRIED to the dispatcher: `verified.case_b_revoke` is what \
         makes it skip `check_permission`. Without the flag the request verifies here and \
         is refused `403 capability_denied` one layer up — the same symptom as not having \
         implemented case (b) at all."
    );
}

/// ⭐ **A granter upstream of the target, not only its immediate granter.**
/// *"the target's own granter or any granter upstream of it"*. A three-link
/// chain is what distinguishes this from "the author is the target's granter".
#[test]
fn a_granter_above_the_target_may_revoke_it_too() {
    let a = id(1);
    let b = id(2);
    let c = id(3);
    let d = id(4);

    let (root, root_sig) = link(&a, &b, None, None);
    let (mid, mid_sig) = link(&b, &c, Some(root.content_hash), None);
    let (leaf, leaf_sig) = link(&c, &d, Some(mid.content_hash), None);

    // B is the granter of `mid`, two links above `leaf`.
    let env = revoke_execute(
        &b,
        leaf.content_hash,
        leaf.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            d.entity.clone(),
            root,
            root_sig,
            mid,
            mid_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );
    let verified = verify(&env, &a).expect("a granter upstream of the target may revoke it");
    assert!(verified.case_b_revoke);
}

/// ⛔ **Case (b) does NOT check the target's expiry** — and this row is the one
/// that catches an implementation ordered after the ordinary checks, because
/// revoking an already-dead link is the common real case.
///
/// *"Its expiry and revocation are not checked, since revoking a dead link is
/// harmless and the marker is never overwritten."* Measured red at this seat as
/// `security.revocation_by_granter_of_expired_link`.
#[test]
fn a_granter_may_revoke_an_expired_link() {
    let a = id(1);
    let b = id(2);
    let c = id(3);

    let (root, root_sig) = link(&a, &b, None, None);
    // Expired a decade ago.
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), Some(1_000));

    let env = revoke_execute(
        &b,
        leaf.content_hash,
        leaf.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            root,
            root_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );
    let verified = verify(&env, &a).expect(
        "case (b) does not check the target's expiry — the ordinary path's expiry check \
         would refuse this before case (b) could run, which is why the predicate is \
         decided from the request's FORM first",
    );
    assert!(verified.case_b_revoke);
}

/// ⛔ **Case (b) does NOT check attenuation or caveats** (Q-32): *"a revocation
/// only shrinks authority, and refusing to revoke a malformed link is the one
/// outcome that keeps it alive."* Measured red as
/// `security.revocation_by_granter_of_widened_link`.
#[test]
fn a_granter_may_revoke_a_link_that_widened_its_parent() {
    let a = id(1);
    let b = id(2);
    let c = id(3);

    // The root is NARROW; the leaf B issued is WIDER. An ordinary chain
    // verification refuses this on attenuation.
    let narrow = CapabilityToken {
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["/*/narrow/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(a.hash),
        grantee: b.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
    };
    let root = narrow.to_entity().unwrap();
    let root_sig = sign(&a.kp, a.hash, root.content_hash);
    // Wider than its parent on every axis.
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), None);

    let env = revoke_execute(
        &b,
        leaf.content_hash,
        leaf.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            root,
            root_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );
    let verified = verify(&env, &a).expect(
        "Q-32: *by signature and root* is exactly three checks — signature, linkage, \
         root. Attenuation is NOT among them, because refusing to revoke a malformed \
         link is the one outcome that keeps it alive",
    );
    assert!(verified.case_b_revoke);
}

// ---------------------------------------------------------------------------
// The controls — what must still fall through to case (a)
// ---------------------------------------------------------------------------

/// ⭐ **A stranger who never granted anything on the chain is NOT case (b).**
/// Without this row, "always return case (b) for a revoke" passes every test
/// above, and `revoke` becomes an unauthenticated operation.
#[test]
fn a_stranger_who_granted_nothing_falls_through_to_case_a() {
    let a = id(1);
    let b = id(2);
    let c = id(3);
    let eve = id(9);

    let (root, root_sig) = link(&a, &b, None, None);
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), None);

    let env = revoke_execute(
        &eve,
        leaf.content_hash,
        leaf.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            eve.entity.clone(),
            root,
            root_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );
    let err = verify(&env, &a).expect_err(
        "Eve granted no link on this chain, so the case-(b) predicate fails and the \
         request is decided as case (a) — where she is not the grantee either",
    );
    assert_eq!(
        err.wire_status_code(),
        403,
        "*Any other failure is `403 capability_denied`*"
    );
    assert_eq!(err.wire_error_code_or_default(), "capability_denied");
}

/// ⭐ **A revoke presenting something OTHER than its target is case (a)**, and
/// a seat that keyed case (b) on "the operation is `revoke`" alone would admit
/// it. *"A revoke presenting anything other than its target is case (a)."*
#[test]
fn a_revoke_whose_capability_is_not_its_target_falls_through_to_case_a() {
    let a = id(1);
    let b = id(2);
    let c = id(3);

    let (root, root_sig) = link(&a, &b, None, None);
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), None);

    // B presents the ROOT as `capability` while targeting the LEAF. B is a
    // granter at or above the target, so every *other* clause of the predicate
    // holds — only the form test refuses it.
    let env = revoke_execute(
        &b,
        leaf.content_hash,
        root.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            root.clone(),
            root_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );
    let result = verify(&env, &a);
    match result {
        Ok(v) => assert!(
            !v.case_b_revoke,
            "the `capability` is not the target, so this is case (a): it must be judged \
             on the presented token's own scope, not waved through"
        ),
        Err(e) => assert_eq!(e.wire_status_code(), 403),
    }
}

/// ⭐ **Rev 5: a holder revoking its OWN token with that token is case (a) and
/// still succeeds** — *"a holder presenting its own token to revoke it is
/// authorized by the token's own scope, as landed §6.2 allows"*.
///
/// The form test matches (`capability == token`) but the author grants nothing
/// on it, so the predicate fails and case (a) decides it. `entity-core-go`
/// asked arch about exactly this shape (`-a` §3.1) and both seats already pass
/// the row (`security.revocation_by_holder_with_own_token`) — this pins that
/// case (b) did not take it away.
#[test]
fn a_holder_revoking_its_own_token_is_case_a_and_still_works() {
    let a = id(1);
    let b = id(2);

    let (root, root_sig) = link(&a, &b, None, None);

    let env = revoke_execute(
        &b,
        root.content_hash,
        root.content_hash,
        &a.peer_id,
        vec![a.entity.clone(), b.entity.clone(), root.clone(), root_sig],
    );
    let verified = verify(&env, &a)
        .expect("a holder presenting its own token is authorized by that token's scope");
    assert!(
        !verified.case_b_revoke,
        "B is the GRANTEE of this root, not its granter, so the case-(b) predicate does \
         not hold and this is case (a) — which is the ruling, not an accident"
    );
}

/// ⛔ **A forged ancestor naming the author as `granter` must not pass**
/// (Q-17). Every link is resolved by its parent's `parent` hash and **rehashed**
/// — never keyed by a hash the wire supplied.
#[test]
fn a_forged_ancestor_naming_the_author_as_granter_does_not_pass() {
    let a = id(1);
    let b = id(2);
    let c = id(3);
    let eve = id(9);

    let (root, root_sig) = link(&a, &b, None, None);
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), None);

    // Eve mints a link naming herself as granter and files it in `included`.
    // It is a perfectly valid entity; it is simply not on the target's chain.
    let (eve_link, eve_sig) = link(&eve, &c, None, None);

    let env = revoke_execute(
        &eve,
        leaf.content_hash,
        leaf.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            eve.entity.clone(),
            root,
            root_sig,
            leaf.clone(),
            leaf_sig,
            eve_link,
            eve_sig,
        ],
    );
    let err = verify(&env, &a).expect_err(
        "the walk follows `parent` hashes from the target; an unrelated entity in \
         `included` is not on the chain however it is shaped",
    );
    assert_eq!(err.wire_status_code(), 403);
}

/// A chain whose root is **not** rooted at this peer is not case (b) here —
/// *"the root is rooted at this peer"* is one of the three checks. The
/// dispatcher's check of a target-rooted chain is advisory (§1.4 PD-2); its
/// revocation is the target's business.
#[test]
fn a_chain_rooted_at_another_peer_is_not_case_b_here() {
    let a = id(1); // the verifier
    let foreign = id(5); // the chain's root
    let b = id(2);
    let c = id(3);

    let (root, root_sig) = link(&foreign, &b, None, None);
    let (leaf, leaf_sig) = link(&b, &c, Some(root.content_hash), None);

    let env = revoke_execute(
        &b,
        leaf.content_hash,
        leaf.content_hash,
        &a.peer_id,
        vec![
            a.entity.clone(),
            foreign.entity.clone(),
            b.entity.clone(),
            c.entity.clone(),
            root,
            root_sig,
            leaf.clone(),
            leaf_sig,
        ],
    );
    let result = verify(&env, &a);
    match result {
        Ok(v) => assert!(
            !v.case_b_revoke,
            "a foreign-rooted chain is not case (b) here"
        ),
        Err(e) => assert_eq!(e.wire_status_code(), 403),
    }
}

// ---------------------------------------------------------------------------
// §5.5 M6 rev 4 — a multi-granter root is valid at ONE peer
// ---------------------------------------------------------------------------

fn multi_root(
    signers: &[&Id],
    threshold: u64,
    audience: Option<Hash>,
    grantee: &Id,
) -> (Entity, Vec<Entity>) {
    let token = CapabilityToken {
        grants: full_grants(),
        granter: Granter::Multi(MultiGranter {
            signers: signers.iter().map(|s| s.hash).collect(),
            threshold,
            audience,
        }),
        grantee: grantee.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
    };
    let cap = token.to_entity().unwrap();
    let sigs = signers
        .iter()
        .map(|s| sign(&s.kp, s.hash, cap.content_hash))
        .collect();
    (cap, sigs)
}

fn multi_included(
    signers: &[&Id],
    grantee: &Id,
    cap: &Entity,
    sigs: Vec<Entity>,
) -> BTreeMap<Hash, Entity> {
    let mut m = BTreeMap::new();
    for s in signers {
        m.insert(s.hash, s.entity.clone());
    }
    m.insert(grantee.hash, grantee.entity.clone());
    m.insert(cap.content_hash, cap.clone());
    for s in sigs {
        m.insert(s.content_hash, s);
    }
    m
}

/// ⛔ **A root minted for ANOTHER constituent is refused here `[MUST]`**
/// (§5.5 M6 rev 4). Landed §5.5 accepted a K-of-N root at *every* constituent
/// that signed it; measured red at this seat as
/// `multisig.audience_other_constituent_rejected` — a root for another
/// constituent was admitted `200`.
#[test]
fn a_multi_granter_root_is_valid_only_at_its_audience() {
    let alice = id(1);
    let bob = id(2);
    let carol = id(3);
    let grantee = id(9);
    let signers = [&alice, &bob, &carol];

    // Minted for BOB. Alice signed it and is in `signers`, so landed M6 — *is
    // the frame peer among the signers and did it sign* — passes at Alice.
    let (cap, sigs) = multi_root(&signers, 2, Some(bob.hash), &grantee);
    let included = multi_included(&signers, &grantee, &cap, sigs);

    let err =
        entity_protocol::verify_capability_chain(&cap.content_hash, &included, &frame(&alice))
            .expect_err(
                "a K-of-N root names ONE `audience`; at any other peer it is not a root at all. \
             *A group that wants authority at several peers issues one root for each.*",
            );
    assert_eq!(err.wire_status_code(), 403);

    // Control: at BOB it verifies. Without this the test passes for a verifier
    // that refuses every multi-granter root.
    assert!(
        entity_protocol::verify_capability_chain(&cap.content_hash, &included, &frame(&bob))
            .is_ok(),
        "control: the root IS valid at its audience"
    );
}

/// ⛔ **A root with no `audience` is refused** — it is valid *nowhere*, not
/// everywhere. Measured red as `multisig.audience_absent_rejected` (admitted
/// `200`).
#[test]
fn a_multi_granter_root_with_no_audience_is_refused() {
    let alice = id(1);
    let bob = id(2);
    let carol = id(3);
    let grantee = id(9);
    let signers = [&alice, &bob, &carol];

    let (cap, sigs) = multi_root(&signers, 2, None, &grantee);
    let included = multi_included(&signers, &grantee, &cap, sigs);

    let err =
        entity_protocol::verify_capability_chain(&cap.content_hash, &included, &frame(&alice))
            .expect_err("`audience` is required (§3.6)");
    assert_eq!(err.wire_status_code(), 403);
}

/// `audience` MUST be a member of `signers` (§3.6). A root naming an outsider
/// would give a peer that signed nothing the group's authority.
#[test]
fn a_multi_granter_root_whose_audience_is_not_a_signer_is_refused() {
    let alice = id(1);
    let bob = id(2);
    let carol = id(3);
    let outsider = id(7);
    let grantee = id(9);
    let signers = [&alice, &bob, &carol];

    let (cap, sigs) = multi_root(&signers, 2, Some(outsider.hash), &grantee);
    let mut included = multi_included(&signers, &grantee, &cap, sigs);
    included.insert(outsider.hash, outsider.entity.clone());

    let err =
        entity_protocol::verify_capability_chain(&cap.content_hash, &included, &frame(&outsider))
            .expect_err("`audience` MUST be a member of `signers`");
    assert_eq!(err.wire_status_code(), 403);
}

/// ⭐ **Rev 5, keystone's own C-2: a root that LISTS the local peer and is not
/// signed by it is refused.** The `audience` check and the local-signature
/// check are two different predicates, and passing one is not passing the
/// other — this is the fail-open keystone's M1 found in itself.
#[test]
fn a_root_listing_the_local_peer_but_not_signed_by_it_is_refused() {
    let alice = id(1);
    let bob = id(2);
    let carol = id(3);
    let grantee = id(9);
    let signers = [&alice, &bob, &carol];

    // Minted for alice, but only bob and carol signed.
    let (cap, mut sigs) = multi_root(&signers, 2, Some(alice.hash), &grantee);
    // Drop alice's signature (it is first, matching `signers` order).
    sigs.remove(0);
    let included = multi_included(&signers, &grantee, &cap, sigs);

    let err =
        entity_protocol::verify_capability_chain(&cap.content_hash, &included, &frame(&alice))
            .expect_err(
                "the threshold of 2 is met by bob+carol, and `audience` is alice — so a seat \
             checking only those two predicates admits a root alice never signed",
            );
    assert_eq!(err.wire_status_code(), 403);
}

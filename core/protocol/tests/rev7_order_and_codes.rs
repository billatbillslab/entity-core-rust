//! ⛔ **The gate for rev 7's G-1, G-2 and G-6 — the ORDER and the CODES.**
//!
//! Revision 3 pinned `verify_request`'s order with *"chain, scope and expiry"*
//! as **one** step carrying three codes, so *"an expired capability presented
//! outside its scope got a different code at different seats."* Rev 7 G-1
//! splits it into four:
//!
//! ```text
//! chain → scope → validity → revocation
//! ```
//!
//! ⚠ **A row that proves a check RUNS does not prove where it runs** — this
//! tree's own lesson from the §6.5 address gate (*"a check that exercises a
//! gate does not necessarily exercise its POSITION"*). So the rows here are
//! pairs: an input that fails **two** dimensions, plus the single-dimension
//! control that fails only one. Only the pair can see the order.
//!
//! What this file can measure in-process is the **staging**: that
//! `verify_request_staged` returns without a validity verdict and that
//! `PendingChecks` carries it. That scope is *"after the handler is resolved"*
//! and lives in the dispatcher, so the end-to-end code
//! (`authz_expired_out_of_scope_denied`) is go's row to drive — named here so
//! the boundary of this file's evidence is written down rather than implied.

use std::collections::BTreeMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{LocalPeer, ProtocolError};
use entity_types::{PeerData, SignatureData};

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

fn sign(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    SignatureData {
        target,
        signer,
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

fn grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["/*/*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// A root cap at `local`, granted to `holder`, with the given bounds.
fn root(
    local: &Id,
    holder: &Id,
    created_at: u64,
    expires_at: Option<u64>,
    not_before: Option<u64>,
) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee: holder.hash,
        parent: None,
        created_at,
        expires_at,
        not_before,
        delegation_caveats: None,
        nonce: None,
    }
}

fn envelope_for(local: &Id, holder: &Id, token: &CapabilityToken) -> (Envelope, Hash) {
    let cap = token.to_entity().unwrap();
    let cap_sig = sign(&local.kp, local.hash, cap.content_hash);

    let execute_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(holder.hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(cap.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("operation"), entity_ecf::text("get")),
        (entity_ecf::text("request_id"), entity_ecf::text("r1")),
        (
            entity_ecf::text("uri"),
            entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
        ),
    ]));
    let execute = Entity::new("system/protocol/execute", execute_data).unwrap();
    let exec_sig = sign(&holder.kp, holder.hash, execute.content_hash);

    let cap_hash = cap.content_hash;
    let mut env = Envelope::new(execute);
    for e in [
        local.entity.clone(),
        holder.entity.clone(),
        cap,
        cap_sig,
        exec_sig,
    ] {
        env.include(e);
    }
    (env, cap_hash)
}

/// ⭐ **G-1: `verify_request` does NOT answer the validity question any more.**
///
/// An **expired** capability passes `verify_request` — the chain is sound — and
/// its expiry comes back on the `PendingChecks` for the dispatcher to apply
/// **after** `check_permission`. Before rev 7 this returned
/// `CapabilityExpired` here, which is the ordering that answered
/// `capability_expired` to a request the grant never covered.
#[test]
fn an_expired_capability_passes_the_chain_step_and_fails_only_at_the_pending_validity_step() {
    let local = id(1);
    let holder = id(2);
    let now = now_ms();
    // Expired well past the skew window.
    let token = root(&local, &holder, 0, Some(now - 10_000_000), None);
    let (env, _) = envelope_for(&local, &holder, &token);

    let frame = LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records,
    );
    let ctx = entity_protocol::VerifyContext::new(frame);

    let (_verified, pending) = entity_protocol::verify_request_staged(&env, &ctx).expect(
        "the CHAIN step must pass: an expired capability is structurally sound, and rev 7 \
         G-1 makes validity step 3 — after scope. A seat that refuses here answers \
         `capability_expired` to a request its grant never covered.",
    );

    assert!(
        matches!(pending.validity(), Err(ProtocolError::CapabilityExpired)),
        "the deferred verdict must be the expiry, so the dispatcher can apply it after scope"
    );
}

/// The control for the row above: a **valid** capability's pending verdict is
/// clean. Without this, the row above passes for a staging that reports every
/// capability expired.
#[test]
fn a_valid_capability_has_a_clean_pending_verdict() {
    let local = id(3);
    let holder = id(4);
    let now = now_ms();
    let token = root(&local, &holder, now, Some(now + 10_000_000), None);
    let (env, _) = envelope_for(&local, &holder, &token);

    let frame = LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records,
    );
    let ctx = entity_protocol::VerifyContext::new(frame);
    let (_v, pending) = entity_protocol::verify_request_staged(&env, &ctx).expect("chain ok");
    assert!(
        pending.validity().is_ok(),
        "control: a valid capability must not come back with a validity refusal"
    );
}

/// ⛔ **G-6: an EMPTY INTERVAL is `capability_expired`, not
/// `capability_denied`.**
///
/// > *"It is valid at no instant and never will be, so the caller's remedy is a
/// > new one, as for an expired one."*
///
/// This tree answered `CapabilityInvalid` → `capability_denied`, reading
/// `ttl_ms: 0` as a malformed bound. `capability_denied` tells the caller to
/// ask for wider authority — the one remedy that cannot work.
#[test]
fn an_empty_interval_is_capability_expired_not_denied() {
    let local = id(5);
    let holder = id(6);
    let now = now_ms();
    // `start >= end`: `not_before == expires_at`. `ttl_ms: 0`'s shape.
    let token = root(&local, &holder, now, Some(now + 1_000), Some(now + 1_000));
    let (env, _) = envelope_for(&local, &holder, &token);

    let frame = LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records,
    );
    let ctx = entity_protocol::VerifyContext::new(frame);
    let (_v, pending) = entity_protocol::verify_request_staged(&env, &ctx).expect("chain ok");

    match pending.validity() {
        Err(ProtocolError::CapabilityExpired) => {}
        other => panic!(
            "rev 7 G-6: an empty interval answers `403 capability_expired`; got {other:?}. \
             `capability_denied` would tell the caller to ask for wider authority, which \
             cannot help — the interval is valid at no instant at any `F`."
        ),
    }
}

/// ⛔ **G-2: a FUTURE-DATED link is `capability_not_yet_valid`.**
///
/// > *"It is the predicate's own not-yet-valid inequality, applied to
/// > `created_at`, and it heals as `F` advances"* — which is what that code
/// > tells a caller and `capability_denied` does not.
///
/// ⚠ **This row drives the arm the predicate does NOT already cover**, and that
/// distinction is the finding. With `not_before` absent, `start = created_at`
/// and S-8's predicate answers `NotYetValid` on its own — which is why this
/// seat already passed go's `validity_future_dated_link_not_yet_valid` row
/// while the explicit future-dating refusal below it still said
/// `CapabilityInvalid`. **The row measured the predicate, not the line.** So
/// here `not_before` is set *below* `created_at`, which is the only input that
/// reaches the explicit check.
#[test]
fn a_future_dated_link_whose_not_before_is_in_the_past_is_not_yet_valid() {
    let local = id(7);
    let holder = id(8);
    let now = now_ms();
    let token = root(
        &local,
        &holder,
        // `created_at` far past `F + S`.
        now + 10_000_000,
        Some(now + 20_000_000),
        // …and `not_before` in the past, so the predicate says Valid and only
        // the future-dating rule can refuse it.
        Some(now - 1_000),
    );
    let (env, _) = envelope_for(&local, &holder, &token);

    let frame = LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records,
    );
    let ctx = entity_protocol::VerifyContext::new(frame);

    // ⛔ **RE-TAKEN (`-41-C` G12): the refusal is VALIDITY's, after scope** —
    // *"§5.5 Validity gains §5.7's rule at the same step"*. It fired in the
    // chain step, which this row asserted, so it answered ahead of a missing
    // signature and of scope; the order row below drives that.
    let (_v, pending) = entity_protocol::verify_request_staged(&env, &ctx)
        .expect("G12: the chain step does not judge the clock");
    let err = pending
        .validity()
        .expect_err("a future-dated link MUST be refused (§5.7, S-8)");
    assert!(
        matches!(err, ProtocolError::CapabilityNotYetValid),
        "rev 7 G-2: `capability_not_yet_valid`, because it heals as `F` advances; got {err:?}"
    );
}

/// ⛔ **`-41-C` G12's order: a future-dated link whose signature is also
/// missing fails TWO steps, and the chain step's `403 capability_denied` is
/// the first.** With the future-dating test in the structure step this
/// answered `capability_not_yet_valid`. **Control:** the same link with its
/// signature carried is validity's `capability_not_yet_valid` (the row above),
/// so the `capability_denied` is the order and not the input.
#[test]
fn a_future_dated_link_with_no_signature_is_the_chain_steps_refusal() {
    let local = id(9);
    let holder = id(10);
    let now = now_ms();
    let token = root(
        &local,
        &holder,
        now + 10_000_000,
        Some(now + 20_000_000),
        Some(now - 1_000),
    );
    let (mut env, cap_hash) = envelope_for(&local, &holder, &token);
    let removed = env
        .included
        .remove(&sign(&local.kp, local.hash, cap_hash).content_hash);
    assert!(
        removed.is_some(),
        "the root's signature was carried, and is now not"
    );

    let frame = LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records,
    );
    let ctx = entity_protocol::VerifyContext::new(frame);
    let err = entity_protocol::verify_request_staged(&env, &ctx)
        .map(|_| ())
        .expect_err("an unsigned root is refused at the chain step");
    assert_eq!(
        (err.wire_status_code(), err.wire_error_code_or_default()),
        (403, "capability_denied"),
        "the chain step precedes validity (§5.2, `-41-C` G12); got {err:?}"
    );
}

/// ⛔ **The multi-granter `audience` is compared as a HASH against this peer's
/// own `system/peer`, never as a peer-id, and never resolved through
/// `included`** (rev 6 #13 — our own A-4).
///
/// The three controls that tell a real fix from a coincidence:
///
/// 1. the audience hash **is** the local identity → valid;
/// 2. the audience hash is another constituent's → `NotLocalPeer`;
/// 3. the audience hash is a non-signer's → refused at
///    `MultiGranter::validate`, **without** needing that peer's identity entity
///    at all. That third one is the whole reason the field was retyped: a
///    listed signer that has not signed supplies no key, so the old peer-id
///    form could not run the membership check.
#[test]
fn a_multi_granter_audience_is_a_hash_compared_against_the_local_identity() {
    let alice = id(11);
    let bob = id(12);
    let carol = id(13);
    let outsider = id(14);
    let grantee = id(19);

    let signers = vec![alice.hash, bob.hash, carol.hash];
    let build = |audience: Option<Hash>| -> (Hash, BTreeMap<Hash, Entity>) {
        let token = CapabilityToken {
            minted_under: None,
            grants: grants(),
            granter: Granter::Multi(entity_capability::MultiGranter {
                signers: signers.clone(),
                threshold: 2,
                audience,
            }),
            grantee: grantee.hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let cap = token.to_entity().unwrap();
        let mut included = BTreeMap::new();
        for e in [
            alice.entity.clone(),
            bob.entity.clone(),
            carol.entity.clone(),
            grantee.entity.clone(),
            cap.clone(),
            sign(&alice.kp, alice.hash, cap.content_hash),
            sign(&bob.kp, bob.hash, cap.content_hash),
        ] {
            included.insert(e.content_hash, e);
        }
        (cap.content_hash, included)
    };

    // (1) At alice, whose hash IS the audience.
    let (h, included) = build(Some(alice.hash));
    let _chain_step_only = entity_protocol::verify_capability_chain(
        &h,
        &included,
        &LocalPeer::new(
            &alice.peer_id,
            alice.hash,
            entity_protocol::Issuance::Records,
        ),
    )
    .expect(
        "control: the root IS valid at its audience, and a seat that fails this is \
             fail-closed on multi-granter rather than implementing K-of-N",
    );

    // (2) The same root at BOB — a constituent that signed it. Landed §5.5
    //     accepted a K-of-N root at every constituent that signed; that is the
    //     exposure the field closes.
    let err = entity_protocol::verify_capability_chain(
        &h,
        &included,
        &LocalPeer::new(&bob.peer_id, bob.hash, entity_protocol::Issuance::Records),
    )
    .expect_err("a K-of-N root names ONE audience; at any other peer it is not a root");
    assert_eq!(err.wire_status_code(), 403);

    // (3) An audience that is not a signer — refused WITHOUT that peer's
    //     identity entity being present anywhere. This is the arm rev 6's
    //     retyping made checkable at all.
    let (h2, included2) = build(Some(outsider.hash));
    assert!(
        !included2.contains_key(&outsider.hash),
        "the point of this arm is that the outsider's identity is ABSENT: with the old \
         peer-id form the membership check needed it to derive a peer-id from, so a \
         non-signing audience could not be checked"
    );
    let err = entity_protocol::verify_capability_chain(
        &h2,
        &included2,
        &LocalPeer::new(
            &outsider.peer_id,
            outsider.hash,
            entity_protocol::Issuance::Records,
        ),
    )
    .expect_err("`audience` MUST be a member of `signers` (§3.6)");
    assert_eq!(err.wire_status_code(), 403);
}

//! ⛔ **F159 — a signature that does not verify must not hide one that does
//! `[MUST]`** (§5.2 `signature_verifies`, §5.5, §4.6 step 2; `0.8.3.29`).
//!
//! > *"True when ANY signature in `included` with this target AND this signer
//! > verifies; signatures by other signers, and ones by this signer that do
//! > not verify, are ignored."*
//!
//! **The attack.** `included` is outside the signed root, so anyone who can
//! add to it — any party on the path over a binding that is not secure, the
//! carrier of a carried request — plants a signature over a target that is
//! already honestly signed. A lookup that returns the *first* match then
//! verifies the decoy and refuses the honest thing. Nothing is forged and
//! nothing is accepted that should not be: **the only answer that changes is
//! the denial**, which is why no ordinary test sees it.
//!
//! ## Two decoys, because there are two lookups
//!
//! | decoy | defeats | how |
//! |---|---|---|
//! | **by another signer**, genuinely signed | a lookup **by target alone** | the signer comparison fails → refusal |
//! | **naming the right signer**, bytes that verify against nothing | a lookup **by (target, signer)** | the verification fails → refusal |
//!
//! A row driving only the first leaves half the defect standing. Every row
//! here plants both.
//!
//! ## Why the ordering assertions are not decoration
//!
//! ⚠ **`included` is a `BTreeMap<Hash, Entity>`, iterated in content-hash
//! order**, so *"sorts first"* is a fact about the decoy's own hash and not a
//! probability. `entity-core-go` found this class in a language with
//! randomised map order and measured it on about half of runs; here the same
//! input is a **permanent** denial. So each row asserts that at least one
//! decoy sorts **before** the genuine signature — otherwise the row would
//! pass against the old code too, which is the definition of a vacuous test.
//!
//! **Mutation.** Each row below goes red against the pre-`0.8.3.29` code —
//! `find_signature_for_target(..).ok_or(MissingSignature)?` at the chain link,
//! `find_signature_by_signer(..)` at the constituent and the writer check,
//! `envelope.find_signature_for(..)` for the request and the session proof.

use std::collections::{BTreeMap, HashMap};

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, MultiGranter, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{check_creator_authority, verify_capability_chain, LocalPeer};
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
    bytes[1] = seed.wrapping_mul(7);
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

/// A decoy **naming `signer`** whose bytes verify against nothing. `salt`
/// varies the content hash so a row can plant many and land on both sides of
/// the genuine signature in `BTreeMap` order.
fn junk_by(signer: Hash, target: Hash, salt: u8) -> Entity {
    let mut signature = vec![0x5a; 64];
    signature[0] = salt;
    signature[1] = salt.wrapping_add(0x80);
    SignatureData {
        target,
        signer,
        signature,
    }
    .to_entity()
    .unwrap()
}

/// go uses 16 decoys and 8 verifications. Sixteen of each shape is enough that
/// *"at least one sorts first"* holds for every target this file builds, and
/// the assertion below proves it rather than hoping.
const DECOYS: u8 = 16;

/// Both decoy shapes over `target`: `DECOYS` junk ones naming `signer`, and
/// `DECOYS` genuinely-signed ones by strangers.
fn both_decoys(signer: Hash, target: Hash) -> Vec<Entity> {
    let mut out = Vec::new();
    for salt in 0..DECOYS {
        out.push(junk_by(signer, target, salt));
        let stranger = id(100u8.wrapping_add(salt));
        out.push(sign(&stranger.kp, stranger.hash, target));
        out.push(stranger.entity);
    }
    out
}

fn included(entries: Vec<Entity>) -> BTreeMap<Hash, Entity> {
    let mut m = BTreeMap::new();
    for e in entries {
        m.insert(e.content_hash, e);
    }
    m
}

/// ⛔ **The row's own control: a decoy that sorts AFTER the genuine signature
/// proves nothing.** A `BTreeMap` hands the verifier the lowest content hash
/// first, so unless some decoy's hash is below the genuine one, a first-match
/// lookup would have found the genuine signature anyway and the row passes
/// against the defect.
fn assert_a_decoy_is_seen_first(map: &BTreeMap<Hash, Entity>, genuine: &Entity, target: Hash) {
    let first_for_target = map
        .values()
        .find(|e| {
            e.entity_type == entity_entity::TYPE_SIGNATURE
                && SignatureData::from_entity(e).is_ok_and(|s| s.target == target)
        })
        .expect("some signature targets it");
    assert_ne!(
        first_for_target.content_hash, genuine.content_hash,
        "no decoy sorts before the genuine signature, so a first-match lookup would have \
         found the genuine one and this row cannot fail against the defect — vary the \
         salts until one does"
    );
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

fn frame(id: &Id) -> LocalPeer<'_> {
    LocalPeer::new(&id.peer_id, id.hash, entity_protocol::Issuance::Records)
}

// ---------------------------------------------------------------------------
// Site 1 — the request's own signature (§5.2 step 2, D-5)
// ---------------------------------------------------------------------------

fn execute_for(local: &Id, holder: &Id, cap_hash: Hash) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(holder.hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("operation"), entity_ecf::text("get")),
        (entity_ecf::text("request_id"), entity_ecf::text("r1")),
        (
            entity_ecf::text("uri"),
            entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
        ),
    ]));
    Entity::new("system/protocol/execute", data).unwrap()
}

#[test]
fn a_request_whose_included_carries_decoys_over_its_root_still_authenticates() {
    let local = id(1);
    let holder = id(2);

    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee: holder.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap = token.to_entity().unwrap();
    let cap_sig = sign(&local.kp, local.hash, cap.content_hash);
    let execute = execute_for(&local, &holder, cap.content_hash);
    let exec_sig = sign(&holder.kp, holder.hash, execute.content_hash);

    let mut env = Envelope::new(execute.clone());
    for e in [
        local.entity.clone(),
        holder.entity.clone(),
        cap,
        cap_sig,
        exec_sig.clone(),
    ] {
        env.include(e);
    }
    for d in both_decoys(holder.hash, execute.content_hash) {
        env.include(d);
    }
    assert_a_decoy_is_seen_first(&env.included, &exec_sig, execute.content_hash);

    entity_protocol::verify_request(&env, &frame(&local)).expect(
        "F159: any signature over the root by the author that verifies suffices. A \
         first-match lookup by target answers 401 here, which is a stranger denying an \
         honest request by adding bytes to a map outside the signed root.",
    );
}

/// ⛔ **Still fail-closed, which is the half a permissive fix would break.**
/// *"No verifying signature by the author is AUTH_DENY."* Thirty-two decoys
/// and no genuine signature is a refusal, not an accept.
#[test]
fn decoys_alone_do_not_authenticate_a_request() {
    let local = id(1);
    let holder = id(2);
    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee: holder.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap = token.to_entity().unwrap();
    let cap_sig = sign(&local.kp, local.hash, cap.content_hash);
    let execute = execute_for(&local, &holder, cap.content_hash);

    let mut env = Envelope::new(execute.clone());
    for e in [local.entity.clone(), holder.entity.clone(), cap, cap_sig] {
        env.include(e);
    }
    for d in both_decoys(holder.hash, execute.content_hash) {
        env.include(d);
    }

    let err = entity_protocol::verify_request(&env, &frame(&local))
        .expect_err("no verifying signature by the author");
    assert_eq!(
        err.wire_status_code(),
        401,
        "§5.2 step 2 is auth-class: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Site 2 — the single-sig chain link (§5.5)
// ---------------------------------------------------------------------------

#[test]
fn a_chain_link_with_decoys_over_it_still_verifies() {
    let local = id(1);
    let holder = id(2);
    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee: holder.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap = token.to_entity().unwrap();
    let genuine = sign(&local.kp, local.hash, cap.content_hash);

    let mut entries = vec![
        local.entity.clone(),
        holder.entity.clone(),
        cap.clone(),
        genuine.clone(),
    ];
    entries.extend(both_decoys(local.hash, cap.content_hash));
    let map = included(entries);
    assert_a_decoy_is_seen_first(&map, &genuine, cap.content_hash);

    let _chain_step_only = verify_capability_chain(&cap.content_hash, &map, &frame(&local)).expect(
        "F159: any signature over the link by its granter that verifies suffices. The \
         pre-fix lookup was by TARGET ALONE, so a stranger's signature over the link \
         refused the whole chain 403.",
    );
}

/// The refusal that remains, with its code: no verifying signature by the
/// granter is `403 capability_denied` (§5.2's chain step, §5.5 `DENY`).
///
/// ⚠ **This is also the row that pins the code change.** The three variants
/// this arm used to raise — `MissingSignature`, `SignerMismatch`,
/// `InvalidSignature` — are deleted; two of them were emitting spellings with
/// no home in any specification (`missing_signature` is defined nowhere,
/// `invalid_signature` is superseded by §3.3).
#[test]
fn a_chain_link_with_only_decoys_is_capability_denied() {
    let local = id(1);
    let holder = id(2);
    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(local.hash),
        grantee: holder.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap = token.to_entity().unwrap();
    let mut entries = vec![local.entity.clone(), holder.entity.clone(), cap.clone()];
    entries.extend(both_decoys(local.hash, cap.content_hash));

    let err = verify_capability_chain(&cap.content_hash, &included(entries), &frame(&local))
        .expect_err("no verifying signature by the granter");
    assert_eq!(err.wire_status_code(), 403);
    assert_eq!(
        err.wire_error_code_or_default(),
        "capability_denied",
        "§5.2: the chain's signature refusals are `capability_denied`. `missing_signature` \
         is defined in no specification and `invalid_signature` is superseded — both were \
         live here until F159 collapsed the arm: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// Site 3 — the multi-sig constituent (§5.5 M4/M6)
// ---------------------------------------------------------------------------

#[test]
fn a_constituent_is_not_dropped_from_the_count_by_a_decoy_naming_it() {
    let alice = id(1); // the local peer, and a signer
    let cold1 = id(2);
    let cold2 = id(3);
    let grantee = id(9);

    let multi = MultiGranter {
        signers: vec![alice.hash, cold1.hash, cold2.hash],
        threshold: 2,
        audience: Some(alice.hash),
    };
    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Multi(multi),
        grantee: grantee.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap = token.to_entity().unwrap();
    let sig_alice = sign(&alice.kp, alice.hash, cap.content_hash);
    let sig_cold1 = sign(&cold1.kp, cold1.hash, cap.content_hash);

    let mut entries = vec![
        alice.entity.clone(),
        cold1.entity.clone(),
        cold2.entity.clone(),
        grantee.entity.clone(),
        cap.clone(),
        sig_alice.clone(),
        sig_cold1.clone(),
    ];
    // ⛔ **Decoys naming BOTH real signers.** Dropping either one takes the
    // 2-of-3 below `threshold` — and the refusal is `capability_denied`, which
    // reads as *a grant still being assembled* rather than as an attack.
    entries.extend(both_decoys(alice.hash, cap.content_hash));
    entries.extend(both_decoys(cold1.hash, cap.content_hash));
    let map = included(entries);
    assert_a_decoy_is_seen_first(&map, &sig_alice, cap.content_hash);

    let _chain_step_only = verify_capability_chain(&cap.content_hash, &map, &frame(&alice)).expect(
        "F159: a planted non-verifying signature naming a constituent must not remove \
         that constituent from M4's count, and must not cost M6 the local peer's own \
         signature",
    );
}

// ---------------------------------------------------------------------------
// Site 4 — the writer check (M7, `check_creator_authority`)
// ---------------------------------------------------------------------------

#[test]
fn the_writer_check_is_not_defeated_by_a_decoy_naming_the_writer() {
    let alice = id(1);
    let cold1 = id(2);
    let cold2 = id(3);
    let grantee = id(9);

    let multi = MultiGranter {
        signers: vec![alice.hash, cold1.hash, cold2.hash],
        threshold: 2,
        audience: Some(alice.hash),
    };
    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Multi(multi),
        grantee: grantee.hash,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let cap = token.to_entity().unwrap();
    let sig_cold1 = sign(&cold1.kp, cold1.hash, cap.content_hash);

    let mut all: HashMap<Hash, Entity> = HashMap::new();
    for e in [
        alice.entity.clone(),
        cold1.entity.clone(),
        cold2.entity.clone(),
        grantee.entity.clone(),
        cap.clone(),
        sig_cold1.clone(),
    ] {
        all.insert(e.content_hash, e);
    }
    for d in both_decoys(cold1.hash, cap.content_hash) {
        all.insert(d.content_hash, d);
    }

    let resolver = all.clone();
    let result = check_creator_authority(&cap.content_hash, &cold1.hash, &all, |h| {
        resolver.get(h).cloned()
    })
    .expect("chain reachable");
    assert!(
        result.found,
        "F159: cold1 signed this root. A decoy naming cold1 that does not verify made M7 \
         answer *did not participate* about a constituent who did — `403 \
         embedded_cap_unauthorized` on an honest install."
    );
}

// ---------------------------------------------------------------------------
// Site 5 — §4.6 step 2, the session proof.
// **Not one of the four arch's ruling names.**
// ---------------------------------------------------------------------------

/// ⭐ **The cheapest place the attack runs, and it is ours to report.** The
/// four sites in arch's §2 all sit behind an established session; this one is
/// the handshake itself. A single planted signature over the proof made an
/// honest `authenticate` answer `401 authentication_failed` — no session
/// needed, from any party on the path, and `plain` is exactly such a binding.
#[test]
fn a_session_proof_with_decoys_over_it_still_proves_possession() {
    let kp = entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed([7u8; 32]));
    let binding = [0x11u8; 32];
    let declared = Entity::new(
        "system/protocol/connect/hello",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("peer_id"),
            entity_ecf::text("whoever"),
        )])),
    )
    .unwrap();

    let (peer_entity, proof_entity, genuine) = entity_protocol::author_session_proof(
        &kp,
        entity_protocol::SessionRole::Responder,
        &binding,
        entity_protocol::channel::CHANNEL_ECS,
        &declared,
    )
    .expect("author a proof");

    let mut env = Envelope::new(proof_entity.clone());
    env.include(declared.clone());
    env.include(peer_entity.clone());
    env.include(genuine.clone());
    // The attacker's two shapes, over the proof.
    for d in both_decoys(peer_entity.content_hash, proof_entity.content_hash) {
        env.include(d);
    }
    assert_a_decoy_is_seen_first(&env.included, &genuine, proof_entity.content_hash);

    entity_protocol::verify_session_proof(
        &env,
        &proof_entity,
        entity_protocol::SessionRole::Responder,
        kp.peer_id().as_str(),
        &binding,
        kp.public_key_bytes().as_slice(),
        kp.key_type(),
        entity_protocol::channel::CHANNEL_ECS,
        &declared,
    )
    .expect(
        "F159 at §4.6 step 2: any signature over the proof by the presented identity that \
         verifies suffices. The pre-fix lookup was by TARGET ALONE, so one planted \
         signature refused the handshake 401 — a denial available to anyone on the path, \
         before any session exists.",
    );
}

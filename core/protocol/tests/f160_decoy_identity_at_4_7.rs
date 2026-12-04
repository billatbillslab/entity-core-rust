//! ⛔ **§4.7's IDENTITY AND SIGNATURE CHECKS ARE ONE CONDITION ON ONE
//! CANDIDATE, AND THE FRAME PASSES IF *ANY* CANDIDATE SATISFIES ALL THREE
//! `[MUST]`** (post-`0.8.3.29` **DRAFT 2**, F160 item 3; go's row
//! `liveness.session_hello_decoy_identity_initiator_completes`, which
//! confirmed `R-2` against this tree).
//!
//! > *"some `system/peer` in `included` has `peer_id_of` (§7.4) equal to it and
//! > a `key_type` the initiator can verify, and a signature in `included` over
//! > the proof, whose `signer` is that entity's content hash, verifies against
//! > that entity's key. **The three hold of one candidate; the frame passes if
//! > any candidate satisfies all three.**"*
//!
//! ⛔ **WHAT THIS MEASURED WHEN IT WAS WRITTEN: a `ConnectionError` reading
//! *"the responder's first frame carries more than one system/peer; §4.4
//! carries exactly one"*.** That refusal was **ours**, not §4.4's. §4.4 says
//! *exactly one* of the **session-proof** — and does, and we keep enforcing
//! that — and says nothing of the kind about `system/peer`. So one planted
//! entity ended every handshake, deterministically, and from either side of
//! the wire.
//!
//! ⭐ **The decoy costs a few hundred hashes of grinding and nothing else.**
//! Two `system/peer` entities with the same `public_key` and `key_type` plus
//! one data member the decoder ignores derive **one `peer_id`** —
//! `peer_id_of` reads the key, not the whole entity — under **two content
//! hashes**. `Envelope.included` is a `HashMap` here but the wire's ECF map
//! order is fixed, so at a peer that iterates in content-hash order the
//! attacker picks which candidate is examined first. Over the session proof the
//! denial ends the handshake at both ends, and over a binding that is not
//! secure (§4.0a) anyone on the path can plant it.
//!
//! ⚠ **This is F160's SECOND pass over one sentence, because DRAFT 1 removed
//! the definite article from the signature only.** Making each clause
//! existential on its own is not enough either — DRAFT 2 says so in terms: *"an
//! identity that derives and a signature that verifies by a *different* entity
//! satisfy both separately."* The row below is built so that it would fail
//! under a per-clause fix: the decoy derives the right `peer_id` and the only
//! signature in the frame verifies against the **honest** entity, so a
//! verifier that satisfied the two clauses independently would accept the
//! decoy's identity and then record the wrong entity — which item 6 is about.

use entity_crypto::{IdentityKeypair, Keypair};
use entity_protocol::{build_responder_first_frame, Connection, HelloData};

const BINDING: [u8; 32] = [0x5e; 32];

fn responder_keypair() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([0xa7; 32]))
}

/// An INITIATOR-side connection in `AwaitingHello`, advertising what a peer
/// built on the SHA-256 home advertises.
///
/// ⚠ **`responder: false` is the load-bearing argument.** With `true` the
/// connection starts in `AwaitingAuthenticate` and
/// `verify_responder_first_frame` refuses on state before reading a byte of the
/// frame — which is a refusal, so a row that forgot this would *look* like the
/// decoy being rejected. The first run of this file did exactly that.
fn initiator(seed: [u8; 32]) -> Connection {
    let mut conn = Connection::for_session_on(
        Keypair::from_seed(seed).peer_id(),
        BINDING,
        false,
        entity_protocol::channel::CHANNEL_ECS,
    );
    // Without this `local_key_types` is empty and every candidate fails the
    // `key_type` clause — the same looks-implemented-and-denies-everything
    // shape, one layer up.
    conn.set_local_advertisement(entity_hash::HASH_ALGORITHM_SHA256, "ed25519");
    conn
}

fn hello_for(peer_id: &str) -> HelloData {
    HelloData {
        skew_ms: None,
        peer_id: peer_id.to_string(),
        protocols: vec!["entity-core/1.0".into()],
        hash_formats: vec!["ecfv1-sha256".into()],
        key_types: vec!["ed25519".into()],
        timestamp: 1_700_000_000_000,
    }
}

/// A second `system/peer` with the **same** `public_key` and `key_type` as the
/// honest one, plus a data member the decoder ignores (MUST-ignore-unknowns,
/// [ADR-0002]).
///
/// ⚠ **Hand-built, because `PeerData::to_entity` cannot author it** — the codec
/// models exactly the two fields §3.5 names. That is the *fixtures your own
/// codec cannot author* rule: a decoy the encoder could emit would not be the
/// shape an attacker sends.
fn decoy_peer(honest: &entity_entity::Entity) -> entity_entity::Entity {
    let data = entity_types::PeerData::from_entity(honest).expect("honest peer decodes");
    let with_extra = entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("key_type"),
            entity_ecf::text(&data.key_type),
        ),
        (
            entity_ecf::text("public_key"),
            entity_ecf::Value::Bytes(data.public_key.clone()),
        ),
        // The member the decoder ignores. Its only job is to move the content
        // hash while leaving `(public_key, key_type)` — and therefore
        // `peer_id_of` — identical.
        (
            entity_ecf::text("zz_decoy"),
            entity_ecf::text("not a field §3.5 declares"),
        ),
    ]);
    entity_entity::Entity::new(entity_types::TYPE_PEER, entity_ecf::to_ecf(&with_extra))
        .expect("decoy entity")
}

/// The honest `system/peer`, addressed **by the hash the proof's signature
/// names** — not by a first match over `included`.
///
/// ⚠ **Written this way because `signature_lookup_sites.rs` fired on the
/// obvious spelling, and it was right to.** A fixture that `.find(|e| e.
/// entity_type == TYPE_PEER)`s is the F160 shape the gate exists to catch, and
/// a gate that flags a *test* is not a false positive here: this file's whole
/// subject is that two candidates can share a `peer_id`, so a fixture picking
/// "the" one by type would have been picking arbitrarily among them the moment
/// a second was planted. Resolving by the signed `signer` is the principled
/// shape the gate's own margin names — *"one entity and no selection"*.
fn honest_peer(frame: &entity_entity::Envelope) -> entity_entity::Entity {
    let signer = frame
        .included
        .values()
        .find(|e| e.entity_type == entity_entity::TYPE_SIGNATURE)
        .map(|sig| {
            entity_types::SignatureData::from_entity(sig)
                .expect("the proof signature decodes")
                .signer
        })
        .expect("the frame carries the signature over its proof");
    frame
        .included
        .get(&signer)
        .cloned()
        .expect("the signer's identity travels in the frame it signs")
}

/// ⛔ **THE ROW — the initiator COMPLETES, and it records the HONEST
/// identity.**
///
/// Two assertions and the second is the one item 6 is about: a verifier that
/// merely stopped refusing would pass the first and could still have recorded
/// the decoy, which is *"the planted entity, now on the trusted side."*
#[test]
fn a_decoy_system_peer_beside_the_honest_one_does_not_end_the_handshake() {
    let responder = responder_keypair();
    let responder_pid = responder.peer_id().to_string();

    let frame = build_responder_first_frame(
        &responder,
        &BINDING,
        &hello_for(&responder_pid),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("the responder's first frame");

    let honest = honest_peer(&frame);

    // ── The control, FIRST: the unplanted frame is accepted. Without it this
    // file passes against a peer that accepts anything. ──
    {
        let mut conn = initiator([0xb8; 32]);
        conn.verify_responder_first_frame(&frame, Some(&responder_pid))
            .expect("control: the honest frame alone is accepted");
    }

    // ── The decoy, planted beside the honest entity. ──
    let decoy = decoy_peer(&honest);
    assert_ne!(
        decoy.content_hash, honest.content_hash,
        "fixture: the decoy must have a DIFFERENT content hash, or there is no second \
         candidate and this row is vacuous"
    );
    assert_eq!(
        entity_types::PeerData::from_entity(&decoy)
            .unwrap()
            .canonical_peer_id(),
        entity_types::PeerData::from_entity(&honest)
            .unwrap()
            .canonical_peer_id(),
        "fixture: the decoy must derive the SAME peer_id — that is what makes it a decoy \
         rather than a mismatched identity the §7.4 clause would refuse on its own"
    );

    let mut planted = frame.clone();
    planted.include(decoy.clone());
    assert_eq!(
        planted
            .included
            .values()
            .filter(|e| e.entity_type == entity_types::TYPE_PEER)
            .count(),
        2,
        "fixture: both candidates are in `included`"
    );

    let mut conn = initiator([0xb9; 32]);
    conn.verify_responder_first_frame(&planted, Some(&responder_pid))
        .expect(
            "⛔ F160 item 3: a second `system/peer` is not a refusal. §4.4 says *exactly \
             one* of the SESSION-PROOF and nothing of the kind about `system/peer`; any \
             candidate satisfying identity, key type and signature passes",
        );

    // ⛔ **Item 6 — the reader downstream takes the candidate that satisfied
    // the check.** The proof's signature names the honest entity, so that is
    // what the session records: *"a reader downstream of the check … takes the
    // candidate that satisfied the check, and does not select again."*
    assert_eq!(
        conn.remote_identity.as_ref().map(|e| e.content_hash),
        Some(honest.content_hash),
        "⛔ item 6: the session records the HONEST identity. Recording the decoy would \
         put the planted entity on the trusted side — every later signature check for \
         this peer would verify against an entity the attacker chose the hash of"
    );
    assert_eq!(
        conn.remote_identity_hash,
        Some(honest.content_hash),
        "and the hash the grant references is the same one, from the same candidate"
    );
    assert_eq!(
        conn.remote_public_key.as_deref(),
        Some(
            entity_types::PeerData::from_entity(&honest)
                .unwrap()
                .public_key
                .as_slice()
        ),
        "the key a later step verifies against comes out of the satisfying candidate too"
    );
}

/// ⛔ **THE PAIRED REFUSAL — a frame carrying ONLY a decoy is still refused.**
///
/// ⚠ **Without this the row above is satisfied by deleting the check.** The
/// rule is *any candidate satisfying all three*, not *any candidate*: here the
/// single `system/peer` derives the right `peer_id` and the signature in
/// `included` does **not** verify against it, so no candidate satisfies the
/// conjunction and the frame must fail.
#[test]
fn a_frame_whose_only_candidate_fails_the_conjunction_is_still_refused() {
    let responder = responder_keypair();
    let responder_pid = responder.peer_id().to_string();
    let frame = build_responder_first_frame(
        &responder,
        &BINDING,
        &hello_for(&responder_pid),
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("first frame");

    let honest = honest_peer(&frame);

    // Replace the honest entity with the decoy, leaving the signature — which
    // names the honest entity's hash — in place. The decoy derives the right
    // `peer_id`; nothing verifies against it.
    let decoy = decoy_peer(&honest);
    let mut only_decoy = entity_entity::Envelope::new(frame.root.clone());
    for e in frame.included.values() {
        if e.content_hash != honest.content_hash {
            only_decoy.include(e.clone());
        }
    }
    only_decoy.include(decoy);

    let mut conn = initiator([0xba; 32]);
    let err = conn
        .verify_responder_first_frame(&only_decoy, Some(&responder_pid))
        .expect_err(
            "the conjunction is the rule: an identity that derives, with no signature \
             that verifies against IT, satisfies nothing",
        );
    assert!(
        format!("{err}").contains("signer") || format!("{err}").contains("peer_id"),
        "the diagnostic names the clause that failed rather than a generic *no \
         candidate*: {err}"
    );
    assert!(
        conn.remote_identity.is_none(),
        "and a refused frame records nothing — a session that kept the decoy would have \
         trusted it without a signature"
    );
}

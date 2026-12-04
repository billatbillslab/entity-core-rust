//! V7 v7.69 `content_hash_format` negotiation conformance vectors + the
//! MATRIX-M3 cross-format handshake proof.
//!
//! Mirrors the cohort `negotiation` validate-peer category (Go reference
//! `cmd/internal/validate/negotiation.go`) plus the end-to-end seam v7.69
//! exists to close: a peer authoring under SHA-384 (`0x01`) and a peer
//! authoring under SHA-256 (`0x00`) **negotiate to a common active format**
//! and complete the handshake, rather than failing `403 capability_denied`
//! on a cross-format `grantee != author` byte-compare.
//!
//! Vectors:
//! - `NEGOTIATE-FORMAT-1`:
//!   - `format_advertised` — responder hello advertises a non-empty
//!     `hash_formats` including the `ecfv1-sha256` floor (§4.5).
//!   - `format_disjoint_reject` — an initiator advertising a disjoint
//!     `hash_formats` set is rejected `400 incompatible_hash_format` (§4.7).
//! - `NEGOTIATE-KEYTYPE-1`:
//!   - `keytype_advertised` — responder hello advertises a non-empty
//!     `key_types` accept-set including `ed25519`.
//!   - `keytype_disjoint_reject` — an initiator whose advertised
//!     `key_types` omits the responder's own key_type is rejected
//!     `400 unsupported_key_type` (mutual-verifiability, §4.5).
//! - `NEGOTIATE-ACTIVE-SHA256` / `NEGOTIATE-ACTIVE-SHA384` — the active
//!   format is the first match in the **initiator's** order; a SHA-384
//!   home peer negotiates **down** to SHA-256 with a SHA-256-only peer
//!   and **up** to SHA-384 with a SHA-384 peer (§4.5/§4.5a).
//! - `M3-CROSS-FORMAT-HANDSHAKE` — a full hello→authenticate handshake
//!   between a SHA-384 responder and a SHA-256 initiator completes, and a
//!   SHA-384↔SHA-384 handshake authors every transmitted entity under
//!   SHA-384 (§4.5a) with the §1.8 authored-signer captured as grantee.

use entity_crypto::{IdentityKeypair, KeyType, Keypair};
use entity_entity::{Envelope, TYPE_SIGNATURE};
use entity_hash::{HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384};
use entity_protocol::{
    build_authenticate_envelope, default_advertised_hash_formats, default_advertised_key_types,
    negotiate_active_format, Connection, ProtocolError,
};

/// This session's binding `h` (§4.0). ⚠ **Every initiator leg in this file
/// signs over it**, because `.26` replaced the issued nonce with it — the
/// `nonce: Vec<u8>` parameter these helpers used to take is gone, and so is the
/// hello response that carried its value.
const BINDING: [u8; 32] = [0x6du8; 32];

/// Build an `authenticate` EXECUTE envelope from explicit advertised sets (the
/// low-level construction the disjoint-reject vectors need).
///
/// ⭐ **This was `hello_envelope` until `0.8.3.26`, and the move is the whole
/// delta in this file.** §4.1 deleted the initiator's `hello`, so §4.5's
/// negotiation — the `hash_formats` single active value and the `key_types`
/// accept-set — is read off `authenticate` (§4.6 step 0; §4.7 steps 6 and 7).
/// The *vectors* are unchanged; the frame they ride on is not.
fn authenticate_envelope(
    initiator: &IdentityKeypair,
    hash_formats: Vec<String>,
    key_types: Vec<String>,
) -> Envelope {
    build_authenticate_envelope(
        initiator,
        &BINDING,
        &["entity-core/1.0".to_string()],
        &hash_formats,
        &key_types,
        entity_protocol::channel::CHANNEL_ECS,
    )
    .expect("authenticate envelope")
}

/// A responder `Connection` on an established session, configured for the
/// given home format.
fn responder(home_format: u8) -> Connection {
    let local = Keypair::from_seed([0x11; 32]);
    let mut conn = Connection::for_session(local.peer_id(), BINDING, true);
    conn.set_local_advertisement(home_format, KeyType::Ed25519.label());
    conn
}

// ===========================================================================
// NEGOTIATE-FORMAT-1
// ===========================================================================

/// `format_advertised`: the responder's hello response carries a non-empty
/// `hash_formats` including the `ecfv1-sha256` floor (§4.5 default floor).
///
/// ⚠ **Read off the responder's OWN first frame now** (§4.1), not off a
/// response to a hello: the responder advertises before it has heard anything,
/// which is why `own_hello` exists.
#[test]
fn negotiate_format_1_format_advertised() {
    let advertised = responder(HASH_ALGORITHM_SHA256).own_hello();
    assert!(
        !advertised.hash_formats.is_empty(),
        "responder advertises hash_formats"
    );
    assert!(
        advertised.hash_formats.iter().any(|f| f == "ecfv1-sha256"),
        "responder advertises the ecfv1-sha256 floor"
    );
}

/// `format_disjoint_reject`: an initiator advertising only a
/// disjoint/unknown `hash_formats` value is rejected with
/// `incompatible_hash_format` (400).
#[test]
fn negotiate_format_1_disjoint_reject() {
    let mut conn = responder(HASH_ALGORITHM_SHA256);
    let remote = IdentityKeypair::Ed25519(Keypair::from_seed([0x22; 32]));
    let env = authenticate_envelope(
        &remote,
        vec!["ecfv1-fake-disjoint-format".to_string()],
        vec!["ed25519".to_string()],
    );
    let err = conn
        .process_authenticate(&env)
        .expect_err("disjoint hash_formats rejected");
    assert!(
        matches!(err, ProtocolError::IncompatibleHashFormat),
        "expected IncompatibleHashFormat, got {:?}",
        err
    );
    assert_eq!(err.wire_error_code(), Some("incompatible_hash_format"));
    assert_eq!(err.wire_status_code(), 400);
}

// ===========================================================================
// NEGOTIATE-KEYTYPE-1
// ===========================================================================

/// `keytype_advertised`: the responder's hello response carries a non-empty
/// `key_types` accept-set including `ed25519` (floor).
#[test]
fn negotiate_keytype_1_keytype_advertised() {
    let advertised = responder(HASH_ALGORITHM_SHA256).own_hello();
    assert!(
        !advertised.key_types.is_empty(),
        "responder advertises key_types"
    );
    assert!(
        advertised.key_types.iter().any(|k| k == "ed25519"),
        "responder advertises the ed25519 floor"
    );
}

/// `keytype_disjoint_reject`: an initiator whose advertised `key_types`
/// omits the responder's own key_type (`ed25519`) is rejected with
/// `unsupported_key_type` (400) — mutual-verifiability gate (§4.5).
#[test]
fn negotiate_keytype_1_disjoint_reject() {
    let mut conn = responder(HASH_ALGORITHM_SHA256);
    let remote = IdentityKeypair::Ed25519(Keypair::from_seed([0x22; 32]));
    let env = authenticate_envelope(
        &remote,
        vec!["ecfv1-sha256".to_string()],
        vec!["fake-disjoint-key-type".to_string()],
    );
    let err = conn
        .process_authenticate(&env)
        .expect_err("disjoint key_types rejected");
    assert!(
        matches!(err, ProtocolError::UnsupportedKeyType(_)),
        "expected UnsupportedKeyType, got {:?}",
        err
    );
    assert_eq!(err.wire_error_code(), Some("unsupported_key_type"));
    assert_eq!(err.wire_status_code(), 400);
}

// ===========================================================================
// NEGOTIATE-ACTIVE: single-active-value, first-match-in-initiator-order
// ===========================================================================

/// A SHA-384 home peer negotiates **down** to SHA-256 against a
/// SHA-256-only initiator (§4.5a: the active format is a property of the
/// connection, not the peer). Both sides converge on `0x00`.
#[test]
fn negotiate_active_sha384_responder_down_to_sha256() {
    let mut conn = responder(HASH_ALGORITHM_SHA384);
    let remote = IdentityKeypair::Ed25519(Keypair::from_seed([0x22; 32]));
    let initiator_formats = default_advertised_hash_formats(HASH_ALGORITHM_SHA256);
    // The responder's advertised set, captured BEFORE the exchange — this is
    // what its first frame carried and what the initiator negotiated from.
    let advertised = conn.own_hello().hash_formats.clone();
    let env = authenticate_envelope(
        &remote,
        initiator_formats.clone(),
        default_advertised_key_types(),
    );
    conn.process_authenticate(&env).expect("negotiates down");
    assert_eq!(
        conn.active_hash_format, HASH_ALGORITHM_SHA256,
        "active format negotiates down to the SHA-256 floor"
    );
    // The initiator derives the same active value from the FIRST FRAME's set.
    // ⭐ The convergence is unchanged and the direction of information is: the
    // responder used to answer with its set, and now it leads with it.
    let initiator_active =
        negotiate_active_format(&initiator_formats, &advertised).expect("initiator derives active");
    assert_eq!(
        initiator_active, HASH_ALGORITHM_SHA256,
        "both sides converge"
    );
}

/// Two SHA-384 peers negotiate **up** to SHA-384 (first match in the
/// initiator's order is `ecfv1-sha384`).
#[test]
fn negotiate_active_sha384_both_sha384() {
    let mut conn = responder(HASH_ALGORITHM_SHA384);
    let remote = IdentityKeypair::Ed25519(Keypair::from_seed([0x22; 32]));
    let initiator_formats = default_advertised_hash_formats(HASH_ALGORITHM_SHA384);
    let env = authenticate_envelope(
        &remote,
        initiator_formats.clone(),
        default_advertised_key_types(),
    );
    conn.process_authenticate(&env).expect("negotiates up");
    assert_eq!(
        conn.active_hash_format, HASH_ALGORITHM_SHA384,
        "active format negotiates up to SHA-384 when both support it"
    );
}

// ===========================================================================
// M3-CROSS-FORMAT-HANDSHAKE
// ===========================================================================

/// Drive a full hello → authenticate handshake at the `Connection` layer
/// for a given (responder_home, initiator_home) pair. Returns the
/// responder's resolved active format and the captured §1.8 grantee hash.
fn run_handshake(responder_home: u8, initiator_home: u8) -> (u8, entity_hash::Hash) {
    let responder_kp = Keypair::from_seed([0x11; 32]);
    let initiator_kp = IdentityKeypair::Ed25519(Keypair::from_seed([0x22; 32]));

    let mut conn = Connection::for_session(responder_kp.peer_id(), BINDING, true);
    conn.set_local_advertisement(responder_home, KeyType::Ed25519.label());

    // §4.1: the responder leads with its advertised set, in its first frame.
    let responder_formats = conn.own_hello().hash_formats.clone();

    // The initiator derives the active format from that frame and sends
    // `authenticate` carrying its own set (§4.6 step 0) — one frame where there
    // used to be two, and no nonce to carry back.
    let initiator_formats = default_advertised_hash_formats(initiator_home);
    let active = negotiate_active_format(&initiator_formats, &responder_formats)
        .expect("initiator derives active");

    let auth_env = authenticate_envelope(
        &initiator_kp,
        initiator_formats.clone(),
        default_advertised_key_types(),
    );

    // ⛔ **§4.5a item 1b: the WHOLE of `authenticate` is at the floor**, so this
    // loop no longer asserts the active format anywhere — and that is a real
    // change of claim, not a relaxation. Pre-`.26` `authenticate` was the
    // handshake's third frame, authored once a format had been negotiated; §4.1
    // makes it the first thing the initiator says, so there is nothing to
    // negotiate from and §4.7 names a supported non-floor format `400
    // invalid_request` at step 4. ⚠ The *rest* of §4.5a item 1 is untouched:
    // every entity authored on the connection AFTER establishment still follows
    // the active format, which `m3_*_authors_sha384` below reaches through
    // `conn.active_hash_format`.
    assert_eq!(
        auth_env.root.content_hash.algorithm, HASH_ALGORITHM_SHA256,
        "EXECUTE root at the floor"
    );
    for (_h, e) in auth_env.included.iter() {
        assert_eq!(
            e.content_hash.algorithm, HASH_ALGORITHM_SHA256,
            "§4.5a item 1b: every entity in `authenticate` is floor-authored — {}",
            e.entity_type
        );
    }
    let _ = TYPE_SIGNATURE;

    // Responder → process authenticate. Must succeed (signature verifies
    // against the active-format authenticate hash) and capture the §1.8
    // authored signer as the grantee reference.
    let (_pid, _req) = conn
        .process_authenticate(&auth_env)
        .expect("authenticate verifies; M3 no longer cap-denies on cross-format");
    assert_eq!(
        active, conn.active_hash_format,
        "initiator and responder converge on the active format"
    );
    let grantee = conn
        .remote_identity_hash
        .expect("§1.8 authored signer captured");
    // The grantee IS the authored `system/peer` hash, so it is at the floor on
    // every cell of the matrix (§4.5a item 1a) — not merely on the cells where
    // the active format happens to be the floor. That is item 1a's whole
    // point: one value instead of two that coincide. Asserted against the
    // constant, not against `active`, so a regression to per-connection
    // derivation fails here rather than passing on two cells out of three.
    let _ = active;
    assert_eq!(
        grantee.algorithm, HASH_ALGORITHM_SHA256,
        "grantee (authored signer, §1.8) is the floor-pinned identity hash"
    );
    (conn.active_hash_format, grantee)
}

/// MATRIX-M3: a SHA-384 responder and a SHA-256 initiator complete the
/// handshake by negotiating to the common SHA-256 floor — the
/// cross-format `cap_denied` failure class is eliminated.
#[test]
fn m3_cross_format_handshake_sha384_responder_sha256_initiator() {
    let (active, grantee) = run_handshake(HASH_ALGORITHM_SHA384, HASH_ALGORITHM_SHA256);
    assert_eq!(active, HASH_ALGORITHM_SHA256);
    assert_eq!(grantee.algorithm, HASH_ALGORITHM_SHA256);
}

/// MATRIX-M3: the symmetric case — SHA-256 responder, SHA-384 initiator —
/// also lands on the common SHA-256 floor.
#[test]
fn m3_cross_format_handshake_sha256_responder_sha384_initiator() {
    let (active, _grantee) = run_handshake(HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384);
    assert_eq!(active, HASH_ALGORITHM_SHA256);
}

/// Two SHA-384 peers negotiate SHA-384 active and author the wire surface
/// (authenticate, signature, caps) under `0x01` — the native-SHA-384 path the
/// v7.67 Phase-2 MATRIX-M3 deferral left unreachable, now live — while the
/// **identity** entity stays at the floor (§4.5a item 1a).
///
/// This is the cell where the two rules visibly disagree, and it asserted a
/// SHA-384 grantee until v7.77 ruled the exception.
#[test]
fn m3_cross_format_handshake_both_sha384_authors_sha384() {
    let (active, grantee) = run_handshake(HASH_ALGORITHM_SHA384, HASH_ALGORITHM_SHA384);
    assert_eq!(active, HASH_ALGORITHM_SHA384);
    assert_eq!(grantee.algorithm, HASH_ALGORITHM_SHA256);
    assert_eq!(
        grantee.digest().len(),
        32,
        "the floor-pinned identity digest is 32 bytes even on a SHA-384 connection"
    );
}

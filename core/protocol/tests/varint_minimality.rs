//! ⛔ **Y-2 — one encoding per varint `[MUST]`** (post-`0.8.3.25` §3, the
//! proposal at `entity-core-protocol` `dev` @ `012204d`).
//!
//! *"An encoder emits the minimal encoding and a decoder refuses any other. A
//! varint of more than one byte whose final byte is `0x00`, or of more than
//! nine bytes, is malformed. In a `peer_id` it does not decode (§7.4: **400
//! `invalid_request`** at a `peer_id` field …). In a `content_hash` it is not a
//! hash: **400 `invalid_request`**."*
//!
//! **Why this is a wire item and not hygiene.** Two implementations accepted
//! `0x80 0x00` for `0`, so one identity had two `peer_id` strings and one
//! content hash two byte strings. A `peers` scope matches by **byte equality**
//! (§5.2), so the second spelling fails to exclude its own peer at a verifier
//! that compares bytes and excludes it at one that decodes first — *a
//! cross-peer split on an exclusion*, decided by implementation detail rather
//! than by the capability's text.
//!
//! ⚠ **The control is the whole test, and it is `0xFE`.** Key type `0xFE`'s
//! *minimal* encoding is genuinely **two bytes** (`0xFE 0x01`). A fix spelled
//! "refuse any two-byte varint", or "refuse any varint whose value fits in one
//! byte", passes every negative below and **breaks a live allocated key type**
//! — and it reads as a correct implementation of the rule. Y-2's wording is
//! about the *final byte*, and that is what is asserted.
//!
//! Measured red at this seat by `entity-core-go`'s
//! `connectivity.connect_hello_non_minimal_varint_peer_id_invalid_request`
//! (go's `-07-c` §2, `-07-f` §4): a hello whose `peer_id` carried a non-minimal
//! varint was answered `200`.

use entity_crypto::PeerId;
use entity_hash::Hash;

/// `Base58(raw)` as a `PeerId`, without going through any encoder — the point
/// is to present bytes an encoder would never emit.
fn pid(raw: &[u8]) -> PeerId {
    PeerId::from(bs58::encode(raw).into_string().as_str())
}

/// A 32-byte digest, so nothing below is refused for being short.
const D32: [u8; 32] = [0x11; 32];

fn with_digest(prefix: &[u8]) -> Vec<u8> {
    let mut v = prefix.to_vec();
    v.extend_from_slice(&D32);
    v
}

#[test]
fn a_non_minimal_key_type_varint_does_not_decode_and_the_minimal_one_does() {
    // `0x01` — ed25519, one byte, minimal. Decodes.
    let minimal = pid(&with_digest(&[0x01, 0x01]));
    let dec = minimal
        .decode()
        .expect("control: the minimal encoding of key_type 1 decodes");
    assert_eq!(dec.key_type, 1);
    assert_eq!(dec.hash_type, 1);

    // `0x81 0x00` — the SAME value, 1, spelled in two bytes. Y-2: malformed.
    // This is the exact shape go drives (`81 00`).
    let non_minimal = pid(&with_digest(&[0x81, 0x00, 0x01]));
    assert!(
        non_minimal.decode().is_err(),
        "Y-2: `0x81 0x00` is a second encoding of key_type 1 and MUST NOT decode — \
         accepting it gives one identity two peer_id strings, and `peers` matches by byte \
         equality"
    );
}

#[test]
fn a_non_minimal_hash_type_varint_does_not_decode_either() {
    // Both varints are Y-2's subject, not just the first. A fix applied at the
    // `key_type` read only would pass the test above and leave this open.
    let non_minimal = pid(&with_digest(&[0x01, 0x81, 0x00]));
    assert!(
        non_minimal.decode().is_err(),
        "Y-2 is keyed on the varint, so BOTH of a peer-id's varints are its subject"
    );
}

/// ⭐ **The control that separates a real fix from a coincidence.**
#[test]
fn key_type_0xfe_still_decodes_because_its_minimal_encoding_is_two_bytes() {
    // 254 → `0x80 | (254 & 0x7F)` = `0xFE`, then `254 >> 7` = `0x01`.
    // Two bytes, final byte `0x01`, minimal. MUST decode.
    let raw = with_digest(&[0xFE, 0x01, 0x01]);
    let dec = pid(&raw)
        .decode()
        .expect("key_type 0xFE's minimal encoding is TWO bytes and MUST still decode");
    assert_eq!(dec.key_type, 0xFE);

    // And the non-minimal three-byte spelling of the same value is refused —
    // which is the overflow arm, not the minimality arm, and both must hold.
    let over = with_digest(&[0xFE, 0x81, 0x00, 0x01]);
    assert!(
        pid(&over).decode().is_err(),
        "a 3+ byte varint overflows u8 and is malformed independently of Y-2"
    );
}

#[test]
fn a_non_minimal_content_hash_format_varint_is_not_a_hash() {
    // §7.3 / Y-2's second clause. `0x00` is SHA-256; `0x80 0x00` is the same
    // value in two bytes.
    let minimal = {
        let mut v = vec![0x00u8];
        v.extend_from_slice(&D32);
        v
    };
    Hash::from_bytes(&minimal).expect("control: the minimal format code decodes as a hash");

    let non_minimal = {
        let mut v = vec![0x80u8, 0x00];
        v.extend_from_slice(&D32);
        v
    };
    assert!(
        Hash::from_bytes(&non_minimal).is_err(),
        "Y-2: a non-minimal `content_hash_format` varint is NOT a hash — one content hash \
         with two byte strings gives every invariant pointer and tree path keyed on those \
         bytes two spellings for one entity"
    );
}

/// An encoder never produces one, which is the other half of Y-2 ("an encoder
/// emits the minimal encoding"). Asserted over every allocated code rather
/// than spot-checked, because the encoder is the half no decoder can police.
#[test]
fn every_allocated_key_type_round_trips_through_its_own_minimal_encoding() {
    use entity_crypto::KeyType;
    for kt in [KeyType::Ed25519, KeyType::Ed448, KeyType::ExperimentalTest] {
        let key = vec![0x07u8; kt.public_key_len()];
        let peer = PeerId::from_public_key_with_key_type(&key, kt)
            .expect("an allocated key type encodes a peer-id");
        let dec = peer.decode().unwrap_or_else(|e| {
            panic!(
                "{kt:?}: the encoder emitted bytes its own decoder \
                 refuses — {e}"
            )
        });
        assert_eq!(dec.key_type, kt.byte(), "{kt:?}: key_type survives");
    }
}

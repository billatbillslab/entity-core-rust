//! The `plain` channel binding — **`specs/channels/ENTITY-CHANNEL-PLAIN.md`,
//! registered at `ENTITY-CORE-PROTOCOL` §4.0a**.
//!
//! The session carried with **no channel protection**: C-0 (a fresh binding
//! value) and C-5 (whole transport messages) and nothing else. It is sound
//! because no guarantee of the core rests on the binding — each end's
//! identity, its declarations, authority and every response verify by their own
//! signatures (§1 of the binding spec).
//!
//! ⛔ **It is optional, never a default, and never a fallback** (§4 rules 1–3).
//! A dialer speaks it only to an address that names it; a responder answers it
//! only because its operator enabled it. Nothing is negotiated, so a downgrade
//! needs a forged address rather than a stripped byte.
//!
//! ```text
//! initiator:  "ECP" 0x01 ‖ r_i          r_i = 32 random bytes
//! responder:  0x00 ‖ r_r                r_r = 32 random bytes
//! binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)
//! then:       T = len16 ‖ type ‖ body   ; 1 ≤ len ≤ 65,535
//! ```
//!
//! ⚠ **This module owns the bytes, not the socket.** Like the rest of the
//! crate it is synchronous and allocation-bounded; `core/peer`'s
//! `session_link` is the only thing that gives it I/O. That is also why the
//! handshake is two free functions over byte slices rather than a driver: the
//! exchange is one round trip, and the caller already owns the stream.
//!
//! ⚠ **The binding value is C-0 and NOT C-3.** Each end's random value makes
//! the other's proof fresh, so no recorded proof is valid on a later
//! connection — but it is not exclusive. A party on the path who relays both
//! halves unchanged **gains a seat on the connection and no identity**: either
//! end is still the peer it proved to be (§3 of the binding spec).

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::{Result, SessionError, BINDING_LEN};

/// `"ECP" 0x01` — this binding and its version.
///
/// ⭐ **The opening differs from every other registered binding's within the
/// first three bytes**, which is what lets one listener serve several: `0x16`
/// is a TLS record, and `"ECS"` and `"ECP"` differ at the third byte. A
/// responder checks each byte as it arrives and closes at the first that fits
/// no binding it serves, without waiting for a whole opening (§2).
pub const PLAIN_PREFIX: [u8; 4] = *b"ECP\x01";

/// The label the binding value is computed under (§2).
pub const PLAIN_LABEL: &[u8] = b"entity-core-plain/1";

/// The responder's accept byte. A responder that does **not** accept `plain`
/// closes with no byte — there is no refusal code, because there is nothing yet
/// that could carry one (§2, §4 rule 3).
pub const PLAIN_ACCEPT: u8 = 0x00;

/// Each end contributes 32 random bytes (§2).
pub const PLAIN_RANDOM_LEN: usize = 32;

/// `type ‖ body` at most — so the largest `DATA` body is
/// [`PLAIN_MAX_BODY`]. ⛔ **Fixed: a receiver cannot lower it** (§1).
pub const PLAIN_MAX_PLAINTEXT: usize = 65_535;

/// The largest `DATA` body one `plain` transport message carries: 65,534
/// bytes, the plaintext bound less its type byte (§1).
pub const PLAIN_MAX_BODY: usize = PLAIN_MAX_PLAINTEXT - 1;

/// The initiator's opening: `"ECP" 0x01 ‖ r_i`, and the `r_i` to keep.
///
/// The caller writes the first element and holds the second until the
/// responder's answer arrives, because the binding value needs both halves.
pub fn open_initiator() -> (Vec<u8>, [u8; PLAIN_RANDOM_LEN]) {
    let mut ri = [0u8; PLAIN_RANDOM_LEN];
    OsRng.fill_bytes(&mut ri);
    let mut out = Vec::with_capacity(PLAIN_PREFIX.len() + PLAIN_RANDOM_LEN);
    out.extend_from_slice(&PLAIN_PREFIX);
    out.extend_from_slice(&ri);
    (out, ri)
}

/// The responder's answer: `0x00 ‖ r_r`, and the `r_r` to keep.
pub fn answer_responder() -> (Vec<u8>, [u8; PLAIN_RANDOM_LEN]) {
    let mut rr = [0u8; PLAIN_RANDOM_LEN];
    OsRng.fill_bytes(&mut rr);
    let mut out = Vec::with_capacity(1 + PLAIN_RANDOM_LEN);
    out.push(PLAIN_ACCEPT);
    out.extend_from_slice(&rr);
    (out, rr)
}

/// §3's binding value: `SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)`.
///
/// ⛔ **The order is the initiator's value then the responder's**, and it is
/// not symmetric — two ends that disagree about which they are compute two
/// different values and every proof between them fails. The known-answer
/// vector below is what pins the order rather than a comment.
pub fn binding_value(
    ri: &[u8; PLAIN_RANDOM_LEN],
    rr: &[u8; PLAIN_RANDOM_LEN],
) -> [u8; BINDING_LEN] {
    let mut h = Sha256::new();
    h.update(PLAIN_LABEL);
    h.update(ri);
    h.update(rr);
    h.finalize().into()
}

/// Read the responder's answer from the 33 bytes that follow the opening.
///
/// ⚠ **A byte that is not [`PLAIN_ACCEPT`] is malformed, not a refusal.** §4
/// rule 3's refusal is a close with *no byte*, so a responder that answered at
/// all and answered something else is speaking a protocol this is not.
pub fn read_answer(answer: &[u8]) -> Result<[u8; PLAIN_RANDOM_LEN]> {
    if answer.len() != 1 + PLAIN_RANDOM_LEN {
        return Err(SessionError::Failed(
            "a plain answer that is not 33 bytes (§4.4)",
        ));
    }
    if answer[0] != PLAIN_ACCEPT {
        return Err(SessionError::Failed(
            "a plain answer whose first byte is not 0x00 (§4.4)",
        ));
    }
    let mut rr = [0u8; PLAIN_RANDOM_LEN];
    rr.copy_from_slice(&answer[1..]);
    Ok(rr)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ **§2's known-answer vector, which is the whole of this binding's
    /// cross-impl surface.** Everything else `plain` does is `len16` framing
    /// shared with `tls13`; the binding value is the one computed value, and
    /// it is what every session proof on the binding signs. A same-side
    /// round-trip would agree with itself under the wrong label or the wrong
    /// argument order, and this does not.
    #[test]
    fn the_spec_s_known_answer_vector() {
        let got = binding_value(&[0x00; 32], &[0x01; 32]);
        assert_eq!(
            hex(&got),
            "917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5",
            "SHA-256(\"entity-core-plain/1\" ‖ 00×32 ‖ 01×32), §2"
        );
    }

    /// ⛔ **The argument order is load-bearing and the vector above cannot see
    /// it alone** — `00×32` and `01×32` swapped is a different digest, but a
    /// reader checking only the vector would not know whether the function or
    /// the vector fixed the order. Stated as its own row.
    #[test]
    fn the_initiator_s_value_comes_first() {
        assert_ne!(
            binding_value(&[0x00; 32], &[0x01; 32]),
            binding_value(&[0x01; 32], &[0x00; 32]),
            "r_i and r_r are not interchangeable (§3)"
        );
    }

    #[test]
    fn the_openings_are_the_spec_s_shapes_and_fresh() {
        let (open, ri) = open_initiator();
        assert_eq!(open.len(), 36, "\"ECP\" 0x01 ‖ r_i");
        assert_eq!(&open[..4], b"ECP\x01");
        assert_eq!(&open[4..], &ri[..]);

        let (answer, rr) = answer_responder();
        assert_eq!(answer.len(), 33, "0x00 ‖ r_r");
        assert_eq!(answer[0], PLAIN_ACCEPT);
        assert_eq!(&answer[1..], &rr[..]);

        // C-0 is freshness, so two openings must not repeat. (A 32-byte OS
        // draw colliding is not a thing to retry on.)
        let (_, ri2) = open_initiator();
        assert_ne!(ri, ri2, "r_i is fresh per connection (C-0)");
    }

    /// ⚠ **The cost the spec quotes is 69 bytes, and it is the sum of the two
    /// openings.** Asserted because it is the one number a reader can check
    /// against §1 without running anything.
    #[test]
    fn one_round_trip_and_sixty_nine_bytes() {
        let (open, _) = open_initiator();
        let (answer, _) = answer_responder();
        assert_eq!(
            open.len() + answer.len(),
            69,
            "§1: 69 bytes before establishment"
        );
    }

    #[test]
    fn an_answer_that_is_not_the_accept_byte_is_malformed() {
        let mut bad = vec![0u8; 33];
        bad[0] = 0xFF;
        assert!(read_answer(&bad).is_err(), "0xFF is not an accept");
        assert!(read_answer(&[0u8; 32]).is_err(), "33 bytes, not 32");
        assert!(read_answer(&[0u8; 34]).is_err(), "33 bytes, not 34");
        assert_eq!(read_answer(&[0u8; 33]).expect("accepted"), [0u8; 32]);
    }

    /// ⛔ **The two bindings' body bounds differ, checked at COMPILE time.**
    /// `plain`/`tls13` carry a type byte where `ecs` carries a type byte and a
    /// 16-byte tag, so `plain`'s bound is the larger by exactly the tag. Written
    /// as a `const` assertion rather than a row because both sides are
    /// constants — a runtime `assert!` over two `const`s is a tautology clippy
    /// is right to flag, and this fails the build instead of a test.
    const _: () = assert!(PLAIN_MAX_BODY == crate::MAX_BODY + 16);

    /// The body bound, which differs from `ecs`'s by the tag it does not carry.
    #[test]
    fn the_body_bound_is_the_plaintext_bound_less_the_type_byte() {
        assert_eq!(PLAIN_MAX_PLAINTEXT, 65_535);
        assert_eq!(PLAIN_MAX_BODY, 65_534, "§1: the largest DATA body");
    }

    /// §2's `T = len16 ‖ type ‖ body`, asserted on the **bytes** rather than
    /// through a round trip: an encoder and a decoder that agree with each
    /// other agree under the wrong shape too, and `plain` is the one binding
    /// where the shape is readable by eye.
    #[test]
    fn a_transport_message_is_len16_type_body_in_the_clear() {
        let mut s = crate::Session::len_framed([0u8; 32]);
        let sealed = s.seal(crate::MessageType::Data, b"hi").expect("sealed");
        assert_eq!(
            sealed,
            vec![0x00, 0x03, 0x01, b'h', b'i'],
            "len16=3 over `0x01 ‖ \"hi\"`, and nothing encrypted"
        );

        let close = crate::Session::len_framed([0u8; 32])
            .seal(crate::MessageType::Close, b"")
            .expect("sealed");
        assert_eq!(close, vec![0x00, 0x01, 0x02], "a CLOSE is len16=1 ‖ 0x02");
    }

    /// The pair that matters for the stream adapter above: what `seal` writes,
    /// `open` reads, with the `len16` stripped by the caller.
    #[test]
    fn the_two_halves_meet_on_the_shared_framing() {
        let mut send = crate::Session::len_framed([7u8; 32]);
        let mut recv = crate::Session::len_framed([7u8; 32]);
        let sealed = send
            .seal(crate::MessageType::Data, b"frame bytes")
            .expect("sealed");
        let (ty, body) = recv.open(&sealed[2..]).expect("opened");
        assert_eq!(ty, crate::MessageType::Data);
        assert_eq!(body, b"frame bytes");
        assert_eq!(send.binding(), recv.binding());
    }

    /// ⛔ **An empty message is malformed on every binding** (§2: `1 ≤ len`),
    /// and it is terminal — the same partition `ecs` draws, so the adapter
    /// above needs no per-binding arm for it.
    #[test]
    fn an_empty_message_is_terminal_on_a_len_framed_session() {
        let mut s = crate::Session::len_framed([0u8; 32]);
        let e = s.open(&[]).expect_err("an empty message is malformed");
        assert!(e.is_terminal(), "§4.0: malformed ends the session");
        assert!(s.is_dead(), "and the liveness is what the gate asserts");
    }

    /// ⛔ **An unknown type byte is still terminal with no protection on.**
    /// §4.0 defines exactly two types, and `plain` removing the AEAD does not
    /// make a third one legal — the check has to sit above the protection, not
    /// inside it.
    #[test]
    fn an_unknown_type_is_terminal_with_no_aead_to_catch_it() {
        let mut s = crate::Session::len_framed([0u8; 32]);
        assert!(
            s.open(&[0x03]).is_err(),
            "0x03 was REKEY and is now nothing"
        );
        assert!(s.is_dead());

        let mut s = crate::Session::len_framed([0u8; 32]);
        assert!(
            s.open(&[0x02, b'x']).is_err(),
            "a CLOSE with a body is malformed on every binding"
        );
        assert!(s.is_dead());
    }

    /// ⛔ **`max_body` moves with the binding, and this is the row that would
    /// fail if `seal` kept reading the `ecs` constant.** 65,534 bytes is a
    /// legal `plain` body and an illegal `ecs` one.
    #[test]
    fn the_largest_plain_body_seals_and_the_ecs_bound_would_refuse_it() {
        let mut s = crate::Session::len_framed([0u8; 32]);
        assert_eq!(s.max_body(), PLAIN_MAX_BODY);
        let body = vec![0xAAu8; PLAIN_MAX_BODY];
        let sealed = s
            .seal(crate::MessageType::Data, &body)
            .expect("65,534 bytes is one plain message");
        assert_eq!(sealed.len(), 2 + PLAIN_MAX_PLAINTEXT);
        assert_eq!(&sealed[..2], &[0xFF, 0xFF], "len16 = 65,535");
        assert!(
            body.len() > crate::MAX_BODY,
            "and it is past what an ecs seal admits, which is the point of the row"
        );

        let mut s = crate::Session::len_framed([0u8; 32]);
        assert!(
            s.seal(crate::MessageType::Data, &vec![0u8; PLAIN_MAX_BODY + 1])
                .is_err(),
            "one byte past the bound is a caller error"
        );
        assert!(!s.is_dead(), "a caller mistake does not end the session");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }
}

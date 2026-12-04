//! ⭐ **The published channel-binding vectors — the only instrument in this
//! tree that can see a wrong binding VALUE.**
//!
//! `test-vectors/v1/plain-binding-vectors.json` (sha256 `7dc8943c…e1dea1e`)
//! and `test-vectors/v1/tls13-exporter-vectors.json` (sha256
//! `7a548dc1…6efa5`), vendored from `entity-core-protocol`
//! `specs/test-vectors/channel-bindings/`. Both digests are the ones
//! `entity-core-go`'s `ROUTING-2026-10-18-c-…` §3 names, so a re-pin that
//! changed the file is visible as a digest mismatch rather than as a silently
//! different expectation.
//!
//! # Why these rows and not a round trip
//!
//! ⛔ **Every same-side test agrees with itself under the wrong convention.**
//! `plain`'s digest would match between two ends that both hashed in the wrong
//! order; `tls13`'s exporter would match between two ends that both used the
//! wrong Derive-Secret context. `AGENTS.md`: *"Same-side round-trip tests pass
//! with the wrong shape too (encoder + decoder agree); only a cross-impl
//! validator catches these."* These vectors are three independent
//! computations: Go `crypto/tls` 1.25.x, Haskell `tls` 2.4.3, and a
//! standard-library Python recomputation of X25519, ML-KEM-768, the RFC 8446
//! §7.1 key schedule and the §7.5 exporter.
//!
//! ⚠ **And the hazard is not hypothetical.** The vector carries a NEGATIVE
//! case: `Derive-Secret(exporter_master_secret, label, "")` with the empty
//! string where RFC 8446 §7.5 requires `Hash("")` yields a different 32 bytes,
//! and *"Haskell tls 2.4.3 without the fix computes this value"* — a shipped
//! stack got it wrong. `the_exporter_uses_hash_of_empty_not_the_empty_string`
//! drives both sides of that pair, which is the only way to show which
//! convention this seat is on.
//!
//! # What each row reaches
//!
//! | row | reaches | independent of us because |
//! |---|---|---|
//! | `plain_binding_values_match_the_published_vectors` | `entity_session::plain::binding_value` | the digests were computed by Python hashlib and a from-scratch FIPS 180-4 SHA-256 |
//! | `the_hybrid_group_reproduces_the_vector_s_key_shares` | **`tls13::kx`, the code this seat hand-wrote** | the shares came out of Go's and Haskell's TLS stacks |
//! | `the_exporter_uses_hash_of_empty_not_the_empty_string` | the RFC 8446 §7.5 convention | recomputed here from the vector's exporter secret, and checked against BOTH the published value and the published wrong one |
//!
//! ⚠ **What these rows do NOT establish: that our LIVE exporter output equals
//! the vector's.** rustls computes it inside the connection and exposes no
//! exporter secret, so §6's *"its live exporter output, equal to that
//! computation from its own exporter secret"* is not reachable from here. The
//! instrument for the live path is `entity-core-go`'s
//! `validate-peer -channel tls13`, where our session proof over our exporter is
//! verified by Go's own exporter — measured, not assumed. Stated so a reader
//! does not take the row below as covering it.

#![cfg(all(not(target_arch = "wasm32"), feature = "tls13"))]

use hkdf::Hkdf;
use rustls::crypto::ActiveKeyExchange;
use sha2::{Digest, Sha384};

const PLAIN_VECTORS: &str = include_str!("../../../test-vectors/v1/plain-binding-vectors.json");
const TLS13_VECTORS: &str = include_str!("../../../test-vectors/v1/tls13-exporter-vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    assert!(
        s.len().is_multiple_of(2),
        "a hex string has an even length: {s:?}"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn vectors(raw: &str) -> serde_json::Value {
    serde_json::from_str(raw).expect("the vendored vector file parses")
}

/// ⛔ **`plain`'s binding value, against values computed two ways by a seat
/// that is not this one** (§2/§3 of `ENTITY-CHANNEL-PLAIN.md`).
///
/// ⚠ **Both vectors matter and they fail differently.** `spec-known-answer` is
/// all-zero and all-one input, which a wrong *argument order* survives only if
/// the label is also wrong; `random-1` is two CSPRNG draws, where any wrong
/// label, order or missing update shows up. The pair is the gate.
#[test]
fn plain_binding_values_match_the_published_vectors() {
    let v = vectors(PLAIN_VECTORS);
    assert_eq!(
        v["prefix_utf8"].as_str().expect("prefix"),
        std::str::from_utf8(entity_session::plain::PLAIN_LABEL).expect("utf8"),
        "the label is the vector's, byte for byte"
    );
    assert_eq!(
        hex(entity_session::plain::PLAIN_LABEL),
        v["prefix_hex"].as_str().expect("prefix_hex")
    );

    let cases = v["vectors"].as_array().expect("vectors");
    assert_eq!(
        cases.len(),
        2,
        "the file carries two cases; both are driven"
    );
    for case in cases {
        let id = case["id"].as_str().expect("id");
        let ri: [u8; 32] = unhex(case["r_i_hex"].as_str().expect("r_i"))
            .try_into()
            .expect("32 bytes");
        let rr: [u8; 32] = unhex(case["r_r_hex"].as_str().expect("r_r"))
            .try_into()
            .expect("32 bytes");

        assert_eq!(
            hex(&entity_session::plain::binding_value(&ri, &rr)),
            case["binding_value_hex"].as_str().expect("expected"),
            "{id}: SHA-256(label ‖ r_i ‖ r_r)"
        );

        // ⚠ **The openings are part of the vector too**, and they are what a
        // peer actually puts on the wire — a correct digest reached from a
        // wrong opening is still an unreachable session.
        let mut opening = entity_session::plain::PLAIN_PREFIX.to_vec();
        opening.extend_from_slice(&ri);
        assert_eq!(
            hex(&opening),
            case["initiator_opening_hex"].as_str().expect("opening"),
            "{id}: \"ECP\" 0x01 ‖ r_i"
        );
        let mut answer = vec![entity_session::plain::PLAIN_ACCEPT];
        answer.extend_from_slice(&rr);
        assert_eq!(
            hex(&answer),
            case["responder_opening_hex"].as_str().expect("answer"),
            "{id}: 0x00 ‖ r_r"
        );
    }
}

/// ⭐ **The row that measures the code this seat hand-wrote.**
///
/// `X25519MLKEM768` is composed here from `ml-kem` + `x25519-dalek` because
/// rustls keeps its own copy only in the `aws-lc-rs` provider (see
/// `src/tls13/kx.rs`). That composition — the concatenation order, the
/// clamping, which half is encapsulated against which — is **ours**, and the
/// vector's fixed draws came out of Go's and Haskell's stacks. So this is the
/// cross-impl check for it, and `the_two_ends_derive_the_same_secret` in `kx`
/// is not: two ends of our own code agree under a swapped layout.
///
/// ⛔ **Three outputs are checked, and the shared secret is the one that
/// pins the ordering:** `ML-KEM ss ‖ X25519 ss`, 64 bytes, where swapping the
/// halves is a different value TLS would key the whole connection from.
#[test]
fn the_hybrid_group_reproduces_the_vector_s_key_shares() {
    let v = vectors(TLS13_VECTORS);
    assert_eq!(
        v["negotiated"]["group"].as_str().expect("group"),
        "X25519MLKEM768",
        "the vector is for this group"
    );

    // ── the client's half, from its two draws ───────────────────────────────
    let draws = &v["inputs"]["initiator_draws"];
    let seed: [u8; 64] = unhex(draws["mlkem768_seed"].as_str().expect("seed"))
        .try_into()
        .expect("64-byte d ‖ z");
    let c_scalar: [u8; 32] = unhex(draws["x25519_scalar"].as_str().expect("scalar"))
        .try_into()
        .expect("32 bytes");

    let client = entity_peer::tls13::kx_client_from_draws_for_vectors(seed, c_scalar);
    let client_share = client.pub_key().to_vec();
    assert_eq!(
        client_share.len(),
        1216,
        "ek(1184) ‖ X25519(32) — the ML-KEM half first"
    );

    // ── the server's half, from the client's share and its two draws ────────
    let rdraws = &v["inputs"]["responder_draws"];
    let s_scalar: [u8; 32] = unhex(rdraws["x25519_scalar"].as_str().expect("scalar"))
        .try_into()
        .expect("32 bytes");
    let encaps_m: [u8; 32] = unhex(rdraws["mlkem768_encaps_m"].as_str().expect("m"))
        .try_into()
        .expect("32 bytes");

    let (server_share, server_secret) =
        entity_peer::tls13::kx_server_from_draws_for_vectors(&client_share, s_scalar, encaps_m)
            .expect("the client share is well-formed");

    let want_ct = v["server_key_share"]["mlkem768_ciphertext_hex"]
        .as_str()
        .expect("ct");
    let want_x = v["server_key_share"]["x25519_hex"].as_str().expect("x");
    assert_eq!(
        hex(&server_share[..1088]),
        want_ct,
        "the ML-KEM-768 ciphertext our Encaps produced, against two TLS stacks'"
    );
    assert_eq!(
        hex(&server_share[1088..]),
        want_x,
        "the responder's X25519 public key"
    );

    // ⛔ **The ordering, which no same-side test can see.**
    let want_secret = v["shared_secret_hex"].as_str().expect("secret");
    assert_eq!(
        hex(&server_secret),
        want_secret,
        "{}",
        v["shared_secret_rule"].as_str().expect("rule")
    );

    // And the client reaches the same 64 bytes by decapsulating — the other
    // direction of the same arithmetic.
    let client_secret = Box::new(client)
        .complete(&server_share)
        .expect("the server share completes the exchange");
    assert_eq!(
        hex(client_secret.secret_bytes()),
        want_secret,
        "the initiator's Decaps-side secret is the same value"
    );
}

/// ⛔ **RFC 8446 §7.5's exporter uses `Hash("")` as its Derive-Secret context,
/// NOT the empty string** — and the vector publishes both answers, so the row
/// can prove which one this seat computes.
///
/// ⭐ **This is why `src/tls13/mod.rs` passes `Some(&[])` and not `None`.**
/// §4 of `ENTITY-CHANNEL-TLS13.md` pins the convention *"including the
/// `Hash("")` context of its Derive-Secret step"*, and the vector records a
/// real stack — Haskell `tls` 2.4.3 — shipping the other one: *"the initiator
/// refuses that responder's first frame."* An implementation cannot tell the
/// two apart by talking to itself.
///
/// ⚠ **Recomputed here from the vector's `EXPORTER_SECRET`**, not read out of
/// rustls — see the module header on what that does and does not establish.
#[test]
fn the_exporter_uses_hash_of_empty_not_the_empty_string() {
    let v = vectors(TLS13_VECTORS);
    assert_eq!(
        v["negotiated"]["cipher_suite"].as_str().expect("suite"),
        "TLS_AES_256_GCM_SHA384",
        "so the key schedule's hash is SHA-384 and Hash.length is 48"
    );
    assert_eq!(
        v["exporter"]["label"].as_str().expect("label"),
        std::str::from_utf8(entity_peer::tls13::TLS13_EXPORTER_LABEL).expect("utf8"),
        "the label we ask rustls for is the vector's"
    );
    assert_eq!(v["exporter"]["length"].as_u64(), Some(32));
    assert_eq!(
        v["exporter"]["context_hex"].as_str(),
        Some(""),
        "an EMPTY context — which is the whole question below"
    );

    let secret = unhex(
        v["key_log"]["responder"]["EXPORTER_SECRET"]
            .as_str()
            .expect("exporter_master_secret"),
    );

    // RFC 8446 §7.5:
    //   TLS-Exporter(label, context, len) =
    //     HKDF-Expand-Label(Derive-Secret(Secret, label, ""),
    //                       "exporter", Hash(context), len)
    // and Derive-Secret(S, L, "") = HKDF-Expand-Label(S, L, Hash(""), 48).
    let hash_empty = Sha384::digest([]);
    let right = expand_label(
        &expand_label(
            &secret,
            entity_peer::tls13::TLS13_EXPORTER_LABEL,
            &hash_empty,
            48,
        ),
        b"exporter",
        &hash_empty,
        32,
    );
    assert_eq!(
        hex(&right),
        v["exporter"]["value_hex"].as_str().expect("value"),
        "the binding value, as both published stacks computed it"
    );
    // Both stacks, separately, to make the agreement explicit rather than implied.
    for who in ["initiator", "responder"] {
        assert_eq!(
            hex(&right),
            v["exporter"]["computed_by"][who].as_str().expect(who),
            "{who}'s stack computed the same value"
        );
    }

    // ⛔ **And the published WRONG answer, which must differ.** Derive-Secret
    // with the empty string instead of `Hash("")`.
    let negative = &v["negative"][0];
    assert_eq!(
        negative["id"].as_str(),
        Some("exporter-empty-derive-secret-context"),
        "the vector's negative case is the one this row is paired with"
    );
    let wrong = expand_label(
        &expand_label(&secret, entity_peer::tls13::TLS13_EXPORTER_LABEL, &[], 48),
        b"exporter",
        &hash_empty,
        32,
    );
    assert_eq!(
        hex(&wrong),
        negative["value_hex"].as_str().expect("negative value"),
        "we reproduce the published wrong answer too — which is what shows the \
         two conventions are distinguishable and that the row above picked one"
    );
    assert_ne!(
        hex(&right),
        hex(&wrong),
        "the two conventions differ, so getting it wrong is a refused proof \
         rather than a harmless variation"
    );
}

/// RFC 8446 §7.1 `HKDF-Expand-Label`.
///
/// `HkdfLabel = uint16(length) ‖ opaque label<7..255> ‖ opaque context<0..255>`
/// with the label prefixed `"tls13 "`.
fn expand_label(secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
    let mut full = b"tls13 ".to_vec();
    full.extend_from_slice(label);

    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; len];
    Hkdf::<Sha384>::from_prk(secret)
        .expect("a 48-byte PRK")
        .expand(&info, &mut out)
        .expect("HKDF-Expand");
    out
}

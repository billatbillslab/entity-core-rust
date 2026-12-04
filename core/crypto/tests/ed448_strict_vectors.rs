//! post-`0.8.3.30` C DRAFT 9 item 7 — Ed448 verification is **exactly** strict.
//!
//! keystone's rule-derived corpus (`ed448-strict`, consumed at
//! `test-vectors/ed448-strict/`, copied verbatim from keystone's
//! `protocol-generator/shared/test-vectors/ed448-strict/ed448-strict-vectors.json`,
//! sha256 `263285caedab31fddd0d774a02e7fd7d47c530f15fb3988b6658dafee6456a8c`):
//! one vector per refusal in the exact set, plus controls. Accepting a
//! `refuse` vector is too lenient and refusing an `accept` vector is too
//! strict; both split two peers on the same bytes.
//!
//! The four worth knowing: `mixed_order_A_order4_k_multiple_of_4` and
//! `mixed_order_A_order2_k_even` are **accepts** a subgroup check refuses
//! (`ed448-goldilocks`'s own `VerifyingKey::from_bytes` does);
//! `mixed_order_A_cofactored_only` and `mixed_order_R` are **refusals** only
//! the cofactorless equation sees (RFC 8032's cofactored check accepts them).

use entity_crypto::{verify_for_key_type, Ed448Keypair, KeyType};

const CORPUS: &str = include_str!("../../../test-vectors/ed448-strict/ed448-strict-vectors.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `(name, verdict through the dispatch, verdict through the static verifier)`
/// for every vector, and its expected verdict.
fn verdicts() -> Vec<(String, bool, bool, bool)> {
    let doc: serde_json::Value = serde_json::from_str(CORPUS).expect("corpus parses");
    let vectors = doc["vectors"].as_array().expect("vectors");
    assert_eq!(
        vectors.len(),
        25,
        "the corpus this row was written over has 25 vectors"
    );
    vectors
        .iter()
        .map(|v| {
            let name = v["name"].as_str().unwrap().to_string();
            let pk = unhex(v["public_key"].as_str().unwrap());
            let msg = unhex(v["message"].as_str().unwrap());
            let sig = unhex(v["signature"].as_str().unwrap());
            let want_accept = match v["expect"].as_str().unwrap() {
                "accept" => true,
                "refuse" => false,
                other => panic!("{name}: unknown expect {other:?}"),
            };
            // The dispatch every protocol signature goes through, and the
            // static verifier it reaches — both must answer.
            let via_dispatch = verify_for_key_type(KeyType::Ed448, &pk, &msg, &sig).is_ok();
            let pk57: [u8; 57] = pk.as_slice().try_into().unwrap();
            let direct = Ed448Keypair::verify(&pk57, &msg, &sig).is_ok();
            (name, want_accept, via_dispatch, direct)
        })
        .collect()
}

#[test]
fn every_keystone_ed448_strict_vector_gets_its_verdict_through_the_one_verifier() {
    let rows = verdicts();
    let wrong: Vec<String> = rows
        .iter()
        .filter(|(_, want, d, s)| d != want || s != want)
        .map(|(name, want, d, s)| {
            format!(
                "{name}: want {}, dispatch {d}, direct {s}",
                if *want { "accept" } else { "refuse" }
            )
        })
        .collect();
    assert!(wrong.is_empty(), "strict-set disagreements: {wrong:#?}");
    // The four rows that tell the exact reading apart from a library's —
    // named, so a corpus rename cannot drop them silently.
    for (name, want) in [
        ("mixed_order_A_order4_k_multiple_of_4", true),
        ("mixed_order_A_order2_k_even", true),
        ("mixed_order_A_cofactored_only", false),
        ("mixed_order_R", false),
    ] {
        let row = rows
            .iter()
            .find(|(n, ..)| n == name)
            .unwrap_or_else(|| panic!("corpus lost {name}"));
        assert_eq!(row.1, want, "{name}: corpus verdict moved");
    }
}

#[test]
fn a_genuine_ed448_signature_still_verifies_and_a_tampered_one_does_not() {
    let kp = Ed448Keypair::from_seed(&[9u8; 57]).unwrap();
    let pk = kp.public_key_bytes();
    let msg = b"ed448 exact";
    let sig = kp.sign(msg);
    assert!(Ed448Keypair::verify(&pk, msg, &sig).is_ok());
    let mut bad = sig;
    bad[60] ^= 1;
    assert!(Ed448Keypair::verify(&pk, msg, &bad).is_err());
    assert!(Ed448Keypair::verify(&pk, b"other", &sig).is_err());
    assert!(Ed448Keypair::verify(&pk, msg, &sig[..113]).is_err());
}

//! post-`0.8.3.30` C §2 item 7 — Ed25519 verification is **exactly** strict.
//!
//! keystone's rule-derived corpus (`ed25519-strict`, consumed at
//! `test-vectors/ed25519-strict/`): one vector per refusal in the exact set,
//! plus controls. Accepting a `refuse` vector is too lenient and refusing an
//! `accept` vector is too strict; both split two peers on the same bytes. The
//! two worth knowing are `identity_A_and_R_S0` (two libraries disagree) and
//! `mixed_order_A_k_multiple_of_8`, an **accept** a subgroup check refuses.

use entity_crypto::{verify_for_key_type, KeyType, Keypair};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn every_keystone_strict_vector_gets_its_verdict_through_the_one_verifier() {
    let raw = include_str!("../../../test-vectors/ed25519-strict/ed25519-strict-vectors.json");
    let doc: serde_json::Value = serde_json::from_str(raw).expect("corpus parses");
    let vectors = doc["vectors"].as_array().expect("vectors");
    assert_eq!(
        vectors.len(),
        11,
        "the corpus this row was written over has 11 vectors"
    );
    let mut wrong = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let pk = unhex(v["public_key"].as_str().unwrap());
        let msg = unhex(v["message"].as_str().unwrap());
        let sig = unhex(v["signature"].as_str().unwrap());
        let want_accept = v["expect"].as_str().unwrap() == "accept";
        // The dispatch every protocol signature goes through, and the static
        // verifier it reaches — both must answer.
        let via_dispatch = verify_for_key_type(KeyType::Ed25519, &pk, &msg, &sig).is_ok();
        let pk32: [u8; 32] = pk.as_slice().try_into().unwrap();
        let direct = Keypair::verify(&pk32, &msg, &sig).is_ok();
        if via_dispatch != want_accept || direct != want_accept {
            wrong.push(format!(
                "{name}: want {}, dispatch {via_dispatch}, direct {direct}",
                if want_accept { "accept" } else { "refuse" }
            ));
        }
    }
    assert!(wrong.is_empty(), "strict-set disagreements: {wrong:#?}");
}

#[test]
fn a_y_below_p_that_decodes_to_no_point_is_refused_as_r() {
    // C DRAFT 7 item 7: an encoding that decodes to no point is refused.
    // Replace a genuine signature's R with the first small y below p that
    // names no curve point.
    let kp = Keypair::from_seed([7u8; 32]);
    let msg = b"no point";
    let mut r = [0u8; 32];
    let y = (2u8..=255)
        .find(|y| {
            r[0] = *y;
            curve25519_dalek::edwards::CompressedEdwardsY(r)
                .decompress()
                .is_none()
        })
        .expect("some small y names no point");
    r[0] = y;
    let mut sig = kp.sign(msg);
    sig[..32].copy_from_slice(&r);
    assert!(Keypair::verify(&kp.public_key_bytes(), msg, &sig).is_err());
    // Control: the untouched signature verifies.
    assert!(Keypair::verify(&kp.public_key_bytes(), msg, &kp.sign(msg)).is_ok());
}

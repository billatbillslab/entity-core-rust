//! ⛔ **Both legs of `hello` are authored under the ECFv1-SHA-256 floor
//! (`0x00`), whatever this peer's home format is** `[MUST]` (§4.7, 0.8.3.14):
//! *"there is no active format yet, so the value every party must read first is
//! pinned, as §4.5a item 1a pins the identity entity."* §4.7 step 4 makes a
//! `hello` authored under a supported non-floor format `400 invalid_request`.
//!
//! ⚠ **This file exists because the receive half was implemented and tested
//! while the AUTHORING half held only by coincidence.** `HelloData::to_entity`
//! called `Entity::new`, which reads the **process home** format, so a peer
//! started on a SHA-384 home authored its `hello` at `0x01` and was refused at
//! step 4 by every conformant responder — including another rust peer. Measured
//! here before the fix: `0x01`.
//!
//! ⛔ **Nothing in this tree could have seen it, and the reason generalises to
//! every home-format rule.** Every test and every `make` lane runs on the
//! default SHA-256 home, where the home format *is* the floor and the two
//! spellings agree — so encoder, decoder and every vector agreed with each
//! other. The only instrument that can see it is a run with the home format
//! moved, which is why this file sets it explicitly rather than trusting the
//! default.
//!
//! ⚠ **And the cohort was blind on both sides at once.** `entity-core-go` had
//! the identical defect, found it only by running `HASH_TYPE=sha384
//! validate-complete.sh` (which it had not run since `0.8.3.14`), and reported
//! that **go's gate could not measure anyone's SHA-384 handshake until go fixed
//! its own** — its custom `hello` probes were being refused at the floor check
//! before reaching the step they test. A green cross-impl run over that window
//! proved nothing about this surface for any seat.

use entity_protocol::HelloData;

fn hello(hash_formats: Vec<String>) -> HelloData {
    HelloData {
        skew_ms: None,
        peer_id: "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf".into(),
        nonce: vec![7u8; 32],
        protocols: vec!["7.9".into()],
        hash_formats,
        key_types: vec!["ed25519".into()],
        timestamp: 1_700_000_000_000,
    }
}

/// ⭐ **The gate: the home format is varied and the hello's format is not.**
///
/// ⚠ **`set_default_hash_format` is process-global**, so these cases run in one
/// test rather than as separate `#[test]`s — cargo runs tests in threads of one
/// process, and two tests racing on that atomic would flake. The home is
/// restored at the end so this file cannot perturb another test binary's
/// expectations if the harness ever shares a process.
#[test]
fn a_hello_is_floor_authored_whatever_the_home_format_is() {
    let original = entity_hash::default_hash_format();

    for home in [0x00u8, 0x01u8] {
        entity_hash::set_default_hash_format(home);

        // Sanity: the home really did move, or the loop proves nothing.
        assert_eq!(
            entity_hash::default_hash_format(),
            home,
            "the process home format must be settable, or this test is vacuous"
        );

        let entity = hello(vec!["sha384".into(), "sha256".into()])
            .to_entity()
            .expect("hello entity");
        let format = entity.content_hash.to_bytes()[0];
        assert_eq!(
            format, 0x00,
            "home {home:#04x}: §4.7 / 0.8.3.14 — both legs of `hello` are authored under \
             the floor. Got {format:#04x}. `Entity::new` reads the HOME format; this must \
             use `new_with_format(.., HASH_ALGORITHM_SHA256)`"
        );

        // And it holds regardless of what the hello ADVERTISES: the floor is a
        // property of the authoring, not of the preference list. Without this
        // arm a fix keyed off `hash_formats[0]` would pass.
        let entity = hello(vec!["sha384".into()])
            .to_entity()
            .expect("hello entity");
        assert_eq!(
            entity.content_hash.to_bytes()[0],
            0x00,
            "home {home:#04x}: a hello advertising ONLY sha384 is still floor-authored — \
             the floor is a property of the authoring, not of the advertisement"
        );
    }

    entity_hash::set_default_hash_format(original);
}

/// The control for the other half of the rule, so this file pins both
/// directions: a `hello` re-authored at a supported non-floor format is what
/// §4.7 step 4 refuses. The refusal itself is driven in
/// `connect.rs`'s own suite (`hello_refusals_follow_the_4_7_order`); this row
/// only asserts that such an entity is *constructible*, because if it were not,
/// that refusal arm would be unreachable and would read as passing.
#[test]
fn a_non_floor_hello_is_constructible_so_the_refusal_arm_is_reachable() {
    let built = hello(vec!["sha256".into()]).to_entity().expect("hello");
    let non_floor =
        entity_entity::Entity::new_with_format(&built.entity_type, built.data.clone(), 0x01)
            .expect("a non-floor hello must be constructible for the refusal arm to be driven");
    assert_eq!(non_floor.content_hash.to_bytes()[0], 0x01);
    assert_ne!(
        non_floor.content_hash, built.content_hash,
        "the two formats give different hashes, which is what step 4 dispatches on"
    );
}

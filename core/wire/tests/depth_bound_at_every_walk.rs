//! ⛔ **§4.10(d)'s depth bound at EVERY walk** (P-7, `0.8.3.24`) — and the
//! second walker was unbounded, which was a live remote pre-authentication
//! **process abort**.
//!
//! ⚠ **Measured, not inferred.** 50 000 levels of nested array heads in a
//! 50 007-byte frame — one byte per level, so the attacker pays nothing — took
//! the test binary down with `signal: 6, SIGABRT`, *"has overflowed its
//! stack"*.
//!
//! ⛔ **The shape of the miss is the finding.** `require_canonical_ecf` already
//! bounded *its own* walk at 128 and refused the frame correctly — which is
//! exactly why the sibling looked covered. But `decode_envelope_root`
//! **deliberately does not run** the canonical walk: it is called on a frame
//! that has *just been refused*, to recover the `request_id` for §4.11's coded
//! refusal. It reaches `cbor_item_end`, which was unbounded. So the
//! pre-authentication path that **emits the refusal** was the one that killed
//! the process — refusing the frame correctly, then dying while addressing the
//! refusal. Two walkers, one bound, and the unbounded one sat downstream of the
//! bounded one's error path.
//!
//! Same class as the remote DoS `entity-core-py` reported on a null-byte path
//! (`ROUTING-2026-10-01-b`): cheap to send, fatal to receive, reachable before
//! any handshake. P-7 says *"the depth bound at **every** walk"*; this file is
//! what the word *every* is for.

/// `{root: [[[… ]]]}` nested `depth` deep — one byte per level.
fn nested_envelope(depth: usize) -> Vec<u8> {
    let mut inner = vec![0x80u8]; // empty array
    for _ in 0..depth {
        let mut next = vec![0x81u8]; // array(1)
        next.extend_from_slice(&inner);
        inner = next;
    }
    let mut frame = vec![0xA1u8];
    entity_ecf::encode_cbor_text(&mut frame, "root");
    frame.extend_from_slice(&inner);
    frame
}

/// ⭐ **The gate.** Both walkers refuse deep nesting with an ERROR rather than
/// by dying. A regression here does not fail this test — it **aborts the test
/// binary**, which is itself unmistakable.
#[test]
fn both_walkers_refuse_deep_nesting_instead_of_overflowing() {
    for depth in [200usize, 5_000, 50_000] {
        let frame = nested_envelope(depth);

        // The bounded walker, which was always right.
        assert!(
            entity_wire::require_canonical_ecf(&frame).is_err(),
            "depth {depth}: the admission walk refuses past the §4.10(d) bound"
        );

        // ⛔ The one that aborted the process. `decode_envelope_root` skips the
        // canonical walk by design, so this is the live path.
        assert!(
            entity_wire::decode_envelope_root(&frame).is_err(),
            "depth {depth}: `decode_envelope_root` MUST refuse past the depth bound. \
             It does not run the canonical walk — it is called on an already-refused \
             frame to recover `request_id` — so an unbounded `cbor_item_end` here is a \
             remote pre-auth process abort, not merely a missing check"
        );

        // And `decode_envelope` itself, the ordinary ingress.
        assert!(
            entity_wire::decode_envelope(&frame).is_err(),
            "depth {depth}: the ordinary ingress refuses it too"
        );
    }
}

/// ⚠ **The no-false-positive control, and it is the half that keeps the bound
/// honest.** A legitimately nested frame must still decode: the deepest shape
/// the protocol defines is envelope → `included` → entity → `data` → a
/// handler's own nesting, which is single digits. A bound set too low refuses
/// real traffic and the first symptom is a cohort outage, not a test failure.
///
/// ⚠ **The fixture is a REAL envelope, not the bare-array one above.**
/// `nested_envelope` puts an array where `root` must be an entity map, so
/// `decode_envelope_root` refuses it on shape at every depth — including zero.
/// Written the lazy way first, this row failed at `depth 0` and would have read
/// as the bound being too tight. A negative-path fixture is not automatically a
/// positive-path one.
#[test]
fn ordinary_nesting_still_decodes() {
    for depth in [0usize, 1, 5, 20] {
        // The nesting goes inside the entity's `data`, which is where a
        // handler's own payload actually sits.
        let mut data = vec![0x80u8];
        for _ in 0..depth {
            let mut next = vec![0x81u8];
            next.extend_from_slice(&data);
            data = next;
        }
        let entity = entity_entity::Entity::new("test/nested", data).expect("entity");
        let frame = entity_wire::encode_envelope(&entity_entity::Envelope::new(entity));

        entity_wire::require_canonical_ecf(&frame).unwrap_or_else(|e| {
            panic!("depth {depth} is ordinary traffic and MUST be admissible — got {e:?}")
        });
        assert!(
            entity_wire::decode_envelope_root(&frame).is_ok(),
            "depth {depth}: ordinary nesting MUST still be readable"
        );
        assert!(
            entity_wire::decode_envelope(&frame).is_ok(),
            "depth {depth}: and through the ordinary ingress too"
        );
    }
}

/// §4.10(d)'s depth: array, map and tag heads, the outermost being 1.
fn container_depth(v: &ciborium::Value) -> usize {
    match v {
        ciborium::Value::Array(a) => 1 + a.iter().map(container_depth).max().unwrap_or(0),
        ciborium::Value::Map(m) => {
            1 + m
                .iter()
                .map(|(k, v)| container_depth(k).max(container_depth(v)))
                .max()
                .unwrap_or(0)
        }
        ciborium::Value::Tag(_, inner) => 1 + container_depth(inner),
        _ => 0,
    }
}

/// ⛔ **The bound is 64, counted as §4.10(d) counts, at both walkers**
/// (`-41-B` G1-d, 2026-11-30). It was 128 and declared nowhere, so go's row
/// sent a 65-deep `authenticate` and we answered it as ordinary traffic. A
/// real envelope is swept across the boundary: every frame whose §4.10(d)
/// depth is ≤ 64 decodes, every one past it is refused by both walkers and is
/// [`entity_wire::is_nesting_bound_error`] — and the sweep must actually reach
/// 64 and 65, or it measured nothing.
#[test]
fn the_bound_is_sixty_four_counted_as_section_4_10_d_counts() {
    let (mut saw_64, mut saw_65) = (false, false);
    for nest in 50usize..75 {
        let mut data = vec![0x80u8];
        for _ in 0..nest {
            let mut next = vec![0x81u8];
            next.extend_from_slice(&data);
            data = next;
        }
        let entity = entity_entity::Entity::new("test/nested", data).expect("entity");
        let frame = entity_wire::encode_envelope(&entity_entity::Envelope::new(entity));
        let v: ciborium::Value = ciborium::from_reader(frame.as_slice()).unwrap();
        let depth = container_depth(&v);
        saw_64 |= depth == 64;
        saw_65 |= depth == 65;
        let canonical = entity_wire::require_canonical_ecf(&frame);
        let decoded = entity_wire::decode_envelope(&frame);
        if depth <= 64 {
            assert!(
                canonical.is_ok(),
                "depth {depth}: within the bound, admissible"
            );
            assert!(decoded.is_ok(), "depth {depth}: within the bound, decodes");
        } else {
            let e = canonical.expect_err("past the bound: the canonical walk refuses");
            assert!(
                entity_wire::is_nesting_bound_error(&e),
                "depth {depth}: the refusal is recognisably §4.10(d)'s: {e:?}"
            );
            let e = decoded.expect_err("past the bound: decode refuses");
            assert!(
                entity_wire::is_nesting_bound_error(&e),
                "depth {depth}: {e:?}"
            );
        }
    }
    assert!(saw_64 && saw_65, "the sweep crossed the boundary");
}

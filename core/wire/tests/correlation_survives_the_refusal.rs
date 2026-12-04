//! ⛔ **§4.11's correlation field must survive the very inputs it is recovered
//! from.** A pre-admission refusal MAY go out uncorrelated only *"where the id
//! is unavailable"* — and a recovery path that shares the decoder's failure
//! modes makes the id unavailable exactly when it is needed, turning a coded
//! refusal into something the caller cannot tell from a dropped frame.
//!
//! ⚠ **This was live and it was measured from outside.** `entity-core-go` saw a
//! 20-second timeout against our peer with `0xE0` in a merge leaf
//! (`merge_p6_unassigned_simple_refused`). The cause was not a missing refusal:
//! the coded frame was emitted and carried an **empty** `request_id`, because
//! the id was recovered with `ciborium::from_reader::<Value>` over the whole
//! root `data`, and an unassigned simple value anywhere in that tree is a
//! ciborium error. The caller's correlation map never matched, so it blocked to
//! its own §6.11(c) deadline.
//!
//! The discriminating pair is the point: `undefined` (`0xF7`) **did** recover
//! its id — ciborium decodes it — and `0xE0` did not. One input defeated the
//! recovery and its sibling did not, which is why a single-input test would
//! have passed.

use entity_wire::cbor_map_get_text;

/// Build `{params: {type, data: <leaf>}, request_id: "rid-1"}` — the root
/// EXECUTE `data` shape, with the hostile value nested inside `params.data`
/// where a merge leaf actually carries it.
fn root_data_with_leaf(leaf: &[u8]) -> Vec<u8> {
    let params = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("type"),
            entity_ecf::text("test/params"),
        )])),
        "data",
        leaf,
    )
    .expect("splice data");
    entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("request_id"),
            entity_ecf::text("rid-1"),
        )])),
        "params",
        &params,
    )
    .expect("splice params")
}

/// ⭐ **Every value that is refused at admission still yields its
/// `request_id`.** If a row here regresses, the refusal for that input goes out
/// uncorrelated and the caller hangs — a conformance defect that presents as a
/// timeout and reads like a network fault.
#[test]
fn the_request_id_is_recoverable_from_every_refusable_frame() {
    let hostile: &[(&str, &[u8])] = &[
        // The input go measured. ciborium CANNOT decode this one.
        ("unassigned simple E0", &[0xA1, 0x61, b'v', 0xE0]),
        ("unassigned simple F3", &[0xA1, 0x61, b'v', 0xF3]),
        (
            "two-byte unassigned simple 32",
            &[0xA1, 0x61, b'v', 0xF8, 0x20],
        ),
        // Its sibling, which ciborium DOES decode — the pair is the control.
        ("undefined", &[0xA1, 0x61, b'v', 0xF7]),
        ("non-minimal integer", &[0xA1, 0x61, b'v', 0x18, 0x01]),
        ("invalid utf-8", &[0xA1, 0x61, b'v', 0x61, 0xFF]),
        ("float16", &[0xA1, 0x61, b'v', 0xF9, 0x3C, 0x00]),
        ("nested map", &[0xA1, 0x61, b'v', 0xA1, 0x61, b'w', 0x01]),
        ("array", &[0xA1, 0x61, b'v', 0x83, 0x01, 0x02, 0x03]),
        ("empty map", &[0xA0]),
    ];

    for (label, leaf) in hostile {
        let root = root_data_with_leaf(leaf);
        assert_eq!(
            cbor_map_get_text(&root, "request_id").as_deref(),
            Some("rid-1"),
            "{label}: the `request_id` MUST be recoverable from a frame carrying this \
             value — a refusal it cannot correlate is invisible to the caller (§4.11)"
        );
    }
}

/// ⚠ **The regression guard on the OLD recovery.** It is asserted rather than
/// described, so *"ciborium would have managed this one too"* cannot be assumed
/// of the next input somebody adds above: `0xE0` genuinely defeats it, which is
/// what made the structural reader necessary rather than tidier.
#[test]
fn the_decoder_based_recovery_really_does_fail_on_that_input() {
    let root = root_data_with_leaf(&[0xA1, 0x61, b'v', 0xE0]);
    let decoded: Result<ciborium::Value, _> = ciborium::de::from_reader(root.as_slice());
    assert!(
        decoded.is_err(),
        "the premise of `cbor_map_get_text`: a full ciborium decode of this frame FAILS, \
         so the predecessor recovered an empty id and the refusal went out uncorrelated. \
         If this now succeeds, ciborium changed and the structural reader is belt-and-\
         braces rather than load-bearing — which is worth knowing, not worth deleting."
    );
    // And the structural reader is unaffected by that failure.
    assert_eq!(
        cbor_map_get_text(&root, "request_id").as_deref(),
        Some("rid-1")
    );
}

/// `None` means *absent or not text*, never *"I could not read the frame."*
#[test]
fn a_missing_or_non_text_request_id_is_none_not_a_misread() {
    // Absent.
    let no_id = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("params"),
        entity_ecf::Value::Null,
    )]));
    assert_eq!(cbor_map_get_text(&no_id, "request_id"), None);

    // Present but an integer.
    let wrong_type = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("request_id"),
        entity_ecf::integer(7),
    )]));
    assert_eq!(cbor_map_get_text(&wrong_type, "request_id"), None);

    // Not a map at all.
    assert_eq!(cbor_map_get_text(&[0x01], "request_id"), None);
}

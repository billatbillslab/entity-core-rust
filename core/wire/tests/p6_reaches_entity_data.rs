//! ⛔ go's `-a` §3 item 6, checked at our seat rather than assumed: *"a check
//! in your decoder does not reach entity `data`. At the receive boundary an
//! entity's `data` is a raw message the decoder never walks, so a merge leaf
//! with invalid UTF-8, or with an unassigned simple value, was admitted (200)."*
//!
//! That was go's defect. The claim this file settles is whether it is ours:
//! `require_canonical_ecf` documents itself as *"one total pass over the raw
//! frame"*, and a total pass reaches `data` only if `data` is spliced INLINE
//! rather than wrapped in a byte string. If it were a bstr, the walk would see
//! an opaque payload and every P-6 value nested in an entity would stay
//! admissible — a hole the sweep in `canonical.rs` could not show, because
//! those rows place the value at the frame's top level or one map deep.

use entity_wire::{decode_envelope, require_canonical_ecf, WireError};

/// Build an envelope frame whose ROOT entity's `data` is `leaf_data` verbatim,
/// by splicing — the shape every real producer uses
/// (`follow::bootstrap_merge_params`, `reconcile::build_tree_merge_params`,
/// the continuation's `result_field` injection).
fn envelope_with_root_data(leaf_data: &[u8]) -> Vec<u8> {
    let entity = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("type"),
            entity_ecf::text("test/leaf"),
        )])),
        "data",
        leaf_data,
    )
    .expect("splice data");
    entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("type"),
            entity_ecf::text("test/env"),
        )])),
        "root",
        &entity,
    )
    .expect("splice root")
}

/// ⭐ **The walk reaches entity `data`, and these rows are what says so.**
/// Every P-6 value, nested two levels inside an entity's `data`, is refused at
/// admission — so the §4.11 response obligation is discharged by the
/// pre-admission path, which always answers, rather than by a handler that may
/// not.
#[test]
fn every_p6_value_is_refused_inside_an_entitys_data() {
    let cases: &[(&str, &[u8])] = &[
        ("undefined", &[0xA1, 0x61, b'v', 0xF7]),
        ("unassigned simple E0", &[0xA1, 0x61, b'v', 0xE0]),
        ("unassigned simple F3", &[0xA1, 0x61, b'v', 0xF3]),
        (
            "two-byte unassigned simple 32",
            &[0xA1, 0x61, b'v', 0xF8, 0x20],
        ),
        ("invalid utf-8", &[0xA1, 0x61, b'v', 0x61, 0xFF]),
        ("non-minimal integer", &[0xA1, 0x61, b'v', 0x18, 0x01]),
        (
            "indefinite-length text",
            &[0xA1, 0x61, b'v', 0x7F, 0x61, b'x', 0xFF],
        ),
        ("a tag", &[0xA1, 0x61, b'v', 0xC0, 0xA0]),
    ];

    for (label, leaf) in cases {
        let frame = envelope_with_root_data(leaf);
        let got = require_canonical_ecf(&frame);
        assert!(
            matches!(
                got,
                Err(WireError::NonCanonicalEcf { .. }) | Err(WireError::CborTag { .. })
            ),
            "{label} nested in an entity's `data` MUST be refused `non_canonical_ecf` — \
             the frame walk has to reach `data`, or every P-6 value is admissible inside \
             an entity and only the top-level rows in `canonical.rs` would notice. \
             Got {got:?}"
        );

        // And the refusal is reached through the real ingress function, not only
        // through the walker in isolation — `decode_envelope` is what every
        // transport calls.
        assert!(
            decode_envelope(&frame).is_err(),
            "{label}: `decode_envelope` is the installed gate and MUST refuse it too"
        );
    }
}

/// The control. The same splice with admissible `data` is admitted, so the rows
/// above are measuring the VALUE and not the envelope shape they are carried in.
#[test]
fn the_same_shape_with_admissible_data_is_admitted() {
    let frame = envelope_with_root_data(&[0xA1, 0x61, b'v', 0x01]);
    require_canonical_ecf(&frame)
        .expect("an envelope whose entity data is canonical MUST be admissible");
}

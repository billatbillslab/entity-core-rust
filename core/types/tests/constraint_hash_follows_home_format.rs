//! A built-in descriptor's inline constraint is hashed under the HOME format
//! (V7 §1.2), as the descriptor around it is.
//!
//! **What it caught.** `ConstraintRef::content_hash` was `Hash::compute`, the
//! SHA-256 floor constructor, while `ConstraintRef::to_entity` and the
//! descriptor itself followed `default_hash_format()`. On a SHA-384 peer every
//! constrained built-in published a 49-byte descriptor hash over a 33-byte
//! constraint hash, so its descriptor hashed differently from go's. Seen only
//! by go's `type_system` `*_match` rows, and only at SHA-384, as five WARNs
//! (go G-22c-2): `compatibility-report`, `compatible-request`,
//! `converge-request`, `reconcile-request`, `violation`.
//!
//! **Its own test binary** because `set_default_hash_format` writes a
//! process-global atomic (see `entity-signaling`'s
//! `home_format_independence.rs`), and **one `#[test]`** so the two formats
//! cannot interleave.
//!
//! The row reads the hashes out of the **published descriptor bytes**, not off
//! `content_hash()`'s return value: what go compares is what we serve.

use entity_ecf::Value;
use entity_hash::{Hash, HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384};
use entity_types::core_types::all_core_types;

/// The five constrained built-ins go's SHA-384 run reported.
const CONSTRAINED: [&str; 5] = [
    "system/type/compatibility-report",
    "system/type/compatible-request",
    "system/type/converge-request",
    "system/type/reconcile-request",
    "system/type/violation",
];

/// Every inline constraint `{content_hash, data, type}` in a decoded value.
fn constraints<'a>(v: &'a Value, out: &mut Vec<&'a Vec<(Value, Value)>>) {
    match v {
        Value::Map(entries) => {
            for (k, val) in entries {
                if let (Value::Text(key), Value::Array(items)) = (k, val) {
                    if key == "constraints" {
                        for item in items {
                            if let Value::Map(c) = item {
                                out.push(c);
                            }
                        }
                    }
                }
                constraints(val, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| constraints(i, out)),
        _ => {}
    }
}

fn field<'a>(c: &'a [(Value, Value)], name: &str) -> &'a Value {
    &c.iter()
        .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
        .unwrap_or_else(|| panic!("an inline constraint has no `{name}`"))
        .1
}

/// For each constrained built-in under the current home format: the descriptor
/// hash and every inline constraint hash are `format`, and each constraint hash
/// recomputes over its own `{type, data}`. Returns the constraint hashes seen.
fn published_constraint_hashes(format: u8) -> Vec<Hash> {
    let defs = all_core_types();
    let mut seen = Vec::new();
    for name in CONSTRAINED {
        let def = defs
            .iter()
            .find(|d| d.name == name)
            .unwrap_or_else(|| panic!("{name} is not a built-in"));
        let entity = def.to_entity().expect("descriptor entity");
        assert_eq!(
            entity.content_hash.format_code(),
            format,
            "{name}'s descriptor"
        );

        let decoded: Value = ciborium::from_reader(entity.data.as_slice()).expect("ECF");
        let mut found = Vec::new();
        constraints(&decoded, &mut found);
        assert!(!found.is_empty(), "{name} publishes no inline constraint");

        for c in found {
            let Value::Bytes(raw) = field(c, "content_hash") else {
                panic!("{name}: a constraint's content_hash is not a bstr")
            };
            let Value::Text(ty) = field(c, "type") else {
                panic!("{name}: a constraint's type is not text")
            };
            let published = Hash::from_bytes(raw).expect("a system/hash");
            assert_eq!(
                published.format_code(),
                format,
                "{name}: inline {ty} is hashed off the home format"
            );
            let data = entity_ecf::to_ecf(field(c, "data"));
            assert_eq!(
                published,
                Hash::compute_format(ty, &data, format).unwrap(),
                "{name}: inline {ty}'s content_hash does not recompute"
            );
            seen.push(published);
        }
    }
    seen
}

#[test]
fn an_inline_constraint_is_hashed_under_the_home_format_as_its_descriptor_is() {
    entity_hash::set_default_hash_format(HASH_ALGORITHM_SHA256);
    let at_floor = published_constraint_hashes(HASH_ALGORITHM_SHA256);

    entity_hash::set_default_hash_format(HASH_ALGORITHM_SHA384);
    let at_384 = published_constraint_hashes(HASH_ALGORITHM_SHA384);

    // The flip moved every constraint, so neither half passed vacuously.
    assert_eq!(at_floor.len(), at_384.len());
    assert!(at_floor.iter().zip(&at_384).all(|(a, b)| a != b));
}

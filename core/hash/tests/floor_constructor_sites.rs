//! ⛔ **Every production `Hash::compute(` is a closed list, because it is the
//! SHA-256 FLOOR constructor and reads exactly like the home-format one.**
//!
//! **What earned it.** `ConstraintRef::content_hash` used `Hash::compute`, so a
//! SHA-384 peer published every constrained built-in descriptor (49-byte) over
//! constraint hashes at the floor (33-byte), and `to_entity` gave the same
//! constraint a second hash. Nothing in this tree saw it: every test runs at
//! the floor, where the two constructors agree. Go's `type_system` `*_match`
//! rows saw it at SHA-384 only, as five WARNs (go G-22c-2). The same sweep
//! found `storage-substitute-sources`' `entity_hash_matches` (a SHA-384 fetch
//! could never match) and the 202 ack's hand-built null entity.
//!
//! ⚠ **The floor is right where the spec pins a value** (`system/peer`,
//! §4.5a 1a; a derive-to-meet segment, SPECIFICATION-FORMAT §8.4.6), and those
//! sites say so beside the call. So the rule is not "never"; it is **every
//! site is named, with its reason**, and a new one fails this gate until
//! somebody writes down why the floor is right there.
//!
//! Scope: production code only. `#[cfg(test)] mod` blocks are stripped by
//! brace counting (not cut to EOF: `connection.rs` has live code between test
//! modules), comments are stripped, and `tests/`, `tests.rs` and the `testing`
//! feature's suite are test code. `core/hash` itself defines the constructor.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const NEEDLE: &str = "Hash::compute(";

/// `(file, count, why the floor is right here)`. **Closed**: a site added,
/// removed or moved fails the gate, which is how a fix gets its line deleted.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "bindings/ffi/src/hash.rs",
        1,
        "FFI's hash helper is the floor by its own API",
    ),
    (
        "bindings/godot/src/cbor_util.rs",
        1,
        "Godot's compute_hash is the floor by its own API",
    ),
    (
        "core/peer/src/bin/fetch-published-fixture.rs",
        2,
        "dev tool reading published fixtures, which are at the floor; not a peer path",
    ),
    (
        "core/peer/src/lib.rs",
        1,
        "the system/peer identity hash, §4.5a item 1a",
    ),
    (
        "extensions/compute/src/lib.rs",
        2,
        "CANDIDATE: a stand-in for an absent author / capability in subgraph metadata, \
         not an entity's address; owed a look",
    ),
    (
        "extensions/compute/src/memo.rs",
        2,
        "a local memo key, never compared across peers",
    ),
    (
        "extensions/encryption/src/lifecycle.rs",
        2,
        "Tier-A (V7-floor) handoff and revocation",
    ),
    (
        "extensions/encryption/src/wrapper.rs",
        1,
        "recipient_key at the floor, F-GO-1",
    ),
    (
        "extensions/revision/src/lib.rs",
        1,
        "prefix_hash, derive-to-meet (§8.4.6)",
    ),
    (
        "extensions/signaling/src/key.rs",
        1,
        "the rendezvous key, pinned by §2.2",
    ),
    (
        "tools/browser-probes/hash-at-boot/src/lib.rs",
        1,
        "a timing probe; the value is discarded",
    ),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == ".git") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `#[cfg(test)] mod … { … }` removed by brace counting; `#[cfg(test)]` on a
/// single item is left in. Unbalanced → stop stripping rather than go blind.
fn strip_test_modules(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(idx) = rest.find("#[cfg(test)]") {
        let (before, after) = rest.split_at(idx);
        let Some(brace) = after.find('{') else {
            out.push_str(rest);
            return out;
        };
        if !after[..brace].contains("mod ") {
            out.push_str(&rest[..idx + "#[cfg(test)]".len()]);
            rest = &rest[idx + "#[cfg(test)]".len()..];
            continue;
        }
        out.push_str(before);
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in after.char_indices().skip(brace) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        match end {
            Some(e) => rest = &after[e..],
            None => {
                out.push_str(after);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Production occurrences of the floor constructor in one file's source.
fn floor_sites(source: &str) -> usize {
    strip_test_modules(source)
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .map(|l| l.matches(NEEDLE).count())
        .sum()
}

fn is_test_code(rel: &str) -> bool {
    rel.contains("/tests/")
        || rel.ends_with("/tests.rs")
        || rel == "core/store/src/test_suite.rs"
        || rel.starts_with("core/hash/")
}

#[test]
fn every_production_floor_hash_is_named_with_its_reason() {
    let root = repo_root();
    let mut files = Vec::new();
    for top in ["core", "extensions", "bindings", "cmd", "tools"] {
        collect_rs(&root.join(top), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found {} files: it is looking in the wrong place",
        files.len()
    );

    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_code(&rel) {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let n = floor_sites(&source);
        if n > 0 {
            found.insert(rel, n);
        }
    }

    let allowed: BTreeMap<String, usize> = ALLOWED
        .iter()
        .map(|(f, n, _)| (f.to_string(), *n))
        .collect();
    assert_eq!(
        found, allowed,
        "\nThe production `Hash::compute(` sites moved. It is the SHA-256 FLOOR, not the home \
         format: content a peer authors is `Entity::new` / `compute_format(.., \
         default_hash_format())`, and a received hash is checked with `Hash::validate` under \
         its own format. If the floor is right at a new site, name it in ALLOWED with the \
         spec line that pins it."
    );
}

/// The detector sees a production site and ignores a test module and a
/// comment, so the closed list above is a measurement and not an absence.
#[test]
fn the_detector_counts_production_and_ignores_tests_and_comments() {
    let src = r#"
fn live() { let _ = Hash::compute("a", b""); }
// Hash::compute( in a comment
#[cfg(test)]
mod tests {
    fn t() { let _ = Hash::compute("b", b""); }
}
fn also_live() { let _ = entity_hash::Hash::compute("c", b""); }
"#;
    assert_eq!(floor_sites(src), 2);
}

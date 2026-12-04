//! ⛔ **A `system/capability/token` entity is built only by
//! `CapabilityToken::to_entity_with_format`** — which is where a child link is
//! held to its parent's format (R-23a-2 (a); §5.5's freeze). A production site
//! that built the entity from the token's bytes itself would bypass that rule
//! and read as clean to every row that drives the constructor.
//!
//! ⚠ A grep, so it reads production code only: each file up to its first
//! `#[cfg(test)]` (rows build mismatched chains on purpose).

use std::path::{Path, PathBuf};

const ROOTS: &[&str] = &["core", "extensions", "bindings", "cmd"];

/// The one file allowed to build the entity, and the one statement there.
const CONSTRUCTOR: (&str, usize) = ("core/capability/src/lib.rs", 1);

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
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "target" || name == "tests" {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Statements that build an `Entity` and name `TYPE_CAP_TOKEN` within the
/// call (`Entity::new(` / `new_with_format(`, across a `rustfmt` line break).
fn builds(source: &str) -> usize {
    let body = source.split("#[cfg(test)]").next().unwrap_or(source);
    let mut n = 0;
    for (i, _) in body.match_indices("TYPE_CAP_TOKEN") {
        // The source is full of `⛔`/`⚠`: a byte window must start on a char.
        let mut start = i.saturating_sub(120);
        while !body.is_char_boundary(start) {
            start -= 1;
        }
        let before = &body[start..i];
        let call = before
            .rfind("Entity::new(")
            .or(before.rfind("new_with_format("));
        if let Some(c) = call {
            if !before[c..].contains(';') {
                n += 1;
            }
        }
    }
    n
}

#[test]
fn a_capability_entity_is_built_only_by_its_constructor() {
    let root = repo_root();
    let mut files = Vec::new();
    for r in ROOTS {
        collect_rs(&root.join(r), &mut files);
    }
    let mut found = Vec::new();
    for f in files {
        let Ok(src) = std::fs::read_to_string(&f) else {
            continue;
        };
        let n = builds(&src);
        if n > 0 {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            found.push((rel, n));
        }
    }
    assert_eq!(
        found,
        vec![(CONSTRUCTOR.0.to_string(), CONSTRUCTOR.1)],
        "a capability entity is built outside `CapabilityToken::to_entity_with_format`: \
         that site bypasses the rule that a child link takes its parent's format. Build it \
         through the constructor."
    );
}

/// The positive control: the needle still matches the spelling it was written
/// for, across the line break `rustfmt` puts in the constructor's call.
#[test]
fn the_scan_still_sees_the_constructor() {
    assert_eq!(
        builds("entity_entity::Entity::new_with_format(entity_types::TYPE_CAP_TOKEN, data, f)"),
        1
    );
    assert_eq!(
        builds("Entity::new(\n        entity_types::TYPE_CAP_TOKEN,\n        data,\n    )"),
        1
    );
    assert_eq!(builds("let t = entity_types::TYPE_CAP_TOKEN;"), 0);
}

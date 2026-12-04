//! ⛔ **Core §5.4's subtree match is stated ONCE — `matches_pattern` — and every
//! path matcher calls it** (G-20c-1; `AGENTS.md`'s *"one value, every consumer
//! — and one rule, every statement"*).
//!
//! The subscription engine carried its own copy, stripped `/*` and tested
//! `starts_with` with no segment boundary, so `/P/secret/*` matched
//! `/P/secretive/x` and delivered its payload under a grant of `/P/secret/*`
//! only (go `ROUTING-2026-11-20-c-…` §1). **The routed pointer named one site
//! and the rule had three statements**: the SDK's watch filter had the same
//! missing boundary, and the Worker proxy's `prefix_covers` was documented as
//! *byte-for-byte* equal to the engine's bug — so fixing the engine alone would
//! have made the proxy claim coverage the worker never keeps.
//!
//! ⚠ **This is a grep, written to fail loudly.** It asserts (a) that the set of
//! non-test source files hand-stripping a trailing `/*` is exactly the set
//! recorded here, each with the reason it is not a second subtree matcher, and
//! (b) that the scan still finds the shapes it looks for (the positive
//! control). A new file in the set is not necessarily wrong: it owes a line
//! here saying why it does not restate §5.4 — or it calls `matches_pattern`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The shapes a hand-rolled subtree test starts from.
const SHAPES: &[&str] = &["strip_suffix(\"/*\")", "ends_with(\"/*\")"];

/// Non-test source files allowed to strip or test a trailing `/*`, and why.
const SITES: &[(&str, &str)] = &[
    (
        "core/capability/src/lib.rs",
        "`matches_pattern` itself (§5.4), `matches_id_pattern` (§5.2's id-scope, a literal compare), \
         and `strip_wildcard` for `patterns_overlap` (-M DRAFT 2 owes it the peer-wildcard arm, G-20c-4)",
    ),
    (
        "core/peer/src/http_live/scope.rs",
        "derives a namespace prefix to BUILD a bind path from; matches nothing",
    ),
    (
        "extensions/history/src/engine.rs",
        "`matches_history_pattern`: a copy WITH the boundary, owed to the -M sweep (G-20c-4)",
    ),
    (
        "extensions/query/src/index.rs",
        "a TYPE filter (`system/*`), not a path pattern",
    ),
    (
        "extensions/query/src/sqlite_index.rs",
        "a TYPE filter (`system/*`), not a path pattern",
    ),
    (
        "extensions/revision/src/engine.rs",
        "`glob_match`/`valid_exclude_pattern`: §4.4.17's exclude grammar, keeps the `/`",
    ),
    (
        "extensions/revision/src/merge.rs",
        "`pattern_specificity`: ranks patterns, matches nothing",
    ),
    (
        "bindings/wasm-worker-host/src/lib.rs",
        "`prefix_to_pattern`: builds a pattern; the engine matches it",
    ),
    (
        "bindings/wasm-worker-proxy/src/lib.rs",
        "`prefix_covers` builds the pattern, then calls `matches_pattern`",
    ),
];

const ROOTS: &[&str] = &["core", "extensions", "bindings", "cmd"];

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
            // Test trees are rows, not matchers.
            if name == "target" || name == "tests" {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The non-test part of a source file: everything above its first
/// `#[cfg(test)]` (rows inside a `mod tests` assert on patterns; they match
/// nothing).
fn non_test(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap_or(source)
}

fn found() -> BTreeMap<String, usize> {
    let root = repo_root();
    let mut files = Vec::new();
    for r in ROOTS {
        collect_rs(&root.join(r), &mut files);
    }
    let mut out = BTreeMap::new();
    for f in files {
        let Ok(src) = std::fs::read_to_string(&f) else {
            continue;
        };
        let n: usize = SHAPES
            .iter()
            .map(|s| non_test(&src).matches(s).count())
            .sum();
        if n > 0 {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, n);
        }
    }
    out
}

#[test]
fn the_scan_still_sees_the_shapes_it_looks_for() {
    // Positive control: the matcher itself must be found, or the scan has gone
    // blind and every other assertion here passes vacuously.
    let f = found();
    assert!(
        f.contains_key("core/capability/src/lib.rs"),
        "the scan no longer finds `matches_pattern`'s own `strip_suffix(\"/*\")`: {f:?}"
    );
}

#[test]
fn every_file_that_strips_a_trailing_wildcard_is_named_with_why_it_is_not_a_second_matcher() {
    let found: Vec<String> = found().into_keys().collect();
    let named: Vec<String> = SITES.iter().map(|(p, _)| p.to_string()).collect();
    let unnamed: Vec<&String> = found.iter().filter(|f| !named.contains(f)).collect();
    let stale: Vec<&String> = named.iter().filter(|n| !found.contains(n)).collect();
    assert!(
        unnamed.is_empty(),
        "a file hand-strips a trailing `/*` and is not named here: {unnamed:?}. If it matches a \
         path against a pattern, call `entity_capability::matches_pattern` (core §5.4); otherwise \
         name it in SITES with the reason it is not a second subtree matcher"
    );
    assert!(
        stale.is_empty(),
        "named in SITES but no longer stripping a trailing `/*` — remove the line: {stale:?}"
    );
}

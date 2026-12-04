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
//!
//! ⛔ **The scan is two rules wide, not one** (-M DRAFT 2, G-20c-4). A
//! hand-rolled matcher can drop the segment boundary (G-20c-1) **or** read
//! `/*/` as the character `*` — §5.2's own `patterns_overlap` did, and so a
//! grant exclude `/*/secret/*` was skipped for the target `/{P}/secret/*`. go
//! found the same missing arm at three more sites, so the shapes below include
//! every way this tree spells a peer-wildcard test (`/*/` and HISTORY's bare
//! `*/`) and a bare trailing `*` (the shape `scope_includes` uses, which the
//! two `/*` shapes could not see). ⚠ A widening can silently narrow: every
//! file the old two shapes found is still found (`the_scan_still_sees_…`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The shapes a hand-rolled pattern test starts from: a trailing subtree
/// wildcard (with or without its `/`), and a leading peer wildcard.
const SHAPES: &[&str] = &[
    "strip_suffix(\"/*\")",
    "ends_with(\"/*\")",
    "strip_suffix('*')",
    "ends_with('*')",
    "strip_suffix(\"*\")",
    "ends_with(\"*\")",
    "trim_end_matches('*')",
    "strip_prefix(\"/*/\")",
    "starts_with(\"/*/\")",
    "strip_prefix(\"*/\")",
    "starts_with(\"*/\")",
];

/// Non-test source files allowed to carry one of [`SHAPES`], and why.
const SITES: &[(&str, &str)] = &[
    (
        "core/capability/src/lib.rs",
        "`matches_pattern` itself (§5.4), `canonicalize`'s `*/` → NEVER_MATCH arm, \
         `matches_id_pattern` (§5.2's id-scope, a literal compare), and `patterns_overlap` with \
         `strip_wildcard` — -M DRAFT 2's peer-wildcard arm and M3's concrete arm, rows `m_rows.rs`",
    ),
    (
        "core/entity/src/lib.rs",
        "`EntityUri::qualify_path`'s `*/` → NEVER_MATCH arm, `canonicalize`'s twin; matches nothing",
    ),
    (
        "core/peer/src/http_live/scope.rs",
        "derives a namespace prefix to BUILD a bind path from, and an ancestor prefix for listing \
         discovery; the decision is `permits_tree_get`. ⚠ Neither reads `/*/` (a fail-closed \
         functional miss, -M §7's class, not built)",
    ),
    (
        "extensions/history/src/engine.rs",
        "`matches_history_pattern` reads HISTORY's legacy bare `*/rest` as `/*/rest` and then IS \
         `matches_pattern` (-M sweep, G-20c-4)",
    ),
    (
        "extensions/query/src/index.rs",
        "a TYPE filter (`system/*`), not a path pattern",
    ),
    (
        "extensions/query/src/pending.rs",
        "`type_matches`: a scope's pending rows answered by the same TYPE filter, not a path pattern",
    ),
    (
        "extensions/query/src/sqlite_index.rs",
        "a TYPE filter (`system/*`), not a path pattern",
    ),
    (
        "extensions/revision/src/engine.rs",
        "`glob_match`/`valid_exclude_pattern`/`exclude_covers`: REVISION §4.4.17's closed exclude \
         grammar over PREFIX-RELATIVE subjects, which have no peer segment for `/*/` to stand for",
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
    found_with(SHAPES)
}

fn found_with(shapes: &[&str]) -> BTreeMap<String, usize> {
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
        let n: usize = shapes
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
    // One control per shape FAMILY, each on a file known to carry it — a
    // family the scan has stopped seeing would otherwise pass vacuously.
    for (shapes, file, what) in [
        (
            &["starts_with(\"/*/\")", "strip_prefix(\"/*/\")"][..],
            "core/capability/src/lib.rs",
            "`matches_pattern`'s and `patterns_overlap`'s peer-wildcard arms (-M)",
        ),
        (
            &["strip_prefix(\"*/\")"][..],
            "extensions/history/src/engine.rs",
            "HISTORY's legacy bare `*/rest` reading",
        ),
    ] {
        assert!(
            found_with(shapes).contains_key(file),
            "the scan no longer sees {what} in {file}: the {shapes:?} family has gone blind"
        );
    }
    // ⚠ **The bare trailing `*` family has no carrier left in the tree.** Its
    // one site was the subscription engine's `scope_includes`, the deliver-
    // token coverage PRE-check that deliver-token DRAFT 2 §3.1 forbids
    // (subscribe judges no coverage; §2.2 names its base-match arm as not
    // §5.4's). So its control is a literal carrier: the needle must still be
    // in SHAPES and still match the spelling it was written for — the other
    // families' controls already show the walker reaches every root.
    let carrier = "if pattern.ends_with('*') && pattern.len() > 1 {";
    assert!(
        SHAPES.contains(&"ends_with('*')") && carrier.contains("ends_with('*')"),
        "the bare trailing `*` family (`scope_includes`'s shape) is no longer scanned"
    );
}

/// -M's arm is owed by `patterns_overlap` and nothing in the scan can see a
/// DELETED arm (an absence passes either rule). The behaviour is the rows'
/// (`m_rows.rs`); this pins that the arm and its helper still exist by name,
/// so a refactor that drops them fails here with the reason, not only there.
#[test]
fn patterns_overlap_still_reads_the_peer_wildcard() {
    let src =
        std::fs::read_to_string(repo_root().join("core/capability/src/lib.rs")).expect("read");
    let body = non_test(&src);
    let start = body
        .find("fn patterns_overlap(")
        .expect("patterns_overlap exists");
    let end = body[start..]
        .find("\n}\n")
        .map(|e| start + e)
        .expect("its body ends");
    let f = &body[start..end];
    for needle in [
        "if !is_pattern(a)",
        "if !is_pattern(b)",
        "starts_with(\"/*/\")",
        "after_peer(a)",
    ] {
        assert!(
            f.contains(needle),
            "`patterns_overlap` no longer contains `{needle}` — -M DRAFT 2's M1/M3 arms are owed \
             (core §5.2); rows M-a…M-j in `m_rows.rs`"
        );
    }
}

#[test]
fn every_file_that_strips_a_trailing_wildcard_is_named_with_why_it_is_not_a_second_matcher() {
    let found: Vec<String> = found().into_keys().collect();
    let named: Vec<String> = SITES.iter().map(|(p, _)| p.to_string()).collect();
    let unnamed: Vec<&String> = found.iter().filter(|f| !named.contains(f)).collect();
    let stale: Vec<&String> = named.iter().filter(|n| !found.contains(n)).collect();
    assert!(
        unnamed.is_empty(),
        "a file carries a hand-rolled pattern shape (a trailing `*`/`/*`, or a leading `/*/`/`*/`) and is not named here: {unnamed:?}. If it matches a \
         path against a pattern, call `entity_capability::matches_pattern` (core §5.4); otherwise \
         name it in SITES with the reason it is not a second matcher (neither §5.4 subtree nor -M peer wildcard)"
    );
    assert!(
        stale.is_empty(),
        "named in SITES but no longer carrying any of SHAPES — remove the line: {stale:?}"
    );
}

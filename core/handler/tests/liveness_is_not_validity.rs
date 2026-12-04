//! ⛔ **LIVE IS NOT VALID: A LOOKUP THAT KEEPS WHAT IS LIVE KEEPS WHAT NOBODY
//! SIGNED** (go `ROUTING-2026-11-02-b-entity-core-rust-entity-core-py-build-companion-drafts-9-10-and-11-in-one-cut-walk-from-the-quorum-entity-and-verify-a-member-s-controller-cert`
//! §3, §3a; companion DRAFT 3 item 15).
//!
//! ATTESTATION §4.3's liveness counts only VERIFIED successors and
//! revocations — but it never verifies the statement it is asked about. So
//! *"find the live X"* is not *"find X"*, and every reader that keeps a live
//! statement must also verify it. Three readers in this tree did not, each
//! measured on our wire by go at `2147728`:
//!
//! | site | what one unsigned cert did |
//! |---|---|
//! | `identity::validation::walk_cert_chain_to_current_controller` | made any key a member's controller in every identity-resolved group |
//! | `role::policy::recognize_identity_cert` (agent cert) | recognized the connecting peer, bypassing `identity_required` |
//! | `role::policy::walk_to_trusted_controller` (controller cert) | the same, one link up |
//!
//! ## What this gate asserts
//!
//! Every production call to a liveness check outside the ATTESTATION
//! substrate sits in a function that also VERIFIES (one of [`VERIFIERS`]),
//! or is listed in [`VERIFIED_ELSEWHERE`] with where verification happens.
//! A new reader cannot keep a live statement without someone writing down
//! why it is valid. It fails closed: no call sites found is the scanner gone
//! blind, never a clean tree.
//!
//! ⚠ **A function boundary is the unit, and that is coarser than the
//! statement.** A function that verifies one cert and keeps another live one
//! passes. The table in the doc above is the instance list; the rows that
//! catch each instance are in `extensions/{identity,role}/src/tests.rs`.

use std::path::{Path, PathBuf};

/// The liveness checks a reader may call.
const LIVENESS: &[&str] = &[
    "is_attestation_live(",
    "is_attestation_live_with(",
    "identity_is_live(",
    "find_live_head(",
    "find_live_head_with(",
];

/// Verification of a statement as its party's.
const VERIFIERS: &[&str] = &[
    "verify_attestation_signature(",
    "verify_attestation_signature_as_of(",
    "identity_statement_verified(",
    "identity_verify_cert(",
    "identity_verify_cert_no_chain(",
    "verify_k_of_n_signatures(",
    "verify_as_quorum(",
];

/// `(file, function, where the statement is verified instead)`. Empty: every
/// reader in this tree verifies in the function that asks liveness.
const VERIFIED_ELSEWHERE: &[(&str, &str, &str)] = &[];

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
        } else if p.extension().is_some_and(|x| x == "rs")
            && p.file_name().is_none_or(|n| n != "tests.rs")
        {
            out.push(p);
        }
    }
}

/// Source with `//` comment lines blanked (this file's needles appear in the
/// notes left at every site) and every `#[cfg(test)] mod … { … }` region
/// removed **by brace counting** — never *"from the first `#[cfg(test)]` to
/// EOF"*, which drops the production code between test modules
/// (`TESTING-AND-EVIDENCE.md`: a mid-file `#[cfg(test)]` blinds every scanner
/// that truncates at the first one).
fn production(source: &str) -> String {
    let no_comments: String = source
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = String::with_capacity(no_comments.len());
    let mut rest = no_comments.as_str();
    while let Some(idx) = rest.find("#[cfg(test)]") {
        let after = &rest[idx..];
        let Some(brace) = after.find('{') else {
            break;
        };
        if !after[..brace].contains("mod ") {
            out.push_str(&rest[..idx + "#[cfg(test)]".len()]);
            rest = &rest[idx + "#[cfg(test)]".len()..];
            continue;
        }
        out.push_str(&rest[..idx]);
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
            // Unbalanced: keep the rest rather than go blind on it.
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// `(name, body)` of the function enclosing byte offset `at`: the last
/// `fn name(` before it whose brace-counted body contains it.
fn enclosing_fn(source: &str, at: usize) -> Option<(String, &str)> {
    let mut best = None;
    let mut from = 0;
    while let Some(rel) = source[from..at].find("fn ") {
        let start = from + rel;
        from = start + 3;
        let ident: String = source[start + 3..]
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        if ident.is_empty() {
            continue;
        }
        let Some(brace_rel) = source[start..].find('{') else {
            continue;
        };
        let open = start + brace_rel;
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in source[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = end {
            if open < at && at < end {
                best = Some((ident, &source[open..end]));
            }
        }
    }
    best
}

/// Every liveness call in `source` whose enclosing function verifies nothing:
/// `(function, needle)`.
fn unverified_liveness(source: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for needle in LIVENESS {
        let mut from = 0;
        while let Some(rel) = source[from..].find(needle) {
            let at = from + rel;
            from = at + needle.len();
            // A definition is not a call.
            if source[..at].ends_with("fn ") {
                continue;
            }
            // `is_attestation_live(` is a suffix of nothing else here, but
            // `find_live_head(` is a suffix of `find_live_head_with(`'s
            // callers only by name; skip a longer identifier ending here.
            if source[..at]
                .chars()
                .last()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
            {
                continue;
            }
            match enclosing_fn(source, at) {
                Some((name, body)) => {
                    if !VERIFIERS.iter().any(|v| body.contains(v)) {
                        out.push((name, needle.to_string()));
                    }
                }
                None => out.push(("<no enclosing fn>".into(), needle.to_string())),
            }
        }
    }
    out
}

#[test]
fn no_reader_keeps_a_live_statement_without_verifying_it() {
    let root = repo_root();
    let mut files = Vec::new();
    for top in ["core", "extensions", "bindings", "cmd"] {
        collect_rs(&root.join(top), &mut files);
    }
    let mut calls_seen = 0usize;
    let mut offenders = Vec::new();
    let mut allowed_used = vec![false; VERIFIED_ELSEWHERE.len()];
    for f in &files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        // The substrate defines liveness; its readers are the consumers.
        if rel.starts_with("extensions/attestation/") {
            continue;
        }
        let src = production(&std::fs::read_to_string(f).unwrap());
        calls_seen += LIVENESS
            .iter()
            .map(|n| src.matches(n).count())
            .sum::<usize>();
        for (func, needle) in unverified_liveness(&src) {
            match VERIFIED_ELSEWHERE
                .iter()
                .position(|(file, name, _)| *file == rel && *name == func)
            {
                Some(i) => allowed_used[i] = true,
                None => offenders.push(format!("{rel}: fn {func} calls {needle}")),
            }
        }
    }
    assert!(
        calls_seen >= 5,
        "found {calls_seen} liveness calls outside ATTESTATION — the scanner is blind \
         (this tree has at least the IDENTITY and ROLE readers)"
    );
    assert!(
        offenders.is_empty(),
        "a reader keeps a LIVE statement without VERIFYING it — liveness never checks the \
         statement's own signature (ATTESTATION §4.3), so this counts an unsigned one. \
         Verify it as its party's statement, or add the site to VERIFIED_ELSEWHERE naming \
         where that happens:\n  {}",
        offenders.join("\n  ")
    );
    for (i, used) in allowed_used.iter().enumerate() {
        assert!(
            used,
            "VERIFIED_ELSEWHERE entry {:?} matched nothing — a stale exemption reads exactly \
             like a live one; delete it",
            VERIFIED_ELSEWHERE[i]
        );
    }
}

/// The detector against the shape it exists for, and its fix.
#[test]
fn the_detector_sees_a_liveness_filter_and_accepts_a_verified_one() {
    let bad =
        "fn walk(x: u8) {\n    let live = c.filter(|(h, a)| identity_is_live(h, a, ctx));\n}\n";
    assert_eq!(
        unverified_liveness(bad),
        vec![("walk".into(), "identity_is_live(".into())]
    );
    let good = "fn walk(x: u8) {\n    let live = c.filter(|(h, a)| {\n        identity_statement_verified(h, a, ctx) && identity_is_live(h, a, ctx)\n    });\n}\n";
    assert!(unverified_liveness(good).is_empty());
    let def = "pub fn identity_is_live(a: u8) -> bool {\n    true\n}\n";
    assert!(
        unverified_liveness(def).is_empty(),
        "a definition is not a call"
    );
    // Nested fns: the call is attributed to the innermost enclosing body.
    let nested = "fn outer() {\n    verify_attestation_signature(h, a, c);\n    fn inner() {\n        is_attestation_live(h, a, c, None);\n    }\n}\n";
    assert_eq!(
        unverified_liveness(nested),
        vec![("inner".into(), "is_attestation_live(".into())]
    );
}

/// The test-module strip keeps the production code BETWEEN test modules.
#[test]
fn stripping_test_modules_keeps_the_code_between_them() {
    let src = "fn a() { identity_is_live(x); }\n#[cfg(test)]\nmod t { fn x() { is_attestation_live(y); } }\nfn b() { is_attestation_live(z); }\n";
    let p = production(src);
    assert!(p.contains("fn a()") && p.contains("fn b()"), "{p}");
    assert!(!p.contains("fn x()"), "{p}");
    assert_eq!(unverified_liveness(&p).len(), 2);
}

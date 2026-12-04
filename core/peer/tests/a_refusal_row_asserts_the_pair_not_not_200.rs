//! ⛔ **A refusal row asserts the `(status, code)` PAIR, never *"not 200"***
//! (`AGENTS.md`: *"a row asserting only the `status` cannot see a wrong
//! `code`. Assert the pair."*).
//!
//! Bitten twice in this shape. 2026-11-04: an `assert_ne!(status, 200)` row
//! stayed green through a request change that refused it `400 path_required`
//! before anything was judged (`TESTING-AND-EVIDENCE.md`). 2026-11-20: the
//! re-mint bound's first row asserted *not 200* and passed while the refusal
//! answered `400 invalid_request` — blaming an honest dialer's bytes for this
//! peer's failure to mint. Pinning the pair is what found it
//! (`PeerError::NoUnrevokedCandidate`, `500 internal_error`).
//!
//! The gate: every `assert_ne!` against `200`/`STATUS_OK` in the tree is named
//! here with what pins the answer beside it. A grep, so it carries a positive
//! control that runs the matcher over a `rustfmt`-shaped sample.

use std::path::{Path, PathBuf};

/// `(file, count, what pins the answer)`.
const ALLOWED: &[(&str, usize, &str)] = &[(
    "extensions/local-files/tests/handler_ops.rs",
    1,
    "followed at once by `assert_eq!(res.status, 403)` and the code's check",
)];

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
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// How many `assert_ne!(…)` calls in `source` compare against `200` or
/// `STATUS_OK`. The call's text runs to its first `;`, so `rustfmt` breaking
/// the arguments over lines does not hide one.
fn not_200_rows(source: &str) -> usize {
    let mut n = 0;
    let mut rest = source;
    while let Some(i) = rest.find("assert_ne!(") {
        let call = &rest[i..];
        let end = call.find(';').unwrap_or(call.len());
        // A `200` inside a message string is prose, not the comparison.
        let args: String = call[..end]
            .split('"')
            .step_by(2)
            .collect::<Vec<_>>()
            .join(" ");
        let names_ok = args.contains("STATUS_OK")
            || args
                .split(|c: char| !c.is_ascii_digit())
                .any(|tok| tok == "200");
        if names_ok {
            n += 1;
        }
        rest = &call["assert_ne!(".len()..];
    }
    n
}

#[test]
fn the_matcher_sees_a_rustfmt_shaped_not_200_row() {
    let sample = "    assert_ne!(\n        status,\n        Some(200),\n        \"no\"\n    );\n\
                  assert_ne!(r.status, STATUS_OK);\n\
                  assert_ne!(a, 2000);\n\
                  assert_ne!(a, b, \"the status-200 form differs\");\n";
    assert_eq!(
        not_200_rows(sample),
        2,
        "the positive control: two rows, not the 2000 and not a 200 in prose"
    );
}

#[test]
fn every_not_200_row_is_named_with_what_pins_the_answer() {
    let root = repo_root();
    let mut files = Vec::new();
    for r in ROOTS {
        collect_rs(&root.join(r), &mut files);
    }
    let this = Path::new(file!())
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut found = Vec::new();
    for f in files {
        if f.file_name().is_some_and(|n| n.to_string_lossy() == this) {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(&f) else {
            continue;
        };
        let n = not_200_rows(&src);
        if n > 0 {
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            found.push((rel, n));
        }
    }
    let unnamed: Vec<_> = found
        .iter()
        .filter(|(f, n)| !ALLOWED.iter().any(|(a, c, _)| a == f && c == n))
        .collect();
    let stale: Vec<_> = ALLOWED
        .iter()
        .filter(|(a, c, _)| !found.iter().any(|(f, n)| f == a && n == c))
        .map(|(a, c, _)| (a, c))
        .collect();
    assert!(
        unnamed.is_empty(),
        "a row asserts a refusal as *not 200*: {unnamed:?}. Assert the `(status, code)` pair — \
         or, if the answer is pinned beside it, name the file and count in ALLOWED"
    );
    assert!(
        stale.is_empty(),
        "ALLOWED names rows that are gone: {stale:?}"
    );
}

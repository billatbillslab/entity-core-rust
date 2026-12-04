//! ⛔ **Every production `LocationIndex` states its waiting reads** (A-17f-3):
//! `lookup`, `probe` and `scan`, the forms a call site reaches for once it is
//! async (`PLAN-2026-11-18-a` step 3 onward).
//!
//! The trait defaults them to the in-memory answer, so a wrapper that does not
//! state them still compiles — and answers through **its own** `get`, never
//! its inner index's waiting form. While every medium answers from memory that
//! is the same answer; the day one medium answers off-heap, a wrapper that
//! forgot is a silent synchronous read on the hot path. Hence: stated, by every
//! implementation, and a forward that is a decision. ⚠ **A wrapper with an
//! overlay must NOT forward to its inner map** — `IdbLocationIndex` answers
//! through its own `get`, which reads the open write scope first.
//!
//! Test-only implementations (inside a `#[cfg(test)]` module or under `tests/`)
//! are exempt: the defaults are the right answer for a spy.

use std::path::{Path, PathBuf};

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
            if p.file_name()
                .is_some_and(|n| n == "target" || n == ".git" || n == ".claude" || n == "tests")
            {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The source above the file's first `#[cfg(test)] mod`.
fn production_part(src: &str) -> &str {
    let lines: Vec<&str> = src.lines().collect();
    let mut offset = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]"
            && lines[i + 1..]
                .iter()
                .take(3)
                .any(|l| l.trim_start().starts_with("mod ") || l.contains(" mod "))
        {
            return &src[..offset];
        }
        offset += line.len() + 1;
    }
    src
}

/// `(type, impl body)` for every `impl … LocationIndex for T {` at column 0,
/// however the trait is spelled (`LocationIndex`, `crate::`, `entity_store::`).
fn impls(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = src;
    let mut base = 0usize;
    while let Some(at) = rest.find("\nimpl") {
        let start = base + at + 1;
        let line_end = src[start..].find('\n').map_or(src.len(), |n| start + n);
        let line = &src[start..line_end];
        let is_index = line
            .split_whitespace()
            .any(|w| w == "LocationIndex" || w.ends_with("::LocationIndex"));
        if is_index && line.contains(" for ") {
            let ty = line
                .split(" for ")
                .nth(1)
                .unwrap_or("")
                .trim_end_matches('{')
                .trim()
                .to_string();
            let end = src[start..].find("\n}\n").map_or(src.len(), |n| start + n);
            out.push((ty, src[start..end].to_string()));
        }
        base = line_end;
        rest = &src[line_end..];
    }
    out
}

fn production_impls() -> Vec<(PathBuf, String, String)> {
    let mut files = Vec::new();
    collect_rs(&repo_root(), &mut files);
    let mut out = Vec::new();
    for f in files {
        let Ok(src) = std::fs::read_to_string(&f) else {
            continue;
        };
        for (ty, body) in impls(production_part(&src)) {
            out.push((f.clone(), ty, body));
        }
    }
    out
}

const WAITING_READS: &[&str] = &["fn lookup<", "fn probe<", "fn scan<"];

#[test]
fn every_location_index_states_its_waiting_reads() {
    let mut missing = Vec::new();
    for (file, ty, body) in production_impls() {
        for m in WAITING_READS {
            if !body.contains(m) {
                missing.push(format!("{} — {ty}: {m}", file.display()));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "a production LocationIndex leans on the trait default for a waiting read. \
         State it: forward to the index your own `get` reads, or answer through \
         your own reads if you overlay one (`IdbLocationIndex`):\n{}",
        missing.join("\n")
    );
}

/// ⚠ A scanner that matches nothing passes the row above. The production set,
/// closed: a new implementation is added here in the same edit, and a scanner
/// that stops seeing one fails here rather than reporting it clean.
#[test]
fn the_scanner_sees_every_production_location_index() {
    let mut seen: Vec<String> = production_impls()
        .into_iter()
        .map(|(_, ty, _)| ty)
        .collect();
    seen.sort();
    let mut want = vec![
        "IdbLocationIndex",
        // Step 5 (d2) deleted `IndexingLocationIndex` (query) and
        // `JournaledLocationIndex` (the `persist` feature): no longer in the set.
        "MemoryLocationIndex",
        "NotifyingLocationIndex",
        "OpfsLocationIndex",
        "ScopeProbe",
        "SqliteLocationIndex",
        "Unhooked",
        // Step 4's double: waiting reads that fail under a prefix.
        "UnreadableUnder",
        // -K DRAFT 2 §11.1's double: a listing whose second page fails.
        "FailsPartway",
    ];
    want.sort();
    assert_eq!(seen, want);
}

//! ⛔ **Every production `ContentStore` states `load_now`** (K-66): what a
//! read-ahead pass reads inside itself, so only a read that waits costs a pass.
//!
//! The trait defaults it to `load` polled once and dropped if it would wait.
//! That is right for a store whose `load` starts nothing until polled, and
//! wrong twice over elsewhere: a store whose `load` starts a read when CALLED
//! (the browser core) issues every cold read twice, and a wrapper that does not
//! forward it answers through its own `load`, never its inner store's
//! `load_now`. Hence: stated, by every implementation, and a forward that is a
//! decision. Rows: `load_now_answers_from_memory_and_never_starts_a_read`,
//! `only_a_read_that_waits_costs_a_pass_and_it_is_read_once`.
//!
//! The same holds for `load_uncached` (K-69), the read that keeps nothing.
//!
//! Test-only implementations (inside a `#[cfg(test)]` module or under `tests/`)
//! are exempt: the default is the right answer for a spy.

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

/// `(type, impl body)` for every `impl … ContentStore for T {` at column 0,
/// however the trait is spelled (`ContentStore`, `crate::`, `entity_store::`).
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
            .any(|w| w == "ContentStore" || w.ends_with("::ContentStore"));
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

#[test]
fn every_content_store_states_load_now() {
    let missing: Vec<String> = production_impls()
        .into_iter()
        .filter(|(_, _, body)| !body.contains("fn load_now("))
        .map(|(file, ty, _)| format!("{} — {ty}", file.display()))
        .collect();
    assert!(
        missing.is_empty(),
        "a production ContentStore leans on the trait default for `load_now`. State \
         it: answer from memory and start no read, or forward to the store your \
         `load` reads:\n{}",
        missing.join("\n")
    );
}

/// ⛔ **And `load_uncached`** (K-69): the boot rebuild reads every body through
/// it so that none stays in memory. A store with a read cache that leans on the
/// default (`load`) caches what the rebuild read; a wrapper that leans on it
/// answers through its inner store's caching `load`, never its
/// `load_uncached`. Mutation: delete `OpfsContentStore`'s forward — this row
/// names it, and the browser row `a_reload_does_not_keep_the_bodies_its_rebuild_read`
/// goes red.
#[test]
fn every_content_store_states_load_uncached() {
    let missing: Vec<String> = production_impls()
        .into_iter()
        .filter(|(_, _, body)| !body.contains("fn load_uncached<"))
        .map(|(file, ty, _)| format!("{} — {ty}", file.display()))
        .collect();
    assert!(
        missing.is_empty(),
        "a production ContentStore leans on the trait default for `load_uncached`. \
         State it: read without caching, or forward to the store your `load` \
         reads:\n{}",
        missing.join("\n")
    );
}

/// ⚠ A scanner that matches nothing passes the rows above. The production set,
/// closed: a new implementation is added here in the same edit.
#[test]
fn the_scanner_sees_every_production_content_store() {
    let mut seen: Vec<String> = production_impls()
        .into_iter()
        .map(|(_, ty, _)| ty)
        .collect();
    seen.sort();
    let mut want = vec![
        "ColdBodiesStore",
        "IdbContentStore",
        "MemoryContentStore",
        "NotifyingContentStore",
        "OpfsContentStore",
        "RefusesCommit",
        "SqliteContentStore",
    ];
    want.sort();
    assert_eq!(seen, want);
}

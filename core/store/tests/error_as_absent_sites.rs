//! ⛔ K-41: **a store error is not absence.** `ContentStore::load` answers
//! `Err` for a body this peer holds and cannot produce — a read that failed, or
//! bytes that do not re-hash — and a handler that answers it as a miss tells a
//! caller *not held* about something held (core §3.3's `storage_error` is the
//! defined answer). `entity_store::error_as_absent` is that collapse, by name.
//!
//! Every call site of it must say, at the site, why a miss is the right answer
//! THERE: a line `Decided (K-41)` within the comment block above the call. K-41
//! decided the eight sites it found; one keeps it (`content:get`, whose
//! `missing` EXTENSION-CONTENT §6.2 defines as *retry later*). A new call with
//! no decision fails here, rather than growing the list K-41 closed.

use std::path::{Path, PathBuf};

const CALL: &str = "error_as_absent(";
const DECISION: &str = "Decided (K-41)";
/// How far above a call its decision may sit.
const WINDOW: usize = 12;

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

/// `(file, line)` of each call, outside the definition and this gate.
fn calls() -> Vec<(PathBuf, usize, Vec<String>)> {
    let root = repo_root();
    let mut files = Vec::new();
    for top in ["core", "extensions", "bindings", "cmd"] {
        collect_rs(&root.join(top), &mut files);
    }
    let mut out = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap_or(&f).to_path_buf();
        if rel.ends_with("core/store/src/lib.rs") || rel.ends_with("tests/error_as_absent_sites.rs")
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        for (i, l) in lines.iter().enumerate() {
            let code = l.split("//").next().unwrap_or("");
            if code.contains(CALL) {
                out.push((rel.clone(), i, lines.clone()));
            }
        }
    }
    out
}

#[test]
fn every_error_as_absent_call_records_why_a_miss_is_right_there() {
    let calls = calls();
    // The scanner must see the one site K-41 kept, or it is blind (a false
    // GONE reads exactly like a clean tree).
    assert!(
        calls
            .iter()
            .any(|(f, _, _)| f.ends_with("extensions/content/src/handler.rs")),
        "the scan did not find content:get's call — it is not looking where the code is"
    );
    let undecided: Vec<String> = calls
        .iter()
        .filter(|(_, i, lines)| {
            let from = i.saturating_sub(WINDOW);
            !lines[from..*i].iter().any(|l| l.contains(DECISION))
        })
        .map(|(f, i, _)| format!("{}:{}", f.display(), i + 1))
        .collect();
    assert!(
        undecided.is_empty(),
        "a held-and-unreadable read answered as a miss with no decision recorded (K-41) — \
         match the Err as `500 storage_error`, or say why a miss is right here: {undecided:?}"
    );
}

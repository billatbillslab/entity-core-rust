//! ⛔ **A SQLite query matches exactly what the in-memory index matches**, for
//! the same caller string. Two shapes broke it in one sweep (2026-11-18): a
//! range end built by incrementing a BYTE (invalid UTF-8 after `0xBF`, a
//! panic with the connection lock held), and a type glob written as `LIKE`
//! (`_`/`%` in the prefix are wildcards, ASCII case is ignored).
//!
//! The behaviour is held by parity rows on the two backends
//! (`a_prefix_ending_in_a_continuation_byte_lists_and_counts_without_panicking`,
//! `a_type_glob_is_a_literal_case_sensitive_prefix_as_in_memory`). This row
//! holds the second shape shut by grammar: SQL `LIKE` has no in-memory
//! counterpart here, so no production source writes it.

use std::path::{Path, PathBuf};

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

#[test]
fn no_production_sql_matches_with_like() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    collect_rs(&root, &mut files);
    let mut scanned_sql = 0usize;
    let mut hits = Vec::new();
    for f in files {
        let Ok(src) = std::fs::read_to_string(&f) else {
            continue;
        };
        for (n, line) in src.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("SELECT ") {
                scanned_sql += 1;
            }
            if code.contains(" LIKE ") {
                hits.push(format!("{}:{}: {}", f.display(), n + 1, line.trim()));
            }
        }
    }
    assert!(
        scanned_sql >= 10,
        "the scanner saw {scanned_sql} SELECT lines: it is not reading the SQLite sources"
    );
    assert!(
        hits.is_empty(),
        "SQL LIKE matches differently from the in-memory index (wildcards, case). \
         Compare a literal prefix (`substr(col, 1, length(?1)) = ?1`):\n{}",
        hits.join("\n")
    );
}

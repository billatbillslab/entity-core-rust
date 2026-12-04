//! ⛔ **A wrapper index that forwards `set_with_context` must forward
//! `set_with_context_carrying` too** (companion DRAFT 12 item 34).
//!
//! `LocationIndex::set_with_context_carrying` has a DEFAULT — bind as
//! `set_with_context`, run no keeper — so that a plain index compiles
//! unchanged. The same default makes a delegating wrapper SILENT: placed
//! between `tree:merge` and the dispatcher, it binds every synced statement
//! without its keep, every keeper row stays green (they bind through the
//! dispatcher directly), and a synced cert or quorum update simply never
//! verifies at the receiving side. Nothing fails; something stops happening.
//! So the rule is on the shape of the code: every `impl LocationIndex for`
//! block that defines `fn set_with_context(` defines
//! `fn set_with_context_carrying(` as well, or is named below with the
//! reason it may not.

use std::path::{Path, PathBuf};

/// Wrappers allowed to take the default, each with its reason.
const EXEMPT: &[(&str, &str)] = &[(
    "WatchHeadWrite",
    "core/peer/src/published_root.rs test fixture: samples a TREE publish, which writes no carrying binding",
)];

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
                .is_some_and(|n| n == "target" || n == ".git" || n == ".claude")
            {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The body of each `impl LocationIndex for <Name>` block, by brace depth.
fn impl_blocks(source: &str) -> Vec<(String, String)> {
    let needle = "impl LocationIndex for ";
    let mut out = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find(needle) {
        let after = &rest[at + needle.len()..];
        let name: String = after
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let Some(open) = after.find('{') else { break };
        let mut depth = 0usize;
        let mut end = open;
        for (i, c) in after[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        out.push((name, after[open..=end].to_string()));
        rest = &after[end..];
    }
    out
}

#[test]
fn every_wrapper_that_forwards_set_with_context_forwards_the_carrying_write() {
    let mut files = Vec::new();
    collect_rs(&repo_root(), &mut files);
    let mut wrappers = 0;
    let mut missing = Vec::new();
    for f in &files {
        let Ok(src) = std::fs::read_to_string(f) else {
            continue;
        };
        for (name, body) in impl_blocks(&src) {
            if !body.contains("fn set_with_context(") {
                continue;
            }
            wrappers += 1;
            if EXEMPT.iter().any(|(n, _)| *n == name) {
                continue;
            }
            // ⛔ Both carriers of the keep: the carrying write (merge) and
            // `keep_before_bind` (a `tree:put`'s three bind roads, the put
            // keeper). A wrapper forwarding one and not the other keeps on
            // one road only — invisible, since every keeper row binds through
            // the dispatcher directly.
            for carrier in ["fn set_with_context_carrying(", "fn keep_before_bind("] {
                if !body.contains(carrier) {
                    missing.push(format!("{} lacks `{}` ({})", name, carrier, f.display()));
                }
            }
        }
    }
    // Floor: the dispatcher itself and the exempt fixture. A scan that finds
    // fewer has stopped seeing impl blocks, not found the tree clean.
    assert!(
        wrappers >= 2,
        "scan saw {wrappers} forwarding impls; the matcher broke"
    );
    assert!(
        missing.is_empty(),
        "these forward `set_with_context` but take the default for \
         `set_with_context_carrying`, so a sync through them binds with no keep \
         (companion DRAFT 12 item 34): {missing:?}"
    );
}

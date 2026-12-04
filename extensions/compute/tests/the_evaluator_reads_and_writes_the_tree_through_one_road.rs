//! ⛔ **The evaluator reads and writes the tree only through `EvalContext::tree`**
//! (`tree_effects`). An awaited caller runs the synchronous evaluator once per
//! read-ahead pass. A tree read made around that road answers a later pass what
//! the pass before it bound, so a read placed before a `store` sees the store's
//! own write on a re-run. A bind made around it is made again in every pass, and a
//! refusal is dropped. Both happened (handoff 2026-11-19 (c) item 4): `store` bound
//! through the synchronous `set`, and `lookup/tree` and the handler-resolution walk
//! read the index's `get` directly. Rows:
//! `a_read_ahead_of_a_store_answers_the_same_on_every_pass`,
//! `a_store_the_pipeline_refuses_is_an_error_value_not_true`.
//!
//! The scan is whitespace-insensitive, so `rustfmt` splitting a chain does not
//! hide a site. It requires its positive sites too, so a rename cannot leave it
//! passing over nothing.

use std::path::{Path, PathBuf};

fn src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read src").flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The file's production code, whitespace removed: a test module (`tests.rs`,
/// or a trailing `#[cfg(test)] mod tests`) is cut off.
fn production(path: &Path) -> Option<String> {
    if path.file_name().is_some_and(|n| n == "tests.rs") {
        return None;
    }
    let text = std::fs::read_to_string(path).expect("read source");
    let code = match text.find("#[cfg(test)]\nmod tests") {
        Some(at) => &text[..at],
        None => &text[..],
    };
    Some(code.chars().filter(|c| !c.is_whitespace()).collect())
}

/// The evaluator: `eval/` and the builtins it dispatches.
fn evaluator_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_rs(&src().join("eval"), &mut files);
    collect_rs(&src().join("builtins_v324"), &mut files);
    files.push(src().join("builtins.rs"));
    files.push(src().join("builtins_v324.rs"));
    files
}

#[test]
fn the_evaluator_touches_the_index_only_through_tree_get_and_the_tree() {
    let mut offending = Vec::new();
    let mut tree_gets = 0;
    let mut fallback = 0;
    for path in evaluator_files() {
        let Some(code) = production(&path) else {
            continue;
        };
        tree_gets += code.matches("ctx.tree_get(").count();
        let fallbacks = code.matches("None=>self.location_index.get(").count();
        fallback += fallbacks;
        let direct = code.matches("location_index.").count() - fallbacks;
        if direct > 0 {
            offending.push(format!("{} ({direct})", path.display()));
        }
    }
    assert!(
        offending.is_empty(),
        "the evaluator reaches the location index around `EvalContext::tree`: {offending:?}"
    );
    assert!(
        tree_gets >= 3,
        "control: lookup/tree and the two handler-resolution reads go through `tree_get` \
         (found {tree_gets}) — the scan is matching nothing"
    );
    assert_eq!(
        fallback, 1,
        "control: `tree_get`'s one fallback for an evaluation with no tree"
    );
}

#[test]
fn store_binds_only_through_the_tree() {
    let code = production(&src().join("builtins.rs")).expect("builtins.rs");
    assert!(
        code.contains("tree.bind(&qualified,hash)"),
        "control: `store` binds through `TreeAccess::bind`"
    );
    for forbidden in [".set(&qualified", ".set_async("] {
        assert!(
            !code.contains(forbidden),
            "`store` binds around the tree: `{forbidden}`"
        );
    }
}

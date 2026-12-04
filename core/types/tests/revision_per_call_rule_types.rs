//! ⛔ **H-7's two params types are pinned member for member** — `merge-params`
//! with its new `deletion_resolution`, and the new `pull-params`
//! (`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX`
//! DRAFT 4 §3c.3 items 1–2; `EXTENSION-REVISION` §4.4.4, §4.4.6).
//!
//! `AGENTS.md`: *a wire member added here owes its type-descriptor line in the
//! same edit.* go's descriptors are reflected from its wire structs; ours are
//! hand-written, so nothing but a closed set keeps them with the decoder. The
//! assertion is an **exact** set of `(name, optional)` pairs — adding a member
//! fails here too, and whoever adds it names its normative line.

use std::collections::BTreeSet;

use entity_types::core_types::all_core_types;

fn expect(name: &str, members: &[(&str, bool)]) {
    let def = all_core_types()
        .into_iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("{name} is not registered — H-7 §3c.3 declares it"));
    let got: BTreeSet<(String, bool)> = def
        .fields
        .iter()
        .map(|(f, spec)| (f.clone(), spec.optional))
        .collect();
    let want: BTreeSet<(String, bool)> = members
        .iter()
        .map(|(m, o)| ((*m).to_string(), *o))
        .collect();
    let extra: Vec<_> = got.difference(&want).collect();
    let missing: Vec<_> = want.difference(&got).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "{name} does not match its listing.\n  declared and not listed (or wrong \
         optionality): {extra:?}\n  listed and not declared (or wrong optionality): \
         {missing:?}"
    );
}

/// §4.4.4's members, plus §3c.3 item 2's `deletion_resolution`.
#[test]
fn merge_params_declares_the_per_call_deletion_resolution() {
    expect(
        "system/revision/merge-params",
        &[
            ("prefix", false),
            ("remote_version", false),
            ("strategy", true),
            ("dry_run", true),
            ("deletion_resolution", true),
        ],
    );
}

/// §3c.3 item 1: every field of `fetch-params` (§4.4.6: `prefix`,
/// `remote_prefix`, `since`, `depth`), plus `strategy` and
/// `deletion_resolution`, both optional.
///
/// ⚠ `remote` is ours, not the draft's: `pull` refuses without it and
/// `fetch-params` does not declare it. Routed to arch as a draft that does not
/// build as written; remove it here only when the fold names the member.
#[test]
fn pull_params_is_the_fetch_fields_plus_a_rule_for_one_call() {
    expect(
        "system/revision/pull-params",
        &[
            ("prefix", false),
            ("remote_prefix", true),
            ("since", true),
            ("depth", true),
            ("remote", true),
            ("strategy", true),
            ("deletion_resolution", true),
        ],
    );
}

/// ⛔ A-67 DRAFT 3 §12.2 (G-20a-3), kept by Amendment 1 §13.1: `find-ancestor`
/// gains a REQUIRED `prefix` — the history both versions are admitted in. A
/// wire member added owes its descriptor line in the same edit (AGENTS.md).
#[test]
fn ancestor_params_declares_the_required_prefix() {
    expect(
        "system/revision/ancestor-params",
        &[
            ("prefix", false),
            ("version_a", false),
            ("version_b", false),
        ],
    );
}

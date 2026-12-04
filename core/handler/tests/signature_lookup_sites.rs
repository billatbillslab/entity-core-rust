//! ⛔ **F159 — A SIGNATURE LOOKUP OVER A SET NEVER DECIDES WHICH SIGNATURE IS
//! VERIFIED, AND THIS IS THE ENFORCEMENT POINT `[MUST]`** (§5.2
//! `signature_verifies` / `find_signature_by_signer`, `0.8.3.29`).
//!
//! > *"True when ANY signature in `included` with this target AND this signer
//! > verifies … A first-match lookup by target alone lets anyone who can add
//! > to `included` deny an honest request by adding a signature over the same
//! > target, and `included` is outside the signed root."*
//!
//! **The defect, in one sentence:** a lookup that returns ONE signature, which
//! the caller then verifies alone. If it returns the wrong one — a decoy by
//! another signer, or one naming the right signer that does not verify — an
//! honest request, chain link, constituent or handshake is **refused**. Only
//! the attack's answer changes, so nothing legitimate breaks and no ordinary
//! test goes red.
//!
//! ⛔ **IT WAS LIVE AT NINE SITES HERE, AND ARCH'S RULING NAMES FOUR.** The
//! four are the request's own signature, the single-sig chain link, the
//! multi-sig constituent and the writer check. The five this tree had on top
//! of them, found by sweeping the *locator* rather than the list:
//!
//! | site | what the decoy did |
//! |---|---|
//! | `session_proof::verify` (§4.6 step 2) | **an honest `authenticate` → `401`**, before any session exists, from anyone on the path |
//! | `connection::verify_grant_signature` | a correctly issued reciprocal grant rejected at acceptance |
//! | `connection`'s `deliver_to` bundle | the wrong signature **carried**, so the delivery dispatch refused an authorized `deliver_to` |
//! | `extensions/attestation::verify_specific_signer` | a constituent dropped from an identity dual-sig |
//! | `extensions/quorum::verify_k_of_n_signatures` | a constituent dropped from a K-of-N count |
//!
//! ⚠ **The last two matter beyond this tree.** Arch's §2 reasons that the
//! extension specs do not have this shape *"because their
//! `find_signature_by_signer` reads the single bound tree slot, which only a
//! verified signature can hold (§3.5)"*. Both of ours read the envelope's
//! `included` **first** and fall through to the slot — so the premise is false
//! at this seat, and the wire half is attacker-writable. Routed back.
//!
//! ⚠ **And it was deterministic here, where go saw a coin flip.** `included`
//! is a `BTreeMap<Hash, _>`, iterated in content-hash order, so a decoy whose
//! own hash sorts below the genuine signature won **every** time.
//! `entity-core-go` found the class in a language with randomised map order
//! and measured it about half the time — which is why its tests passed for as
//! long as they did and why *"a single decoy passes about half the time"* is
//! the wrong calibration for this tree.
//!
//! ## What this gate asserts
//!
//! The defect can only come back two ways, and both are greppable:
//!
//! 1. **By name** — an `Option`-returning locator over a set. The three that
//!    existed are deleted; this asserts none of them is back and that no new
//!    one adopts the `find_signature*` naming.
//! 2. **By reduction** — taking one element off a plural locator's result
//!    (`.first()`, `.next()`, `[0]`, `.pop()`). That is the same defect with
//!    two more characters, and it reads as perfectly ordinary code.
//!
//! It also records the **set of files that call a plural locator at all**, so
//! a new consumer cannot appear without somebody looking at it — the same
//! structure, and for the same reason, as `signature_bind_sites.rs`.
//!
//! ⚠ **This is a grep, so it is written to fail loudly rather than to be
//! clever**, and its liveness is proved by a positive control rather than by
//! a count over the tree: `the_detector_matches_a_reduction_and_ignores_a_sweep`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// ⭐ **The ONE predicate that may decide whether a named signer signed
/// something.**
const PREDICATE: &str = "any_signature_verifies";

/// The plural locators. Both return `Vec<&Entity>`; neither decides anything.
const LOCATORS: &[&str] = &["signatures_by_signer(", "signatures_for_target("];

/// Locator names this tree **deleted** at `0.8.3.29`, each of which returned
/// `Option` and so handed the choice to whoever could write the map. A new
/// function under any of these names is the defect by name.
const DELETED_LOCATORS: &[&str] = &[
    "find_signature_for_target(",
    "find_signature_by_signer(",
    "find_signature_for(",
];

/// Files that may call a plural locator, with what each one does with the
/// result. **Every entry verifies every candidate.**
const CONSUMERS: &[(&str, &str)] = &[
    ("core/entity/src/lib.rs", "defines them"),
    (
        "core/handler/src/signature_bind.rs",
        "defines the predicate over them",
    ),
    (
        "core/protocol/src/lib.rs",
        "asserts a proof signature exists (tests)",
    ),
    (
        "core/peer/src/connection.rs",
        "carries every candidate into the deliver_to bundle",
    ),
    (
        "extensions/attestation/src/helpers.rs",
        "verifies every candidate (§4.2)",
    ),
    (
        "extensions/quorum/src/helpers.rs",
        "verifies every candidate (§4.1 K-of-N)",
    ),
];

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

/// Comments removed before scanning.
///
/// ⚠ **Earned on the first run, as it was for `signature_bind_sites.rs` and
/// `status_code_vocabulary.rs` before it.** This file's own prose names every
/// shape it matches, and so do the notes left at the nine sites — a scanner
/// that reads comments reports the documentation as the offender. Three gates
/// in this tree have now hit it; it is a property of writing the reason beside
/// the code, not a mistake.
fn strip_comments(source: &str) -> String {
    source
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Does `source` reduce a plural locator's result to a single element?
///
/// Deliberately **over**-inclusive: it looks for a reducing call within a
/// short window after the locator. A false positive costs one line of
/// explanation; a false negative costs the rule.
fn reductions(source: &str) -> Vec<String> {
    const REDUCERS: &[&str] = &[".first()", ".next()", ".pop()", ".get(0)", "[0]", ".last()"];
    let code = strip_comments(source);
    let mut found = Vec::new();
    for locator in LOCATORS {
        for (idx, _) in code.match_indices(locator) {
            let start = idx + locator.len();
            let window: String = code[start..].chars().take(400).collect();
            // Stop at the end of the statement: a reducer further down the
            // function is somebody else's business.
            let stmt = window.split(';').next().unwrap_or(&window);
            for r in REDUCERS {
                if stmt.contains(r) {
                    found.push(format!("{locator}… {r}"));
                }
            }
        }
    }
    found
}

#[test]
fn no_signature_lookup_decides_which_signature_is_verified() {
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found only {} .rs files — it has stopped looking at the tree, and a \
         scanner that finds nothing reports clean",
        files.len()
    );

    let mut by_name: BTreeSet<String> = BTreeSet::new();
    let mut reduced: BTreeSet<String> = BTreeSet::new();
    let mut consumers: BTreeSet<String> = BTreeSet::new();
    let mut predicate_sites = 0usize;

    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("tests/signature_lookup_sites.rs") {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let code = strip_comments(&source);

        for deleted in DELETED_LOCATORS {
            if code.contains(deleted) {
                by_name.insert(format!("{rel}: {deleted}"));
            }
        }
        for r in reductions(&source) {
            reduced.insert(format!("{rel}: {r}"));
        }
        if LOCATORS.iter().any(|l| code.contains(l)) {
            consumers.insert(rel.clone());
        }
        predicate_sites += code.matches(PREDICATE).count();
    }

    // ⛔ **The liveness half.** A scan that stops matching prints
    // byte-identically to a clean one, which is the failure mode every gate in
    // this tree records in its own margin. The predicate is called at the nine
    // sites plus its own definition and re-export, so a floor well below that
    // catches the scan going blind without pinning an exact count.
    assert!(
        predicate_sites >= 8,
        "the scan found `{PREDICATE}` at only {predicate_sites} sites — it has stopped \
         matching, and a scanner that finds nothing reports clean. F159's rule runs at \
         nine call sites in this tree."
    );

    assert!(
        by_name.is_empty(),
        "an `Option`-returning signature locator is back:\n  {}\n\n\
         These three names were deleted at `0.8.3.29` because their RETURN TYPE was the \
         defect: a lookup that returns one signature hands the choice of which signature \
         gets verified to whoever can write `included`, and `included` is outside the \
         signed root. Use `entity_entity::signatures_by_signer` (plural) and \
         `entity_handler::{PREDICATE}`.",
        by_name.into_iter().collect::<Vec<_>>().join("\n  ")
    );

    assert!(
        reduced.is_empty(),
        "a plural signature locator's result is reduced to one element:\n  {}\n\n\
         This is F159 with two more characters. The locator returns every candidate so \
         that the caller can try them ALL — *any signature with this target and this \
         signer that verifies suffices*. Taking the first (or the last, which is the \
         same choice from the other end) restores the denial: `included` is \
         attacker-writable, a `BTreeMap` iterates in content-hash order, and a decoy \
         sorting below the genuine signature then wins every time.",
        reduced.into_iter().collect::<Vec<_>>().join("\n  ")
    );

    let allowed: BTreeSet<String> = CONSUMERS.iter().map(|(f, _)| f.to_string()).collect();
    let unexpected: Vec<String> = consumers.difference(&allowed).cloned().collect();
    assert!(
        unexpected.is_empty(),
        "these files call a plural signature locator and are not recorded in \
         `CONSUMERS`:\n  {}\n\n\
         Add each with one line saying what it does with the result — the answer has to \
         be *verifies every candidate* (or *carries every candidate*, for a site that \
         bundles them for a later verifier). A consumer nobody enumerated is how the \
         four sites arch ruled on became nine here.",
        unexpected.join("\n  ")
    );
    let vanished: Vec<String> = allowed.difference(&consumers).cloned().collect();
    assert!(
        vanished.is_empty(),
        "these files are recorded in `CONSUMERS` and no longer call a locator:\n  {}\n\n\
         Removing an entry is as much a decision as adding one: either the call moved \
         (where to?) or a verification path was deleted. Say which in the commit message.",
        vanished.join("\n  ")
    );
}

/// ⛔ **The detector's positive control.** Without it, a scan whose needles
/// stop matching reports clean — the failure mode recorded in
/// `status_code_vocabulary.rs`'s margin after its `Some((` matcher silently
/// matched nothing because `rustfmt` had broken the shape across lines.
#[test]
fn the_detector_matches_a_reduction_and_ignores_a_sweep() {
    let bypass = r#"
        let sig = entity_entity::signatures_by_signer(included.values(), &t, &s).first();
    "#;
    assert_eq!(
        reductions(bypass).len(),
        1,
        "the detector missed a first-match reduction — it cannot see the defect it exists \
         for, and would report a tree full of them as clean"
    );

    let honest = r#"
        if !entity_handler::any_signature_verifies(included.values(), &t, &s, &id) {
            return Err(ProtocolError::CapabilityInvalid("none verify".into()));
        }
        let all = entity_entity::signatures_by_signer(included.values(), &t, &s);
        let ok = all.into_iter().any(|e| verifies(e));
    "#;
    assert!(
        reductions(honest).is_empty(),
        "the detector fired on a correct call — an over-firing gate gets relaxed, and a \
         relaxed gate is the rule's second death"
    );

    // ⚠ **A reducer in a LATER statement is not this call's business.** Without
    // the statement boundary the window would reach past the semicolon and the
    // gate would fire on unrelated code a few lines down — the shape that gets
    // a gate deleted rather than fixed.
    let unrelated = r#"
        let all = entity_entity::signatures_by_signer(included.values(), &t, &s);
        let name = names.first();
    "#;
    assert!(
        reductions(unrelated).is_empty(),
        "the detector reached past the end of the statement"
    );
}

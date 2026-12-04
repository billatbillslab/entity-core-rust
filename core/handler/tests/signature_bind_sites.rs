//! ⛔ **S-10's rule reaches every bind site, and this is the enforcement
//! point `[MUST]`** (post-`0.8.3.25`, §3.5 *Signature storage*).
//!
//! `entity-core-go`'s lesson from building S-10 (`-06-g` §2.2):
//!
//! > *"Put S-10 where every bind passes, not only at ingest. go's
//! > verify-before-bind at its single tree-bind choke point immediately refused
//! > four of go's own flows. Each filed a signature under the **wrong
//! > signer's** invariant pointer … Expect the same when you build it: a gate
//! > going red on flows that 'passed' is the check starting to work."*
//!
//! This tree had **six** writers of the §3.5 invariant pointer, in three
//! crates — `core/peer` (relay advertise, handler grant), `extensions/role`
//! (startup, derive, delegate), `extensions/capability` (mint),
//! `extensions/handler-ops` and `bindings/sdk` (register). A rule applied at
//! the wire-ingest site alone is a rule with five holes, and **each hole looks
//! like a working feature**: the signature binds, the chain resolves, the test
//! passes. Nothing short of enumerating the writers finds them.
//!
//! ⚠ **This is a grep, and a grep is a weak instrument — so it is written to
//! fail loudly rather than to be clever.** It asserts (a) that the set of
//! files writing an invariant signature pointer is exactly the set recorded
//! here, and (b) that the scan still finds the sites it is supposed to. Both
//! halves matter: without (b) a scan that stops matching prints
//! byte-identically to a clean one, which is the failure mode
//! `status_code_vocabulary.rs` records in its own margin.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// ⭐ **The ONE function that may bind a signature at its invariant pointer.**
const CHOKE_POINT: &str = "bind_verified_signature";

/// Files allowed to name `invariant_signature_path` in a **write** position —
/// i.e. the choke point itself, and nothing else.
///
/// Every other file may *read* the path (resolve a signature), which is not
/// this rule's subject: reading a slot cannot plant anything in it.
/// ⚠ **Empty, and that is not a placeholder.** The choke point itself does
/// *not* match the detector: it computes the path into a local and writes it a
/// few lines later, which is precisely the shape a bypassing site does **not**
/// have. So the allow-list is empty, and the detector's liveness is proved by
/// a positive control instead of by its own implementation —
/// `the_detector_matches_a_bypass_and_ignores_a_read`.
const WRITERS: &[&str] = &[];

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

/// Is this a *write* of a signature pointer — a `set(` whose argument is an
/// `invariant_signature_path(..)` — rather than a read?
///
/// Deliberately crude and deliberately **over**-inclusive: it looks for
/// `.set(` or `.remove(` within a short window before an
/// `invariant_signature_path` mention. A false positive costs one line in
/// `WRITERS`; a false negative costs the rule.
fn write_sites(source: &str) -> usize {
    let source = strip_non_code(source);
    let source = source.as_str();
    let mut n = 0;
    for (idx, _) in source.match_indices("invariant_signature_path") {
        let start = idx.saturating_sub(160);
        let window = &source[start..idx];
        // The last mutating call before the path expression, if any, with no
        // intervening `.get(` (which would mean the path is being read).
        let last_set = window.rfind(".set(").max(window.rfind(".remove("));
        let last_get = window.rfind(".get(");
        if let Some(s) = last_set {
            if last_get.is_none_or(|g| g < s) {
                n += 1;
            }
        }
    }
    n
}

/// Comments and inline `#[cfg(test)]` modules, removed before scanning.
///
/// ⚠ **Both exclusions were earned on the first run of this gate, and both
/// are the same failure.** A file that *documents* the rule quotes the shape
/// the scanner matches, so the two sites this file's own prose added to
/// `extensions/role` were reported as offenders; and `core/peer/src/lib.rs`
/// carries its test module **inline**, so a `.remove()` in a fixture read as
/// production code. `status_code_vocabulary.rs` hit the first of these on its
/// own first run too (*"Not this file. Its own documentation quotes the shapes
/// it matches"*) — which is the argument for making the scanner handle it
/// rather than for writing comments around it.
fn strip_non_code(source: &str) -> String {
    // Inline test modules are conventionally last in the file.
    let code = match source.find("\nmod tests {") {
        Some(i) => &source[..i],
        None => source,
    };
    code.lines()
        .map(|l| {
            let trimmed = l.trim_start();
            if trimmed.starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn only_the_choke_point_binds_a_signature_at_its_invariant_pointer() {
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

    let mut offenders: BTreeSet<String> = BTreeSet::new();
    let mut total_sites = 0usize;
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        // Tests may plant signatures directly — that is how the negative rows
        // in `signature_bind.rs` and `reserved_subtrees.rs` are built, and a
        // rule that forbade it would forbid testing the rule.
        if rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let sites = write_sites(&source);
        if sites == 0 {
            continue;
        }
        total_sites += sites;
        if !WRITERS.contains(&rel.as_str()) {
            offenders.insert(format!("{rel} ({sites} site(s))"));
        }
    }

    // The detector's liveness is asserted by its own positive control, not by
    // a count over the tree — see `the_detector_matches_a_bypass_and_ignores_a_read`.
    // ⚠ **The first version of this gate asserted `total_sites >= 1` "because
    // it must at least match the choke point", and that premise was false**:
    // the choke point binds through a local, so the floor fired on a correct
    // tree. A liveness floor has to be keyed on something that cannot become
    // legitimately zero.
    let _ = total_sites;

    assert!(
        offenders.is_empty(),
        "these files bind or unbind a §3.5 invariant signature pointer directly, \
         bypassing S-10's verify-before-bind:\n  {}\n\n\
         Route them through `entity_handler::{CHOKE_POINT}`. S-10: *a signature is bound \
         at its invariant pointer only after it verifies; a slot holding one that does \
         not verify is reclaimed by one that does; a verified binding is never \
         displaced.* A site that writes the path itself is a site the rule does not \
         reach, and it looks like a working feature — the signature binds, the chain \
         resolves, the test passes.\n\n\
         ⚠ If a site legitimately needs to write there, the question to answer first is \
         whose signature it is binding: go's build of this rule *immediately refused four \
         of its own flows*, each filing a signature under the WRONG signer's pointer.",
        offenders.into_iter().collect::<Vec<_>>().join("\n  ")
    );
}

/// ⛔ **Nothing unbinds a signature.** S-7's `unregister` ruling and S-10
/// together: *"a signature is not authority (markers are), and a verified
/// signature binding is never displaced. An orphaned signature is harmless."*
///
/// Four sites in `extensions/role` and one in `extensions/handler-ops` used
/// to remove signatures as "tree hygiene", and one of them —
/// `unregister` — removed the signature over **whatever token
/// `grants/{pattern}` named at the time**, a path writable by anyone holding a
/// capability on it. The grep above already covers `.remove(`; this test
/// states the rule separately so the reason survives independently of the
/// implementation detail that one scan catches both.
#[test]
fn the_detector_matches_a_bypass_and_ignores_a_read() {
    // `write_sites` counts `.remove(` as a write, so a re-introduced unbind
    // fails the test above. This row documents that and pins the behaviour of
    // the detector, so a future narrowing of `write_sites` to `.set(` only
    // fails here rather than silently reopening the unbind path.
    let faked = r#"
        self.location_index
            .remove(&invariant_signature_path(&self.local_peer_id, &h));
    "#;
    assert_eq!(
        write_sites(faked),
        1,
        "an unbind MUST count as a write site: `unregister` removed the signature over \
         whatever token `grants/{{pattern}}` happened to name, and that path is writable \
         by anyone holding a capability on it"
    );

    let read_only = r#"
        let sig_hash = self.location_index.get(&invariant_signature_path(pid, &h))?;
    "#;
    assert_eq!(
        write_sites(read_only),
        0,
        "control: RESOLVING a signature is not this rule's subject — reading a slot \
         cannot plant anything in it, and a detector that flagged reads would be \
         switched off within a week"
    );
}

/// ⛔ **A SIGNER-HASH EQUALITY IS A CLAIM ABOUT TWO IDENTITY *ENTITIES*, AND IS
/// NEVER THE QUESTION *IS THIS THE SAME PEER* `[MUST]`** (F167; go `-21-a`
/// R-1; keystone `-21-a` §4's F173).
///
/// ⭐ **Earned twice in one tree, in one session, and the second was found by
/// go's wire row after go had read our source and called the site
/// conforming.** *"The occupant verifies"* is one rule §3.5 gives a name to,
/// and this tree stated it in **two** places:
///
/// | | what it read | what it answered |
/// |---|---|---|
/// | `signature_bind.rs` | `existing_sig.signer == sig.signer` | a verified occupant was `Reclaimed` |
/// | `core/tree` D-17 arm 4 | `occupant.signer == sig.signer` | a `tree:put` at a held slot answered **`200`**, want `400 signature_path_conflict` |
///
/// Both are the same mistake: **§1.5's two questions**. A slot is keyed on a
/// **peer-id**, and a peer-id is derived from a key — so the same key under a
/// second `system/peer` (one extra data member) is a different signer *hash*
/// that derives the *same* peer-id. Comparing hashes asks *is this the same
/// identity entity*; the slot asks *is this the same peer*. Fixing one and not
/// the other is `AGENTS.md`'s **one value, every consumer** with the arrow
/// turned: one rule, every statement.
///
/// **The rule now has one statement**
/// (`entity_handler::occupant_verifies_at_slot`), and this is what keeps it
/// that way. Every remaining `.signer ==` is a *filter by a signer the caller
/// named*, which is a different question and a correct one.
#[test]
fn a_signer_hash_equality_is_named_and_says_which_question_it_asks() {
    /// Each production site that compares a `signer` hash, and the question it
    /// asks. ⛔ **An entry here is a claim that the site wants two identity
    /// ENTITIES to match — not two peers.** A site judging a slot, an
    /// occupant, or "did this peer sign it" does not belong on this list; it
    /// belongs in `occupant_verifies_at_slot` or `any_signature_verifies`.
    const ALLOWED: &[(&str, &str)] = &[
        (
            "extensions/quorum/src/helpers.rs",
            "filters `included` to the signer the CALLER named, then verifies every \
             survivor (§4.1 K-of-N) — the signer hash is the caller's own input",
        ),
        (
            "extensions/attestation/src/helpers.rs",
            "the same filter for a §4.2 constituent",
        ),
        (
            "extensions/storage-substitute-sources/src/verify.rs",
            "the same filter for a source entry's signature",
        ),
        (
            "core/protocol/src/response.rs",
            "§3a: the responder's identity entity is known exactly — we resolved it at \
             `authenticate` — so *this entity* is the question being asked",
        ),
    ];

    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan has stopped looking at the tree"
    );

    let mut found: BTreeSet<String> = BTreeSet::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        // Not this file (its own prose quotes the shape), not the one function
        // that is allowed to answer the question, and not a `tests/` tree —
        // an adversarial row builds these comparisons on purpose.
        if rel.ends_with("tests/signature_bind_sites.rs")
            || rel.ends_with("core/handler/src/signature_bind.rs")
            || rel.contains("/tests/")
        {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let code = strip_non_code(&source);
        if code.contains(".signer ==") || code.contains("signer == sig.signer") {
            found.insert(rel);
        }
    }

    let allowed: BTreeSet<String> = ALLOWED.iter().map(|(f, _)| (*f).to_string()).collect();
    let unexpected: Vec<String> = found.difference(&allowed).cloned().collect();
    assert!(
        unexpected.is_empty(),
        "these files compare a `signer` hash and are not recorded:\n  {}\n\n\
         Say which question the site asks. If it is *did this peer sign it* or *does \
         the occupant of this slot verify*, the comparison is the F167 defect: the same \
         key under a second `system/peer` derives the same peer-id under a different \
         content hash, so the equality is false for a signature by the very peer the \
         slot belongs to. Call `entity_handler::occupant_verifies_at_slot` or \
         `entity_handler::any_signature_verifies` instead.",
        unexpected.join("\n  ")
    );

    // Both directions, as every gate in this tree does: an entry that stops
    // matching is a decision, and a detector that stops matching is a false
    // clean.
    let vanished: Vec<String> = allowed.difference(&found).cloned().collect();
    assert!(
        vanished.is_empty(),
        "these files are recorded here and no longer compare a signer hash:\n  {}\n\n\
         Either the comparison moved (where to?) or the detector broke — and the second \
         prints identically to a clean tree.",
        vanished.join("\n  ")
    );
}

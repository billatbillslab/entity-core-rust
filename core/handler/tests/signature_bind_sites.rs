//! ⛔ **A signature reaches an invariant pointer only through `keep`, and this
//! is the enforcement point `[MUST]`** (post-`0.8.3.30` C §2 item 3c;
//! companion DRAFT 8 item 6: *"an extension stores a signature at an invariant
//! pointer only through `system/signature:keep`, its own signatures included,
//! and declares no scope that writes under any `system/signature/` path"*).
//!
//! This file used to enforce S-10's bind choke point, `bind_verified_signature`
//! (*"bound only after it verifies; a verified binding is never displaced"*).
//! C withdrew the permanence and the write rule and put ONE operation in their
//! place, so the rule this gate keeps is the same shape with a new name: every
//! writer of a §3.5 pointer goes through `entity_handler::keep_signature` (or
//! one of its `keep_*` entry points), which verifies under the identity the
//! signature's `signer` names and stores only over a target this peer holds.
//!
//! ⛔ **The first version of this gate was blind to seven writers**, found by
//! the C sweep (2026-10-29): it matched `.set(` or `.remove(` within 160
//! characters BEFORE an `invariant_signature_path(` mention, so it could not
//! see `set_with_context(`, `put_at(`, a registry's own
//! `signature_pointer_path(`, a `format!`-built `"/{}/system/signature/{}"`,
//! or a path computed into a local and written lines later. That is
//! `AGENTS.md`'s *"a gate is only as wide as the shapes in it"*, and the
//! symptom was this gate passing while `extensions/identity`, `handler-ops`,
//! `registry` (twice), `published_root`, `cmd/entity-peer` and two SDK sites
//! wrote pointers directly — one of them unverified data from a bundle.
//!
//! ⚠ **This is a grep, and a grep is a weak instrument — so it is written to
//! fail loudly rather than to be clever.** It asserts (a) that the set of
//! files writing a signature pointer is exactly the set recorded here, and (b)
//! that the scan still finds every shape it is supposed to (the positive
//! control). Without (b) a scan that stops matching prints byte-identically to
//! a clean one.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// ⭐ **The ONE function that may store a signature at its invariant pointer.**
const KEEP: &str = "keep_signature";

/// Files allowed to WRITE a signature pointer — `keep` itself, and nothing
/// else.
const WRITERS: &[(&str, &str)] = &[(
    "core/handler/src/signature.rs",
    "`keep_signature_via` — the pointer write at the end of `keep`'s ordered checks",
)];

/// Expressions that name a §3.5 signature pointer.
const POINTER_SHAPES: &[&str] = &[
    "invariant_signature_path(",
    "signature_pointer_path(",
    "/system/signature/",
];

/// Calls that write (or unbind) a tree path.
const WRITE_CALLS: &[&str] = &[
    ".set(",
    ".remove(",
    "set_with_context(",
    // Item 34's carrying write (a sync's merge): a new carrier owes its
    // shape here in the same edit, and `set_with_context(` does not match it.
    "set_with_context_carrying(",
    "remove_with_context(",
    "put_at(",
    "compare_and_swap(",
    "compare_and_create(",
    // Step 4's awaited writes (PLAN-2026-11-18-a): each is a new carrier,
    // and none of the shapes above matches it (`.set(` is not `.set_async(`).
    "set_async(",
    "set_carrying_async(",
    "remove_async(",
    "compare_and_swap_async(",
    "compare_and_create_async(",
    "compare_and_remove_async(",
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

/// How many places in `source` WRITE a signature pointer.
///
/// Two shapes, both deliberately **over**-inclusive (a false positive costs
/// one line in `WRITERS`; a false negative costs the rule):
///
/// 1. **inline** — a write call within a short window before a pointer
///    expression, with no intervening `.get(`;
/// 2. **through a local** — `let x = <pointer expression>` and, anywhere
///    later in the file, a write call whose first argument is `x` or `&x`.
fn write_sites(source: &str) -> usize {
    let source = strip_non_code(source);
    let source = source.as_str();
    let mut n = 0;
    for shape in POINTER_SHAPES {
        for (idx, _) in source.match_indices(shape) {
            let start = idx.saturating_sub(160);
            let window = &source[start..idx];
            let last_write = WRITE_CALLS.iter().filter_map(|c| window.rfind(c)).max();
            let last_get = window.rfind(".get(");
            if let Some(w) = last_write {
                // A write whose argument list is still open at the shape.
                let opened = &window[w..];
                if last_get.is_none_or(|g| g < w)
                    && opened.matches('(').count() > opened.matches(')').count()
                {
                    n += 1;
                }
            }
        }
    }
    // `let x = …;` statements, which `rustfmt` breaks across lines.
    for (idx, _) in source.match_indices("let ") {
        let rest = &source[idx + 4..];
        let Some(eq) = rest.find('=') else { continue };
        let Some(semi) = rest[eq..].find(';') else {
            continue;
        };
        let ident = rest[..eq].trim().trim_start_matches("mut ");
        let ident = ident.split(':').next().unwrap_or("").trim();
        let rhs = &rest[eq..eq + semi];
        if ident.is_empty()
            || !ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || !POINTER_SHAPES.iter().any(|p| rhs.contains(p))
        {
            continue;
        }
        for call in WRITE_CALLS {
            for arg in [
                format!("{call}&{ident}"),
                format!("{call}{ident},"),
                format!("{call}{ident})"),
            ] {
                n += source.matches(arg.as_str()).count();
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
fn only_keep_writes_a_signature_at_its_invariant_pointer() {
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

    let writers: BTreeSet<&str> = WRITERS.iter().map(|(f, _)| *f).collect();
    let mut offenders: BTreeSet<String> = BTreeSet::new();
    let mut seen_writers: BTreeSet<String> = BTreeSet::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        // Tests may write pointers directly — that is how a junk occupant or
        // a relabel is planted, and a rule that forbade it would forbid
        // testing the read recipe. Not this file either: its prose quotes the
        // shapes.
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
        if writers.contains(rel.as_str()) {
            seen_writers.insert(rel);
        } else {
            offenders.insert(format!("{rel} ({sites} site(s))"));
        }
    }

    assert!(
        offenders.is_empty(),
        "these files write a §3.5 signature pointer directly, bypassing `keep`:\n  {}\n\n\
         Route them through `entity_handler::{KEEP}` (or `keep_with_identity`, \
         `keep_ahead`, `keep_chain`). Companion DRAFT 8 item 6: \
         *an extension stores a signature at an invariant pointer only through \
         `system/signature:keep`, its own signatures included*. `keep` verifies under \
         the identity the signature's `signer` names, stores it at THAT signer's \
         pointer, and refuses a target this peer does not hold — a direct write does \
         none of the three, and looks like a working feature.",
        offenders.into_iter().collect::<Vec<_>>().join("\n  ")
    );
    let vanished: Vec<&str> = writers
        .iter()
        .filter(|w| !seen_writers.contains(**w))
        .copied()
        .collect();
    assert!(
        vanished.is_empty(),
        "these files are recorded as the pointer's writer and the scan no longer finds \
         a write in them:\n  {}\n\nEither `keep` moved (where to?) or the detector broke \
         — and the second prints identically to a clean tree.",
        vanished.join("\n  ")
    );
}

/// How many calls in `source` keep a signature over a statement the caller has
/// ALREADY bound.
fn bind_then_keep_sites(source: &str) -> usize {
    strip_non_code(source)
        .matches("keep_bound_statement(")
        .count()
}

/// ⛔ **A statement is not reachable before it is verifiable `[MUST]`**
/// (companion DRAFT 9 item 6; items 21, 22 and 25: *"retain, keep, bind,
/// release"*). `keep_bound_statement` is, by its contract, a keep over a
/// statement its caller has already bound — the reversed order, in which a
/// reader can see the statement and `404` on its signature. Every keeper of
/// this tree's own statements called it (2026-11-02: ATTESTATION's create,
/// IDENTITY's peer-to-controller cap, ROLE's three role-derived caps,
/// handler-ops' and the peer's and the SDK's handler grants, REGISTRY's holder
/// cache and the CLI's issuer), and each now keeps ahead under a window
/// (`keep_ahead`) and binds after. **No call site remains, and this keeps it
/// that way**: a writer that binds first and keeps after cannot be told from
/// a correct one by any wire row (§4's *"no knob exists"*), so the order is
/// gated on the shape of the code.
#[test]
fn no_keeper_binds_its_statement_before_keeping_it() {
    assert_eq!(
        bind_then_keep_sites("entity_handler::keep_bound_statement(\n    &sig,"),
        1,
        "positive control: the detector must see a call"
    );
    assert_eq!(
        bind_then_keep_sites("// entity_handler::keep_bound_statement(&sig,"),
        0,
        "control: a comment is not a call"
    );
    let root = repo_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(files.len() > 100, "the scan stopped looking at the tree");
    let offenders: Vec<String> = files
        .iter()
        .filter_map(|path| {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            if rel == "core/handler/src/signature.rs"
                || rel.contains("/tests/")
                || rel.ends_with("tests.rs")
            {
                return None;
            }
            let n = bind_then_keep_sites(&std::fs::read_to_string(path).ok()?);
            (n > 0).then(|| format!("{rel} ({n} call(s))"))
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "these files keep a signature AFTER binding the statement it signs:\n  {}\n\n\
         Keep first, under a window that holds the statement until its binding does \
         (`entity_handler::keep_ahead` with a local `entity_store::Retentions`), then \
         bind — retain, keep, bind, release (companion DRAFT 9 item 6). A stored \
         authority keeps under its bound generation (`Retentions::begin_bound`).",
        offenders.join("\n  ")
    );
}

/// The detector's liveness, by positive control: every shape the first
/// version of this gate could not see, plus the two it could. ⛔ **A writer
/// that rebinds or UNBINDS a signature is a write**: C says no operation
/// removes a kept signature at a keeper's request.
#[test]
fn the_detector_matches_every_write_shape_and_ignores_a_read() {
    for (label, faked) in [
        ("set", "self.location_index.set(&invariant_signature_path(&pid, &h), sig);"),
        ("remove", "self.location_index\n    .remove(&invariant_signature_path(&self.local_peer_id, &h));"),
        ("set_with_context", "let _ = li.set_with_context(\n    &invariant_signature_path(&self.peer_id, &hash),\n    sig_hash,\n    ctx,\n);"),
        ("put_at", "self.put_at(&invariant_signature_path(&self.local_peer_id, &g), sig)"),
        ("registry's own path fn", "li.set(&signature_pointer_path(registry, target), h);"),
        ("format!-built path", "li.set(&format!(\"/{}/system/signature/{}\", pid, hex), h);"),
        ("through a local", "let sig_path = format!(\"/{}/system/signature/{}\", pid, hex);\nlet x = 1;\nself.location_index.set(&sig_path, sig_hash);"),
        ("through a local, put_at", "let sig_qualified =\n    entity_hash::invariant_signature_path(&self.local_peer_id, &g);\nself.put_at(&sig_qualified, e)"),
    ] {
        assert!(write_sites(faked) >= 1, "the detector must see the {label} shape");
    }

    let read_only = r#"
        let sig_hash = self.location_index.get(&invariant_signature_path(pid, &h))?;
    "#;
    assert_eq!(
        write_sites(read_only),
        0,
        "control: RESOLVING a signature is not this rule's subject — reading a pointer \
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
    // `extensions/attestation`, `extensions/quorum` and
    // `extensions/storage-substitute-sources` left this list on 2026-10-29:
    // each read moved to `entity_handler::signer_signed` /
    // `pointer_signature_verifies` (post-`0.8.3.30` companion items 1, 19),
    // where `included` is located by its fields through the plural locator
    // and the pointer compares NO field.
    const ALLOWED: &[(&str, &str)] = &[(
        "core/protocol/src/response.rs",
        "§3a: the responder's identity entity is known exactly — we resolved it at \
             `authenticate` — so *this entity* is the question being asked",
    )];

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
            || rel.ends_with("core/handler/src/signature.rs")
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

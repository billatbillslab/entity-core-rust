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
        "core/handler/src/signature.rs",
        "defines the predicate over them, and `keep_chain` keeps every located candidate it can",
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
        "extensions/attestation/src/handler.rs",
        "`:create` keeps the entitled signer's carried signatures — every located candidate is handed to `keep`, which verifies it",
    ),
    (
        "extensions/quorum/src/handler.rs",
        "`:update` / `:publish` keep each entitled signer's carried signatures, and its sync keeper the same for a synced event — every located candidate is handed to `keep`, which verifies it (companion items 23 and 34, 2026-11-02)",
    ),
    (
        "extensions/identity/src/sync_keeper.rs",
        "the sync keeper keeps each entitled signer's carried signature over a synced identity statement — every located candidate is handed to `keep`, which verifies it (companion item 34, 2026-11-02)",
    ),
    (
        "extensions/capability/src/lib.rs",
        "bundles a carried parent-link signature only once it verifies under the granter (each candidate is verified; the first that verifies is carried)",
    ),
    // `extensions/attestation` and `extensions/quorum` left this list on
    // 2026-10-29: the call MOVED to `entity_handler::signer_signed` (post-
    // `0.8.3.30` companion item 1), which reads `included` through the plural
    // locator inside `core/handler/src/signature.rs` and the pointer with no
    // field compared. Their private copies — a scan of every peer's pointer
    // comparing `signer`, and an Ed25519-only verify — were deleted.
];

/// ⛔ **THE ENTITY KINDS A FRAME'S `included` MAY CARRY MORE THAN ONE OF, AND
/// WHOSE CHOICE DECIDES AUTHORITY.** The two detectors below share this list,
/// and **a gate is only as wide as the shapes in it** (`AGENTS.md`).
///
/// ⚠ **It held only the identity needles, and that is exactly how F160's
/// THIRD spelling got past it** (go `-20-a` §2, R-20-1). `accept_reentry_grant`
/// read `included.values().find(|e| e.entity_type == TYPE_CAP_TOKEN)` — a
/// first match in content-hash order over an attacker-writable map, picking
/// the **capability** this connection's originating authority comes from — and
/// every detector in this file read it as clean, because a capability token is
/// not an identity. The sibling spelling on the minting side (*exactly one or
/// refuse*, written as a loop with a second-hit guard) was invisible twice
/// over.
///
/// The question is not *is this an identity*. It is **does the sender choose
/// which entity this check runs on**, and a planted entity of any kind the
/// frame may carry several of answers it the same way.
const CHOSEN_BY_TYPE: &[&str] = &[
    "TYPE_PEER",
    "canonical_peer_id(",
    "peer_id_of(",
    "TYPE_CAP_TOKEN",
    "TYPE_SIGNATURE",
];

/// ⛔ **THE SHAPE THE SCAN ABOVE CANNOT SEE: A CANDIDATE SELECTED ONE STEP
/// *ABOVE* THE VERIFY** (post-`0.8.3.29` F160).
///
/// > go, `ROUTING-2026-10-19-b` §4: *"go's signature loop was already
/// > any-candidate. The defect was one step earlier: go took the **first**
/// > included `system/peer` that derives to the proof's peer_id and judged
/// > only that one. … **A sweep that looks for 'verify, then return on
/// > failure' does not see this, and go's own AST gate did not.** Ask of every
/// > F160 site: is anything selected before the verify runs?"*
///
/// ⭐ **Asked of this tree, the answer was yes, at
/// `connection::presented_credential_relaxes_peers`.** It picked the first
/// `system/peer` in the chain bundle deriving to the target and verified the
/// chain under that one hash. Two `system/peer`s with the **same key** and one
/// extra data member derive to the same `peer_id` under different content
/// hashes; the bundle is a `BTreeMap` with the wire's `included` merged in, so
/// a ground decoy sorts first **deterministically** and a correctly-minted
/// target-issued credential is refused every time. Every signature-shaped
/// sweep in this file read that site as clean, because the selection was not
/// of a signature.
///
/// **What this detects:** a first-match reduction (`.find(`) over a collection
/// in a statement that also names one of [`CHOSEN_BY_TYPE`]. It is
/// **over**-inclusive on purpose — a false positive costs one line in
/// `IDENTITY_SELECTIONS`; a false negative costs the rule.
fn identity_first_match_sites(source: &str) -> Vec<String> {
    let code = strip_comments(&strip_test_modules(source));
    let mut found = Vec::new();
    for (idx, _) in code.match_indices(".find(") {
        // The statement this `.find(` belongs to. ⚠ **Both bounds include
        // `}`**, and that is not tidiness: a `.find(…)` written as a function's
        // tail expression has no trailing `;`, so a window bounded only by `;`
        // runs on into the NEXT function and matches on its identifiers. That
        // false positive is how this detector first presented — §4.5's
        // hash-format negotiation, flagged because a `check_response_hello_peer_id`
        // thirty lines below fell inside its window.
        let start = code[..idx]
            .rfind([';', '{', '}'])
            .map(|i| i + 1)
            .unwrap_or(0);
        let end = code[idx..]
            .find([';', '}'])
            .map(|i| idx + i)
            .unwrap_or(code.len());
        let stmt = &code[start..end];
        if CHOSEN_BY_TYPE.iter().any(|needle| stmt.contains(needle)) {
            found.push(stmt.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    found
}

/// Files permitted to select an identity by first match, each with the reason
/// it is not F160. **An entry here is a claim that the selection cannot be
/// steered by anyone who can write the set.**
///
/// ⚠ **Empty is the correct state, and it is the state after
/// post-`0.8.3.29`.** The list exists so that a *principled* first match —
/// should one ever be needed — is a decision somebody writes down, rather than
/// a line nobody is asked about. The three sites that looked like candidates
/// are not reductions at all: `verify.rs`'s two and
/// `extensions/capability`'s resolve an identity **by the hash the signed
/// token names** (`granter`, `grantee`), so there is one entity and no
/// selection.
const IDENTITY_SELECTIONS: &[(&str, &str)] = &[];

/// ⛔ **F160'S THIRD SHAPE — *EXACTLY ONE OR REFUSE*, WHICH IS A SELECTION
/// FAILURE IN THE OTHER DIRECTION** (post-`0.8.3.29` **DRAFT 2** item 3, go
/// `R-2`).
///
/// ⭐ **This detector exists because the gate above was clean and the defect was
/// live.** §4.7's identity check did not `.find()` anything — it called a
/// `sole_*` helper that **refused a frame carrying more than one**
/// `system/peer`. So:
///
/// - `identity_first_match_sites` looks for a **pick** and sees nothing;
/// - `reductions` looks for a plural locator reduced to one and sees nothing;
/// - and the behaviour is still *the sender chooses the outcome* — it just
///   chooses **denial** instead of which candidate gets judged. One planted
///   entity ends every handshake.
///
/// `AGENTS.md`'s rule, earned again: **a gate is only as wide as the shapes in
/// it, and a new carrier is invisible rather than noisy.** The shape owed this
/// scanner a line, and the symptom of its absence was the gate *passing*.
///
/// **What this detects:** a `sole_`/`exactly_one_` style reduction in a
/// statement that also names an identity type. Over-inclusive on purpose, same
/// bargain as the sibling detectors.
fn identity_sole_of_type_sites(source: &str) -> Vec<String> {
    const SOLE: &[&str] = &[
        "sole_included_of_type(",
        "sole_of_type(",
        "exactly_one_of_type(",
    ];
    let code = strip_comments(&strip_test_modules(source));
    let mut found = Vec::new();
    for needle in SOLE {
        for (idx, _) in code.match_indices(needle) {
            // The statement, bounded both ways by `;`/`{`/`}` — a tail
            // expression has no trailing `;`, the same false positive
            // `identity_first_match_sites` records in its own margin.
            let start = code[..idx]
                .rfind([';', '{', '}'])
                .map(|i| i + 1)
                .unwrap_or(0);
            let end = code[idx..]
                .find([';', '}'])
                .map(|i| idx + i)
                .unwrap_or(code.len());
            let stmt = &code[start..end];
            if CHOSEN_BY_TYPE.iter().any(|n| stmt.contains(n)) {
                found.push(stmt.split_whitespace().collect::<Vec<_>>().join(" "));
            }
        }
    }
    found
}

/// Files permitted to require *exactly one* of an identity type, each with the
/// reason the spec says so.
///
/// ⚠ **Empty is the correct state.** The one `sole_*` call this tree keeps is
/// over the **session-proof**, where §4.4 does say *exactly one* — and
/// `TYPE_SESSION_PROOF` is not an identity, so it never reaches this detector.
/// The §4.7 `system/peer` call that used to be here is **deleted**: §4.4 says
/// nothing like that about `system/peer`, and DRAFT 2 item 3 makes the check a
/// quantifier over every candidate.
const IDENTITY_SOLE_OF_TYPE: &[(&str, &str)] = &[];

/// Sites that choose an **authority-bearing** entity by type, each with the
/// reason the sender cannot steer it.
///
/// ⛔ **Keyed on `(file, fragment)`, not on the file**, and that is the point:
/// `connection.rs` is nine thousand lines and held BOTH the defect and this
/// entry. A file-level allowance would have signed off the next by-type pick
/// in it, unread — which is how an allow-list becomes the hole.
const AUTHORITY_SELECTIONS: &[(&str, &str, &str)] = &[(
    "core/peer/src/connection.rs",
    "placeholder_cap",
    "`auth_response` is the authenticate response THIS peer just built, three lines up \
     — not an inbound frame — so there is nothing for a sender to plant in. The value \
     is also a placeholder the reentry path never reads: dispatch always supplies the \
     explicit §7a.2a cap. ⚠ If this ever reads an envelope that arrived, it is F160 \
     and this entry is wrong.",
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
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// ⛔ **`#[cfg(test)] mod … { … }` removed before the F160 detectors run, by
/// brace counting — and this is a SCOPE DECISION, written down because a
/// scanner that quietly stops looking somewhere prints byte-identically to a
/// clean one.**
///
/// A row that drives F160 has to **build** the attack: a planted decoy, and
/// usually the very expression the fix deleted, asserted as the row's
/// precondition (*"the planted token sorts first, so a by-type first match
/// picks it"*). Those are the defect's shape by necessity. Leaving them in
/// means ten allow-list entries that grow with every new adversarial row, and
/// an allow-list nobody can read is the relaxation that kills the rule.
///
/// ⚠ **It takes nothing away that was being caught.** With test code included
/// and only the identity needles, this tree's pick set was **empty** — so the
/// exclusion hides no site that exists today, and the control test below pins
/// that both halves still match what they are for. What it does narrow is a
/// hypothetical: a production path that moves *into* a `#[cfg(test)]` module.
/// Nothing can, and stay reachable.
///
/// Brace counting rather than *"from the first `#[cfg(test)]` to EOF"*: this
/// tree has five test modules inside `connection.rs` alone, with code between
/// them, and a cut-to-EOF rule would silently drop a thousand live lines.
fn strip_test_modules(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(idx) = rest.find("#[cfg(test)]") {
        let (before, after) = rest.split_at(idx);
        // Only a `mod` block is a region; `#[cfg(test)]` on a single item is
        // left alone, and the scan still reads it.
        let Some(brace) = after.find('{') else {
            out.push_str(rest);
            return out;
        };
        if !after[..brace].contains("mod ") {
            out.push_str(&rest[..idx + "#[cfg(test)]".len()]);
            rest = &rest[idx + "#[cfg(test)]".len()..];
            continue;
        }
        out.push_str(before);
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in after.char_indices().skip(brace) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        match end {
            Some(e) => rest = &after[e..],
            // Unbalanced: stop stripping rather than swallow the rest of the
            // file, which would be the scan going blind.
            None => {
                out.push_str(after);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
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
    // ⚠ **NOT `strip_test_modules`.** That exclusion is the F160 detectors'
    // scope decision, earned by their widened needles; applying it here would
    // quietly take F159's reduction scan off the test modules it covers today,
    // which is the *"a widening can silently narrow"* failure in `AGENTS.md`.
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
    // ⛔ **F160's second half — the selection above the verify.** Collected in
    // the same pass; see `identity_first_match_sites` for why a signature
    // sweep is structurally blind to it.
    let mut identity_picks: BTreeSet<String> = BTreeSet::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        // Integration-test files are test code, exactly as a `#[cfg(test)]
        // mod` is — `strip_test_modules`'s margin carries the whole scope
        // decision and the evidence that it hides nothing live. Four of this
        // tree's `tests/*.rs` build a frame and then pick a signature out of
        // it by type, which is the row doing its job.
        if rel.contains("/tests/") {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        for stmt in identity_first_match_sites(&source) {
            identity_picks.insert(format!("{rel}: {stmt}"));
        }
        for stmt in identity_sole_of_type_sites(&source) {
            identity_picks.insert(format!("{rel}: {stmt}"));
        }
    }
    // Both allow-lists feed one verdict: the two detectors answer the same
    // question — *does the sender decide the outcome of this identity check?*
    // — and a reader should not have to work out which one fired to know that.
    let identity_allowed: BTreeSet<String> = IDENTITY_SELECTIONS
        .iter()
        .chain(IDENTITY_SOLE_OF_TYPE.iter())
        .map(|(f, _)| (*f).to_string())
        .collect();
    let site_allowed = |s: &str| {
        let (file, stmt) = s.split_once(": ").unwrap_or((s, ""));
        identity_allowed.contains(file)
            || AUTHORITY_SELECTIONS
                .iter()
                .any(|(f, fragment, _)| *f == file && stmt.contains(fragment))
    };
    let unexpected_picks: Vec<String> = identity_picks
        .iter()
        .filter(|s| !site_allowed(s))
        .cloned()
        .collect();
    assert!(
        unexpected_picks.is_empty(),
        "an IDENTITY is selected by first match, and a verify runs on the one \
         selected:\n  {}\n\n\
         This is F160 one step above the signature loop, which is where go found it and \
         where every signature-shaped sweep in this file is blind. Two `system/peer` \
         entities with the same `public_key` and `key_type` derive to the SAME `peer_id` \
         under DIFFERENT content hashes — one extra data member is enough — so \
         `.find(derives to the peer I want)` is a choice the sender makes, and a \
         `BTreeMap` makes it deterministically. Try every candidate and accept if ANY \
         verifies, or address the identity by a hash that something signed.\n\n\
         If the site is principled, add it to `IDENTITY_SELECTIONS` with the reason.",
        unexpected_picks.join("\n  ")
    );
    // The same both-directions pin the consumers get: an entry that stops
    // matching is a decision too.
    let vanished_picks: Vec<String> = identity_allowed
        .iter()
        .filter(|f| {
            !identity_picks
                .iter()
                .any(|s| s.starts_with(&format!("{f}:")))
        })
        .cloned()
        .collect();
    assert!(
        vanished_picks.is_empty(),
        "these files are pinned in `IDENTITY_SELECTIONS` and no longer first-match an \
         identity:\n  {}\n\n\
         Either the selection was fixed (delete the entry, in this edit) or it moved. \
         Say which.",
        vanished_picks.join("\n  ")
    );
    // The same pin for the authority list. ⚠ **A false GONE is the shape this
    // catches:** an entry that stops matching because the *detector* broke
    // reads exactly like one that stops matching because the site was fixed.
    let vanished_authority: Vec<&str> = AUTHORITY_SELECTIONS
        .iter()
        .filter(|(f, fragment, _)| {
            !identity_picks.iter().any(|s| {
                let (file, stmt) = s.split_once(": ").unwrap_or((s.as_str(), ""));
                file == *f && stmt.contains(fragment)
            })
        })
        .map(|(_, fragment, _)| *fragment)
        .collect();
    assert!(
        vanished_authority.is_empty(),
        "these sites are pinned in `AUTHORITY_SELECTIONS` and the detector no longer \
         finds them:\n  {}\n\n\
         Either the pick was removed (delete the entry, in this edit) or the DETECTOR \
         stopped matching — and the second prints identically to a clean tree.",
        vanished_authority.join("\n  ")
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

/// ⛔ **The third shape's own witness — because the gate was GREEN while §4.7
/// was live, and a detector added without one is the same silence again.**
///
/// The input is the exact statement this tree shipped: a `sole_*` helper over
/// `TYPE_PEER`, refusing a frame that carries two. Nothing in
/// `identity_first_match_sites` or `reductions` matches it, which is why both
/// are asserted blind here — that pair of negative assertions is the record of
/// *why* a third detector exists, and it is what would redden if someone
/// widened one of the first two and deleted this one as redundant.
#[test]
fn the_sole_of_type_detector_sees_what_the_first_match_detector_cannot() {
    let refuses_two = r#"
        let peer_entity = sole_included_of_type(envelope, entity_types::TYPE_PEER)?;
    "#;
    assert_eq!(
        identity_sole_of_type_sites(refuses_two).len(),
        1,
        "the third detector missed *exactly one or refuse* over an identity type — the \
         shape that was live at §4.7 while this whole file read clean"
    );
    assert!(
        identity_first_match_sites(refuses_two).is_empty() && reductions(refuses_two).is_empty(),
        "one of the first two detectors now covers this shape, so the third is \
         redundant — check that before deleting it, and keep ONE witness either way"
    );

    // §4.4 does say *exactly one* session-proof, and a proof is not an
    // identity: the helper is right there and must not fire.
    let proof = r#"
        let proof_entity = sole_included_of_type(envelope, TYPE_SESSION_PROOF)?;
    "#;
    assert!(
        identity_sole_of_type_sites(proof).is_empty(),
        "the detector fired on the session-proof call, which §4.4 licenses — an \
         over-firing gate gets relaxed, and a relaxed gate is the rule's second death"
    );
}

/// ⛔ **The widened needle's positive control — the exact line this tree ran
/// until `accept_reentry_grant` was fixed** (F160's third spelling, go
/// `-20-a` §3, R-20-1).
///
/// ⭐ **Written because the gate was GREEN while the defect was live.** The
/// detectors read `.find(` and `sole_*` against *identity* needles, and the
/// entity being chosen out of an attacker-writable `included` was a
/// **capability token** — so every sweep in this file reported clean on a
/// first match that decided which authority this connection would hold. A
/// gate is only as wide as the shapes in it, and the symptom of the missing
/// shape was the gate passing.
#[test]
fn the_detector_sees_an_authority_chosen_by_type_not_only_an_identity() {
    let was_live = r#"
        let cap = match envelope
            .included
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        {
            Some(c) => c.clone(),
            None => return,
        };
    "#;
    assert_eq!(
        identity_first_match_sites(was_live).len(),
        1,
        "the detector missed a capability chosen by type out of `included` — it is the \
         line go removed from `AcceptReentryGrant` and the one this tree ran, and a \
         scanner that cannot see it reports the defect as clean"
    );

    // The minting side's spelling of the same choice: *exactly one or refuse*,
    // written as a loop with a second-hit guard. Neither detector sees a loop,
    // which is why `reentry_grant_cap` reads the root instead — recorded here
    // so the next reader knows the gap is known and closed by construction,
    // not by this grep.
    let fixed = r#"
        let cap = crate::remote::reentry_grant_cap(envelope)?;
    "#;
    assert!(
        identity_first_match_sites(fixed).is_empty()
            && identity_sole_of_type_sites(fixed).is_empty(),
        "the detector fired on the fix — an over-firing gate gets relaxed, and a relaxed \
         gate is the rule's second death"
    );
}

/// ⛔ **`strip_test_modules` must remove a test module and KEEP what follows
/// it.** A stripper that ran to EOF would take a thousand live lines of
/// `connection.rs` with it and the scan would print clean.
#[test]
fn stripping_test_modules_keeps_the_code_between_them() {
    let source = r#"
fn production_one() { let a = pick(TYPE_CAP_TOKEN); }

#[cfg(test)]
mod tests {
    fn a_row() { let decoy = things.find(|e| e.entity_type == TYPE_CAP_TOKEN); }
}

fn production_two() { let b = other(TYPE_PEER); }

#[cfg(test)]
mod more_tests {
    fn another_row() { let d = things.find(|e| e.entity_type == TYPE_SIGNATURE); }
}

fn production_three() {}
"#;
    let stripped = strip_test_modules(source);
    for kept in ["production_one", "production_two", "production_three"] {
        assert!(
            stripped.contains(kept),
            "`{kept}` was dropped — the stripper is eating live code, and the scan then \
             reports a tree it never read as clean"
        );
    }
    for gone in ["a_row", "another_row"] {
        assert!(
            !stripped.contains(gone),
            "`{gone}` survived — the exclusion this file documents is not happening"
        );
    }
    assert!(
        identity_first_match_sites(source).is_empty(),
        "the adversarial rows inside the test modules reached the detector"
    );
}

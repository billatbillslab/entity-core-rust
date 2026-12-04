//! ⭐ **EVERY CAPABILITY THIS TREE CONSTRUCTS IS CLASSIFIED AGAINST THE SEAM
//! CLAUSE, and a new one fails the build until somebody classifies it** (§7
//! rev 10; `A-R10-1`).
//!
//! §7's gate admits a chain whose **root** names a `system/validate/`
//! handler. That one sentence makes **every root a peer mints part of the
//! gate** — which is not where anyone goes looking, because the clause reads
//! as a rule about dispatch. `entity-core-go` found it by enumerating every
//! granter construction in its own peer code and asking of each *"can a caller
//! make this name a seam?"*: twelve sites, **five of which could**
//! (`ROUTING-2026-10-10-a` §2.2). One of the five was the door all three seats
//! had.
//!
//! ⛔ **This seat shipped three of them**, and the enumeration is why we know
//! the number:
//!
//! | site | the hole | fix |
//! |---|---|---|
//! | `capability:request` | the strip fed the probe, the mint got `req.grants` — so a **mixed** request kept the seam | mint `child.grants` |
//! | in-process sub-dispatch | the seam gate ran at wire entry only, and a default-scope handler's grant covers `*` | the gate at `make_execute_fn`'s local branch |
//! | `role:assign` / re-derive | a role-derived cap is a **root**, and RL2 passes under a floor `*` | `grants_for_minted_root` at the derivation choke point |
//! | `identity` controller cap | `configure`'s `controller_grants` is a **params field** — not one of go's five, ours alone | the same choke point |
//!
//! **What this test buys.** Not that the classifications are correct — a
//! reason in the table below is prose, and prose is not a check. What it buys
//! is that the *set* cannot grow silently: add a `CapabilityToken`
//! construction anywhere in non-test source and this fails, naming the file,
//! and the author must come here and answer *can a caller make this name a
//! seam?* in the same edit. **The question moves from "did anyone think to
//! ask" to "the build asked."** It is the same bargain as
//! `status_code_vocabulary.rs` next door, for the same reason.
//!
//! ⚠ **Two-sided, and a DISAPPEARING site is as much a decision as a new
//! one** — it means a mint path was deleted or respelled, and either is worth
//! a sentence in the commit.
//!
//! ⚠ **A gate keyed on the SHAPE of a call site is only as wide as the shape
//! it matches, and this one matches `CapabilityToken {`.** A mint assembled
//! some other way — a `..Default::default()` update, a builder, a helper
//! taking the fields apart — is invisible here and the count never drops to
//! say so. If you add a way to construct a capability, add it to `scan`'s
//! needle in the same edit. That failure mode is not hypothetical: the
//! vocabulary gate beside this one was blind to a fourth `code` carrier for as
//! long as it had existed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → (how many constructions, why none of them can name a seam for a
/// party the operator did not name)`.
///
/// ⚠ **The reason is per FILE, so a file with more than one site owes a
/// sentence about each.** Collapsing two sites into one reason is how a second
/// site inherits the first one's argument.
const SITES: &[(&str, usize, &str)] = &[
    (
        "bindings/sdk/src/register_handler.rs",
        1,
        "SDK-side self-grant for a handler the HOST APPLICATION registers, minted with \
         the keypair the SDK itself holds. The grants come from the host's own call, not \
         from a remote caller — the key holder acting as itself, the `PeerRoot` party. \
         ⚠ Void the day an SDK entry point is reachable from the wire.",
    ),
    (
        "bindings/sdk/src/sdk.rs",
        2,
        "Two owner-side mints, same party: the §6.9a owner self-cap at peer init, and \
         `mint_chain_capability`, a library API whose `grants` argument is the host \
         application's. Neither is reachable by a remote caller.",
    ),
    (
        "bindings/sdk/src/subscription.rs",
        1,
        "The delivering-engine token: `handlers` is the constant `system/inbox`, so no \
         input of any kind can put a `system/validate/` name in it.",
    ),
    (
        "core/capability/src/lib.rs",
        1,
        "`from_entity` — the DECODER. It reproduces a token that already exists from its \
         own bytes and mints nothing; what it decodes is judged by the gate that reads \
         the root.",
    ),
    (
        "core/capability/src/mint.rs",
        1,
        "`mint_reattenuated` REQUIRES a parent — a zero-hash one is `MintError::MissingParent` \
         — so it can never produce a root. A child naming a seam under a wildcard parent is \
         what reading (c) tolerates by design: only the root says what this peer issued.",
    ),
    (
        "core/peer/src/connection.rs",
        1,
        "The §4.7 handshake mint. Its grants are `assemble_inbound_grants`' answer, which \
         applies `without_seam_names` to the floor and to a `default` entry that matched \
         inexactly — only an exact-match entry survives unstripped.",
    ),
    (
        "core/peer/src/lib.rs",
        1,
        "`create_handler_grant`: the scope is the handler's COMPILED `internal_scope()`, never \
         caller-supplied. ⭐ `dispatch-outbound`'s is deliberately a root that DOES name \
         `system/validate/echo` — GUIDE-CONFORMANCE §7a.1 requires that narrow grant, and it \
         is what lets the §7a.2a reentry surface work under the sub-dispatch gate.",
    ),
    (
        "core/peer/src/remote.rs",
        2,
        "The §6.5 (b) reciprocal mint takes `assemble_inbound_grants`' answer verbatim — the \
         same stripped value as the inbound half, *posture not direction*. The INBOX §5.1 \
         deliver_token's `handlers` is the constant `system/inbox`; only its RESOURCE is \
         caller-chosen, and the seam clause reads the handlers axis.",
    ),
    (
        "extensions/capability/src/lib.rs",
        4,
        "`request`'s token, built from the stripped `requested_grants` and the value \
         `mint_and_return` is then handed (the fix: it used to be handed `req.grants`); the \
         policy-ceiling probe, which is compared against and never signed; `delegate`, which \
         passes `parent: Some(parent_hash)` and is therefore a child; and `mint_and_return` \
         itself, which signs whatever those callers computed.",
    ),
    (
        "extensions/handler-ops/src/lib.rs",
        1,
        "`register`'s grant is a CHILD — `parent: ctx.handler_grant_hash` — so the root of its \
         chain is this peer's own bootstrap grant, naming `*`, which names no seam. ⚠ The \
         `Option` is what makes this an argument rather than an assumption: a handler holding \
         no valid grant is not dispatched at all (`permission_denied`, §6.6 item 2), so \
         `register` cannot run with the field absent. go's equivalent door was open because \
         its registration grant IS a root.",
    ),
    (
        "extensions/identity/src/handler.rs",
        1,
        "`issue_peer_to_controller_cap` — a root, and its grants ARE caller-written \
         (`configure`'s `controller_grants` params field; `process_attestation` reads back what \
         `configure` stored). Routed through `grants_for_minted_root` on both parties. Not one \
         of go's five: go's identity cascade does not take its grants from the caller.",
    ),
    (
        "extensions/role/src/handler.rs",
        3,
        "`derive_and_persist_token` is the choke point both `assign` and the re-derive cascade \
         reach, and it applies `grants_for_minted_root` to the author and the assignee; \
         `delegate` passes `parent: Some(parent_token_hash)` and is a child; \
         `build_hypothetical_token` is the RL2 probe, compared against and never persisted or \
         signed.",
    ),
    (
        "extensions/role/src/startup.rs",
        1,
        "The L0 startup assignment, derived from the role definitions in this peer's own local \
         configuration at boot. There is no caller and no wire input: the author is this peer, \
         which is an exempt party, and the grants are the operator's own file.",
    ),
];

/// ⛔ **A floor, because a scan that finds nothing reports clean.** Mutating
/// the needle to something absent would otherwise produce an empty map that
/// equals an empty pin.
const FLOOR: usize = 20;

#[test]
fn every_capability_construction_is_classified_against_the_seam_clause() {
    let found = scan();
    let pinned: BTreeMap<String, usize> = SITES
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect();

    assert_eq!(
        found, pinned,
        "a capability construction appeared, moved or vanished.\n\n\
         §7 rev 10 makes EVERY root this peer mints part of the seam gate, so a new \
         construction owes an answer to one question — **can a caller make this name a \
         `system/validate/` handler for a party no exact-match policy entry names?** If it \
         can, route its grants through `entity_handler::grants_for_minted_root`. Then add \
         the file to `SITES` with the reason, in this edit.\n\n\
         If a count DROPPED, say which mint path went away and why in the commit message.\n\n\
         found: {found:#?}\npinned: {pinned:#?}"
    );

    let total: usize = found.values().sum();
    assert!(
        total >= FLOOR,
        "the scan matched {total} constructions, below the floor of {FLOOR} — the needle has \
         stopped matching the tree, and a scanner that finds nothing agrees with any pin"
    );
}

/// Every `CapabilityToken { … }` construction in non-test source.
///
/// Excluded, and each exclusion is a shape that is not a construction: the
/// struct definition, an `impl` block, a function signature, and a `-> Type {`
/// return position. Test code is excluded by three rules — a `tests/`
/// directory, a `tests.rs` module file, and everything after the first
/// `#[cfg(test)]` in a file — because a fixture's hand-built token is not a
/// mint this peer performs.
fn scan() -> BTreeMap<String, usize> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found only {} .rs files — it has stopped looking at the tree",
        files.len()
    );

    let mut out = BTreeMap::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => &src[..],
        };
        let mut n = 0usize;
        let mut from = 0usize;
        while let Some(rel) = src[from..].find("CapabilityToken {") {
            let at = from + rel;
            from = at + 1;
            let line_start = src[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
            let pre = &src[line_start..at];
            if pre.contains("struct ")
                || pre.contains("impl ")
                || pre.contains("fn ")
                || pre.trim_end().ends_with("->")
                || pre.trim_end().ends_with("-> &")
            {
                continue;
            }
            n += 1;
        }
        if n > 0 {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, n);
        }
    }
    out
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            // `tests/` holds integration fixtures, `target/` build output.
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name == "tests" || name == "target" {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && path.file_name().is_some_and(|n| n != "tests.rs")
        {
            out.push(path);
        }
    }
}

//! ⛔ **-K's ISSUANCE RECORD IS WRITTEN AT EVERY MINT SITE OF A PRESENTABLE
//! ROOT, AND ROOT TRUST SKIPS IT AT EXACTLY ONE** (post-`0.8.3.33` DRAFT 1,
//! §5.1 / §5.5; go `-17-c` §2).
//!
//! -K picks its roots **by subject, never by list**: *"every root whose granter
//! is the local peer … that the peer would honor if presented to it."* At go
//! the relay's site list was a lower bound (the handler grants were not on it),
//! and here too: NETWORK's standing continuations present the handler grant as
//! their `dispatch_capability`, so `create_handler_grant` records.
//!
//! Three rules, each a build failure:
//!
//! 1. **The record call sites are a CLOSED set** (`SITES`). A new mint site
//!    that records appears here and owes a line; a site whose call vanished is
//!    a root that now leaves the peer unrecorded — refused the moment it is
//!    presented back, and green in every row that does not present it.
//! 2. **`Issuance::TheFramePeers` — root trust with the record check relaxed —
//!    appears in exactly one production file**, the -I presented-credential
//!    arm (§3.2: *"where root trust is relaxed, the record check goes with
//!    it"*). A second use is a root-trust road that reads no record.
//! 3. **The record step is discharged at a CLOSED set of production sites**
//!    (-K DRAFT 3 §6.5: the record is its own step, after revocation). The
//!    chain step only names the root ([`entity_protocol::IssuanceStep`],
//!    `#[must_use]`); a site that verifies a chain rooted here and never calls
//!    `discharge_record(` reads no record at all, and every row that presents
//!    a recorded root stays green. DRAFT 2's lookups (`held: &|_| true`,
//!    `marked: &|_| false`) are gone with the closures they spelled, and a
//!    revert that brought one back is still refused here.
//!
//! ⚠ **What this does not see:** a mint site that records NOTHING and was never
//! in `SITES`. `mint_site_authority.rs` enumerates every `CapabilityToken {`
//! construction; when a site is added there and it is a presentable root, it
//! owes a line here in the same edit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → record_issuance( calls`, and which root each one records.
const SITES: &[(&str, usize, &str)] = &[
    (
        "bindings/sdk/src/register_handler.rs",
        1,
        "an SDK-registered handler's self-grant (a handler can present it)",
    ),
    (
        "bindings/sdk/src/sdk.rs",
        2,
        "the owner self-cap (a standing principal), and `mint_chain_capability_async` \
         (K-56; the synchronous mint is deleted, step 5)",
    ),
    (
        "bindings/sdk/src/subscription.rs",
        1,
        "the delivery grant the delivering engine presents to our inbox",
    ),
    (
        "core/handler/src/issuance_record.rs",
        1,
        // Step 5 (d2) deleted the synchronous `record_issuance`, whose doc
        // reference was the other count.
        "the awaited definition",
    ),
    (
        "core/peer/src/connection.rs",
        2,
        "the handshake token — `authenticate`/`renew` at the dialed end and the §6.5 \
         reciprocal grant at the dialing end, one slot (-P, `mint_or_reuse_handshake_token`) — \
         and the result `deliver_token`",
    ),
    (
        "core/peer/src/lib.rs",
        2,
        "`create_handler_grant`: a fresh mint, and a grant kept across a restart \
         re-recorded by this start (K5's configured authority)",
    ),
    (
        "core/peer/src/network_link.rs",
        1,
        "the lifecycle subscription's self-owned deliver token",
    ),
    (
        "extensions/capability/src/lib.rs",
        1,
        "`request`'s token (§6.2 step 4); a `delegate` child is stored, not recorded",
    ),
    (
        "extensions/handler-ops/src/lib.rs",
        1,
        "the peer's own `register` grant (no `minted_under`), on the handler's pipeline \
         (the unwired synchronous arm is deleted, step 5 (d1))",
    ),
    (
        "extensions/identity/src/handler.rs",
        1,
        "the peer-to-controller cap (IDENTITY §6.0a)",
    ),
    (
        "extensions/role/src/handler.rs",
        1,
        "a role-derived root (ROLE 2.9), at startup too: the L0 \
         `startup_role_assignment` is deleted (step 5 (d1))",
    ),
];

#[test]
fn every_issuance_record_site_is_listed() {
    // ⛔ Both spellings (PLAN-2026-11-18-a step 4): a site that moves to the
    // awaited twin still records, and must not read as a vanished site; a
    // needle for one spelling would count it gone.
    let found = count_any(&["record_issuance(", "record_issuance_async("]);
    let pinned: BTreeMap<String, usize> = SITES
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect();
    assert_eq!(
        found, pinned,
        "an issuance-record call site appeared, moved or vanished.\n\n\
         -K §5.1: every root this peer signs and would honor if presented back is \
         recorded BEFORE it leaves the peer. A new site: add it to `SITES` and say \
         which root. A vanished one: that root now leaves unrecorded and is refused \
         the first time it is presented here.\n\nfound: {found:#?}\npinned: {pinned:#?}"
    );
    assert!(
        found.values().sum::<usize>() >= 14,
        "the scan stopped matching the tree"
    );
}

#[test]
fn root_trust_relaxes_the_record_check_at_exactly_one_site() {
    let found = count("Issuance::TheFramePeers");
    let mut want = BTreeMap::new();
    // The definition itself (`Issuance::owed` and the `Debug` arm), and its ONE
    // user: `entity_protocol::minted_for`, the provenance predicate. Its two
    // callers are the -I presented-credential arm (the outbound gate, a chain
    // in the TARGET's frame) and SUBSCRIPTION's step 2 (deliver-token DRAFT 2
    // §2, decided from the bytes alone; for a local uri the record is read
    // when the delivery ARRIVES, through the dispatch chain).
    want.insert("core/protocol/src/verify.rs".to_string(), 3usize);
    assert_eq!(
        found, want,
        "-K §3.2: the record check is relaxed only where root trust is — `minted_for`, \
         the provenance predicate (the -I presented-credential arm and subscribe's \
         DRAFT 2 provenance), which never authorizes. Any other road through root \
         trust reads this peer's records."
    );
}

#[test]
fn the_record_step_is_discharged_at_a_closed_set_of_sites_after_revocation() {
    let found = count("discharge_record(");
    let mut want = BTreeMap::new();
    // The wire dispatcher (after `PendingChecks::discharge`, in its own
    // read-ahead).
    want.insert("core/peer/src/connection.rs".to_string(), 1usize);
    // `stored_capability_verifies`: a stored capability (a continuation's
    // standing principal, a subscription re-armed at boot), after its
    // revocation pass, in its own read-ahead. ONE statement for both roads.
    want.insert("core/protocol/src/standing.rs".to_string(), 1usize);
    // `verify_request_with_ctx`: validity, revocation, then the record.
    want.insert("core/protocol/src/verify.rs".to_string(), 1usize);
    assert_eq!(
        found, want,
        "-K DRAFT 3 §6.5: every road that verifies a chain rooted at this peer owes the \
         record step, immediately after revocation. A new site: say which road and where \
         its revocation step is. A vanished one: that road reads no record, and a root \
         whose record was dropped is honoured there."
    );
    // DRAFT 2's lookups, spelled as skips — a revert would bring them back.
    let skips = count_any(&[
        "held: &|_| true",
        "marked: &|_| false",
        "Records(&|_| true)",
    ]);
    assert!(
        skips.is_empty(),
        "DRAFT 2's record lookup spelled as a skip is back in production: {skips:#?}"
    );
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// Occurrences of `needle` per non-test source file: `tests/` directories,
/// `tests.rs` modules and everything after a file's first `#[cfg(test)]` are
/// excluded.
fn count_any(needles: &[&str]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for needle in needles {
        for (file, n) in count(needle) {
            *out.entry(file).or_insert(0) += n;
        }
    }
    out
}

fn count(needle: &str) -> BTreeMap<String, usize> {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(files.len() > 100, "the scan stopped looking at the tree");
    let mut out = BTreeMap::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => &src[..],
        };
        let n = src.matches(needle).count();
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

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
//! 3. **No production code holds every record or sees no marker**
//!    (`held: &|_| true`, `marked: &|_| false`): each is a skip spelled as a
//!    lookup — the second switches off DRAFT 2 §3.3's pin, so a revoked root
//!    whose record was dropped answers `capability_denied` again.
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
        "the `authenticate`/`renew` token, and the result `deliver_token`",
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
        "core/peer/src/remote.rs",
        1,
        "the §6.5 reciprocal (reentry) grant",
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
    want.insert("core/peer/src/connection.rs".to_string(), 1usize);
    // The definition itself: `Issuance::root_trust` and the `Debug` arm.
    want.insert("core/protocol/src/verify.rs".to_string(), 2usize);
    assert_eq!(
        found, want,
        "-K §3.2: the record check is relaxed only where root trust is — the -I \
         presented-credential arm, which verifies a chain in the TARGET's frame. Any \
         other road through root trust reads this peer's records."
    );
}

#[test]
fn no_production_code_holds_every_record_or_sees_no_marker() {
    // Both spellings `rustfmt` can leave a `Records { .. }` field in, and the
    // tuple form this variant had before DRAFT 2 (a revert would bring it back).
    let found = count_any(&[
        "held: &|_| true",
        "marked: &|_| false",
        "Records(&|_| true)",
    ]);
    assert!(
        found.is_empty(),
        "`held: &|_| true` is the record check switched off, and `marked: &|_| false` \
         is DRAFT 2 §3.3's pin switched off, each spelled as a lookup; they belong in \
         test fixtures only: {found:#?}"
    );
    // The scan sees the fixtures it excludes, or it is not matching the tree.
    let fixtures = std::fs::read_to_string(
        workspace_root().join("core/protocol/tests/rev7_order_and_codes.rs"),
    )
    .unwrap();
    assert!(
        fixtures.contains("held: &|_| true") && fixtures.contains("marked: &|_| false"),
        "the needles no longer match the fixture spelling; re-take them"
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

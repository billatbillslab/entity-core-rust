//! ⛔ **The gate for S-7 rev 6 #10 — the subtrees a revision operation leaves
//! alone.**
//!
//! This was **our own A-1 ask**, and arch ruled against the narrower reading we
//! offered: *"(b), widened: checkout, revert and merge exclude **every**
//! reserved subtree, signature slots included. (a) alone is not enough: a merge
//! through the tree handler binds the other branch's signatures, and two peers
//! then differ after one merge."*
//!
//! The list is here, in `core/hash`, for the reason the grow-only prefixes are:
//! **four layers read these strings**, and a second copy anywhere is a subtree
//! that is reserved in one layer and open in another.
//!
//! ⚠ **`REVISION_EXCLUDED_PREFIXES` is NOT `GROW_ONLY_PREFIXES`, and the
//! difference is the whole finding.** A signature slot is not grow-only —
//! S-10's reclaim of a slot holding a signature that does not verify is a
//! legitimate overwrite — but a checkout that restored an **older** slot would
//! displace a **verified** binding, which S-10 forbids outright. A seat that
//! reused the grow-only list here would leave signature slots open to every
//! checkout.

use entity_hash::{
    path_is_revision_reserved, Hash, GROW_ONLY_PREFIXES, REVISION_EXCLUDED_PREFIXES,
};

const PID: &str = "zPeerA";

#[test]
fn the_two_lists_are_not_the_same_list() {
    assert!(
        REVISION_EXCLUDED_PREFIXES.len() > GROW_ONLY_PREFIXES.len(),
        "the revision exclusion is WIDER than the grow-only reservation: it adds the \
         signature slots (not grow-only — S-10 reclaims an unverifiable one) and the held \
         group definitions (removable by the operator). Collapsing the two leaves \
         signature slots open to every checkout."
    );
    for p in GROW_ONLY_PREFIXES {
        assert!(
            REVISION_EXCLUDED_PREFIXES.contains(p),
            "{p} is grow-only but not revision-excluded — a checkout could unbind it and \
             resurrect what it revoked"
        );
    }
    assert!(
        REVISION_EXCLUDED_PREFIXES.contains(&"system/signature/"),
        "⛔ the signature slots are the half arch widened A-1 to cover"
    );
}

#[test]
fn every_reserved_subtree_is_recognised_at_a_full_path() {
    let target = Hash::compute("t", b"x");
    let cases = [
        format!("/{PID}/system/capability/revocations/{}", target.to_hex()),
        format!(
            "/{PID}/system/capability/withdrawals/{}/{}",
            target.to_hex(),
            target.to_hex()
        ),
        format!("/{PID}/system/peer/revocations/{}", target.to_hex()),
        format!("/{PID}/system/peer/successions/{}", target.to_hex()),
        format!(
            "/{PID}/system/capability/multi-granters/{}",
            target.to_hex()
        ),
        format!("/{PID}/system/signature/{}", target.to_hex()),
    ];
    for path in cases {
        assert!(
            path_is_revision_reserved(&path),
            "a revision operation must leave `{path}` as it is"
        );
    }
}

/// ⛔ **A FOREIGN signer's slot too, and this is why the test is `contains`
/// rather than `starts_with`.**
///
/// A signature slot's peer segment is the **signer's**, never the local peer's
/// — so a `starts_with("/{local}/…")` test would miss every foreign signer's
/// slot, which is all of them but ours. That is not a narrow miss: the slots a
/// checkout would displace are precisely the ones other peers signed.
#[test]
fn a_foreign_signers_slot_is_reserved_too() {
    let target = Hash::compute("t", b"x");
    let foreign = format!("/zSomeOtherPeer/system/signature/{}", target.to_hex());
    assert!(
        path_is_revision_reserved(&foreign),
        "the slot's peer segment is the SIGNER's: a local-prefix test misses every \
         foreign signer, which is all of them but ours"
    );
}

#[test]
fn an_ordinary_path_is_not_reserved() {
    assert!(!path_is_revision_reserved(&format!("/{PID}/data/notes/a")));
    assert!(!path_is_revision_reserved(&format!(
        "/{PID}/system/capability/grants/system/tree"
    )));
    assert!(!path_is_revision_reserved(&format!(
        "/{PID}/system/capability/policy/default"
    )));
}

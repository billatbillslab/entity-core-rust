//! ⛔ **The gate for the one subtree a revision operation still leaves alone:
//! the §3.5 signature slot.**
//!
//! This was **our own A-1 ask**, and arch ruled against the narrower reading we
//! offered: *"(b), widened: checkout, revert and merge exclude **every**
//! reserved subtree, signature slots included. (a) alone is not enough: a merge
//! through the tree handler binds the other branch's signatures, and two peers
//! then differ after one merge."*
//!
//! ⚠ **FIVE OF THE SIX MEMBERS ARE GONE** — revision 12 withdrew *"the
//! grow-only reservation **and revision's revocation exclusions**"*, and with
//! them the withdrawal subtree, S-9's two subtrees, S-14's, and the held
//! group's. What is left is the signature slot, and it survives for a reason
//! that was never the reservation's: **S-10 forbids displacing a verified
//! binding**, which is a standing MUST in revision 14 and is untouched by
//! revisions 11–14.
//!
//! ⛔ **So this file now proves the opposite of what it used to.** It used to
//! assert that `REVISION_EXCLUDED_PREFIXES` was strictly *wider* than
//! `GROW_ONLY_PREFIXES`; the grow-only list no longer exists, and a revision
//! checkout can now restore a tree from before a revocation. **That is
//! conformant to revision 14 and it is a real loss of an enforcement point** —
//! go raised it as its `-10-11-a` §4 item 2, we raised the `tree:put` half, and
//! arch answered both with one sentence of prose (A-52): *"Write authority over
//! `system/capability/revocations/` is authority to restore anything revoked.
//! Grant it as you would grant administration."* The row below records that
//! rather than letting the file read as if the exclusion were still there.

use entity_hash::{path_is_revision_reserved, Hash, REVISION_EXCLUDED_PREFIXES};

const PID: &str = "zPeerA";

/// ⛔ **The exclusion list is exactly one member, and a reader who expects the
/// revocation subtree in it should read the ruling, not add it back.**
#[test]
fn the_exclusion_is_the_signature_slot_and_nothing_else() {
    assert_eq!(
        REVISION_EXCLUDED_PREFIXES,
        &["system/signature/"],
        "revision 12 deleted revision's revocation exclusions along with the grow-only \
         reservation; the signature slot survives on S-10's own MUST (*a verified binding \
         is never displaced*), not on the reservation. Adding a member back here is a \
         conformance change and needs a ruling, not a commit."
    );
}

/// ⛔ **The un-revocation hole revision 14 accepts, pinned as a FACT rather
/// than left to be discovered.**
///
/// A checkout of a revision from before a `revoke` restores the tree without
/// the marker, and `is_revoked` reads markers and nothing else — so the chain
/// is live again. Revision 14's answer is the operator's `resources`, not a
/// mechanism.
///
/// ⚠ **This row asserts the hole is open.** If it ever fails, the reservation
/// has come back — which would mean either a new ruling (update this file and
/// say which) or a local re-addition that makes this peer refuse what the
/// cohort admits. **The second is the defect.**
#[test]
fn a_revocation_marker_is_no_longer_protected_from_a_checkout() {
    let target = Hash::compute("t", b"x");
    let marker = format!("/{PID}/system/capability/revocations/{}", target.to_hex());
    assert!(
        !path_is_revision_reserved(&marker),
        "revision 12 deleted revision's revocation exclusions (A-52 answers the hole in \
         prose). A checkout CAN restore a pre-revocation tree, and this seat is conformant \
         in allowing it — see the module doc before 'fixing' this."
    );
}

#[test]
fn the_signature_slot_is_recognised_at_a_full_path() {
    let target = Hash::compute("t", b"x");
    let path = format!("/{PID}/system/signature/{}", target.to_hex());
    assert!(
        path_is_revision_reserved(&path),
        "a revision operation must leave `{path}` as it is: S-10's *a verified binding is \
         never displaced*"
    );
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

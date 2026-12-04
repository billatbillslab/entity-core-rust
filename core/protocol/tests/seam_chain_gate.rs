//! ⛔ **The gate for §7's SEAM RULE — rev 10's reading, which is the ROOT's
//! grants and nothing a tree holds.**
//!
//! > *"With the mode on, a seam operation is authorized like any other, by a
//! > capability covering `system/validate/*`, which **neither the floor (§4.4)
//! > nor the `default` entry may cover**; the harness holds one from the
//! > operator. Without it: `403 capability_denied`. … The capability rule is
//! > the whole rule."* (§7, rev 10.)
//!
//! ⛔ **EVERY ROW IN THIS FILE WAS REWRITTEN, AND THAT IS THE EVENT.** Rev 7's
//! arm was phrased in *"a caller the operator did not choose"*; rev 9 withdrew
//! the definition of *chosen* and kept the sentence; rev 10 deleted the
//! sentence (ruling A-33, on this seat's `ARCH-R9-1`). The old rows drove an
//! exact-match policy entry, the `default` entry and the `grants: []`
//! withdrawal form — **tree reads, none of which the predicate makes any
//! more.** They are not weakened rows kept for continuity; they tested a
//! different rule.
//!
//! ⚠ **The coincidence this file exists to rule out has changed with it.** On
//! this path a false `true` is reachable `elapse` + `discard`, which raises `R`
//! past every deadline, after which the peer mints and signs nothing. The
//! discriminating inputs are now:
//!
//! | input | must be | the coincidence it rules out |
//! |---|---|---|
//! | a root naming `system/validate/clock` | **allowed** | a predicate that answers `false` for everything |
//! | a root of `*` — **the open-access floor** | **refused** | reading *covers* as *names*, which is the whole reason this gate exists at all |
//! | a root of `/*/*` | **refused** | a prefix test that only knows the bare `*` spelling |
//! | a **child** naming a seam under a `*` root | **refused** | checking the leaf instead of the root, which any holder of a floor token can satisfy for itself |
//! | an exact policy entry naming the holder, root of `*` | **refused** | the rev-7 predicate left in place beside the new one |

use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::PeerData;

struct Fixture {
    store: Arc<dyn ContentStore>,
    index: Arc<dyn LocationIndex>,
    local_pid: String,
    local_identity: Hash,
    holder: Hash,
    leaf: Hash,
}

fn entry(handlers: Vec<&str>) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(handlers.into_iter().map(String::from).collect()),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }
}

/// A peer with a root cap it granted to `holder`, resolvable from the store,
/// whose handler scope is whatever the row is about.
fn fixture_with(handlers: Vec<&str>) -> Fixture {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

    let local_kp = Keypair::from_seed([0x51u8; 32]);
    let local_identity_entity = local_kp.peer_entity().unwrap();
    let local_identity = local_identity_entity.content_hash;
    let local_pid = local_kp.peer_id().to_string();
    store.put(local_identity_entity).unwrap();

    let holder_kp = Keypair::from_seed([0x52u8; 32]);
    let holder_entity = PeerData {
        public_key: holder_kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap();
    let holder = holder_entity.content_hash;
    store.put(holder_entity).unwrap();

    let token = CapabilityToken {
        grants: vec![entry(handlers)],
        granter: Granter::Single(local_identity),
        grantee: holder,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
    };
    let cap = token.to_entity().unwrap();
    let leaf = cap.content_hash;
    store.put(cap).unwrap();

    Fixture {
        store,
        index,
        local_pid,
        local_identity,
        holder,
        leaf,
    }
}

impl Fixture {
    fn verdict(&self) -> bool {
        entity_protocol::seam_chain_allowed(&self.leaf, |h| self.store.get(h))
    }

    /// Delegate a child of `leaf` naming `handlers`, and aim the gate at it.
    fn verdict_for_child(&self, handlers: Vec<&str>) -> bool {
        let child = CapabilityToken {
            grants: vec![entry(handlers)],
            granter: Granter::Single(self.local_identity),
            grantee: self.holder,
            parent: Some(self.leaf),
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
        };
        let child_entity = child.to_entity().unwrap();
        let child_hash = child_entity.content_hash;
        self.store.put(child_entity).unwrap();
        entity_protocol::seam_chain_allowed(&child_hash, |h| self.store.get(h))
    }

    /// Bind a `system/capability/policy-entry` at `segment` with one grant —
    /// the rev-7 conferral form, kept in this file only to prove it no longer
    /// confers.
    fn write_policy(&self, segment: &str) {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("grants"),
                entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                    (entity_ecf::text("readable"), entity_ecf::bool_val(true)),
                    (
                        entity_ecf::text("handlers"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("resources"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("operations"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                        )]),
                    ),
                ])]),
            ),
            (entity_ecf::text("peer_pattern"), entity_ecf::text(segment)),
        ]));
        let entity = Entity::new(entity_types::TYPE_CAP_POLICY_ENTRY, data).unwrap();
        let h = entity.content_hash;
        self.store.put(entity).unwrap();
        self.index.set(
            &format!("/{}/system/capability/policy/{}", self.local_pid, segment),
            h,
        );
    }
}

/// ⭐ **A root that NAMES a seam handler reaches it.** The positive control:
/// without it a predicate that answers `false` for everything passes every
/// other row in this file.
#[test]
fn a_root_naming_a_seam_handler_reaches_the_seam() {
    let f = fixture_with(vec!["system/validate/clock"]);
    assert!(
        f.verdict(),
        "§7 rev 10: naming the seams is the operator's act, and the capability rule is \
         the whole rule"
    );
}

/// ⛔ **THE WILDCARD ROOT IS REFUSED, AND THIS IS THE ROW THE WHOLE RULE IS
/// FOR.**
///
/// The conformance gate runs **open-access** peers, so the floor is `*` — and
/// `*` covers every handler, the seams included. A seam gate that reads
/// *covers* rather than *names* admits every authenticated stranger to `elapse`
/// and `discard` while reading as fully implemented.
#[test]
fn a_wildcard_root_reaches_no_seam() {
    let f = fixture_with(vec!["*"]);
    assert!(
        !f.verdict(),
        "`*` covers the seams and names none of them; naming is the operator's act"
    );
}

/// The `/*/*` spelling of the same thing — a prefix test that only knows the
/// bare `*` would pass the row above and fail here.
#[test]
fn a_qualified_wildcard_root_reaches_no_seam() {
    let f = fixture_with(vec!["/*/*"]);
    assert!(!f.verdict());
}

/// ⛔ **A CHILD'S NAME DOES NOT COUNT, AND THAT IS WHY THE CHECK IS AT THE
/// ROOT.**
///
/// §5.6 makes a child a subset of its parent, so a holder of a `*` floor token
/// can delegate **itself** a child naming `system/validate/clock` and satisfy
/// any leaf-side reading in one call. Only the root says what this peer issued.
#[test]
fn a_child_naming_a_seam_under_a_wildcard_root_reaches_no_seam() {
    let f = fixture_with(vec!["*"]);
    assert!(
        !f.verdict_for_child(vec!["system/validate/clock"]),
        "a holder of a wildcard floor token must not be able to name itself into the seams"
    );
}

/// The other half: a child under a root that *does* name the seams still
/// reaches them — the gate reads the root, so an ordinary attenuation below a
/// conferring root is unaffected.
#[test]
fn a_child_under_a_root_that_names_the_seams_still_reaches_them() {
    let f = fixture_with(vec!["system/validate/clock"]);
    assert!(f.verdict_for_child(vec!["system/validate/clock"]));
}

/// ⛔ **THE REV-7 CONFERRAL FORMS NO LONGER CONFER** (A-33).
///
/// An exact-match policy entry naming this root's grantee was *the* conferral
/// form through rev 9. Rev 10 deleted the clause, and this row is what makes
/// leaving the old predicate in place beside the new one visible: the entry is
/// written, the root is a wildcard, and the verdict must be `false`.
#[test]
fn an_exact_match_policy_entry_no_longer_reaches_a_seam() {
    let f = fixture_with(vec!["*"]);
    f.write_policy(&f.holder.to_hex());
    assert!(
        !f.verdict(),
        "rev 10: *chosen* is withdrawn — a policy entry naming the grantee is not a seam \
         conferral, and the gate makes no tree read at all"
    );
}

/// …and so does a root bound under this peer's own `grants/` directory, which
/// was the second rev-7 form.
#[test]
fn a_root_bound_under_this_peers_grants_directory_no_longer_reaches_a_seam() {
    let f = fixture_with(vec!["*"]);
    f.index.set(
        &format!("/{}/system/capability/grants/some/pattern", f.local_pid),
        f.leaf,
    );
    assert!(!f.verdict());
}

/// ⛔ **An unresolvable chain is REFUSED, not admitted.**
///
/// Every uncertainty fails closed here, because *"the failure mode of the other
/// direction is permanent state a stranger wrote."*
#[test]
fn an_unresolvable_chain_fails_closed() {
    let f = fixture_with(vec!["system/validate/clock"]);
    assert!(!entity_protocol::seam_chain_allowed(
        &Hash::compute("t", b"no-such-cap"),
        |h| f.store.get(h)
    ));
}

/// A root whose bytes are not a capability token fails closed too — the gate
/// decodes the root itself, because the chain walk carries no grants.
#[test]
fn a_root_that_does_not_decode_fails_closed() {
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let junk = Entity::new("system/capability/token", vec![0xff, 0xff]).unwrap();
    let h = junk.content_hash;
    store.put(junk).unwrap();
    assert!(!entity_protocol::seam_chain_allowed(&h, |x| store.get(x)));
}

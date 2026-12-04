//! ⛔ **The gate for §7's SEAM RULE — what rev 9 kept of the durable-write
//! bound's predicate.**
//!
//! > *"With the mode on, a seam operation is authorized like any other, by a
//! > capability covering `system/validate/*`, which **neither the floor (§4.4)
//! > nor the `default` entry may cover**; the harness holds one from the
//! > operator. Without it: `403 capability_denied`."* (§7 rev 7 R-3, kept by
//! > rev 9.)
//!
//! ⛔ **This file was `durable_write_bound.rs`, and the rule it gated is
//! WITHDRAWN** (rev 9 §15: the quota, `charged_to`, the `429` and *"a party the
//! operator chose"*, with every rule conditioned on them). The record bound is
//! now **lifetime** — `record_lifetime_bound.rs` is its gate. What survives
//! here is the predicate's *other* consumer: the dispatch-time arm of the seam
//! rule, which rev 8's §14 records as *"permitted, and it agrees"*, and which
//! `entity-core-go` also kept (`seamChainAllowed`).
//!
//! ⚠ **The rows are unchanged in substance and that is the point of keeping
//! them.** The three controls below distinguish a real implementation from a
//! coincidence, and on this path a false `true` is reachable `elapse` +
//! `discard` — which raises `R` past every deadline, after which the peer mints
//! and signs nothing:
//!
//! | input | must be | the coincidence it rules out |
//! |---|---|---|
//! | an exact-match policy entry with non-empty `grants` | **allowed** | a predicate that answers `false` for everything |
//! | the `default` entry | **refused** | reading the fallback as a conferral, which lets every stranger at the seams |
//! | an exact-match entry with `grants: []` | **refused** | `is_some` instead of `> 0` — the policy *withdrawal* form read as a grant |

use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_protocol::{LocalPeer, TreeOperatorChoices};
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

fn grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["/*/*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// A peer with a root cap it granted to `holder`, resolvable from the store.
/// No policy entry of any kind — each row writes the one it is about.
fn fixture() -> Fixture {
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
        grants: grants(),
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
    fn choices(&self) -> TreeOperatorChoices<'_> {
        TreeOperatorChoices {
            local_peer_id: &self.local_pid,
            local_identity: self.local_identity,
            content_store: self.store.as_ref(),
            location_index: self.index.as_ref(),
            // These rows drive the SINGLE-granter arm, which never consults it.
            signature_for: None,
        }
    }

    fn verdict(&self) -> bool {
        let local = LocalPeer::new(&self.local_pid, self.local_identity);
        entity_protocol::seam_chain_allowed(
            &self.leaf,
            &local,
            |h| self.store.get(h),
            &self.choices(),
        )
    }

    /// Bind a `system/capability/policy-entry` at `segment` with `n` grants.
    fn write_policy(&self, segment: &str, n: usize) {
        let entries: Vec<entity_ecf::Value> = (0..n)
            .map(|_| {
                entity_ecf::Value::Map(vec![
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
                ])
            })
            .collect();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("grants"),
                entity_ecf::Value::Array(entries),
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

/// ⭐ **An exact-match entry with non-empty `grants` makes its holder a party
/// the operator chose**, and the write is charged to it.
#[test]
fn an_exact_match_policy_entry_with_grants_reaches_a_seam() {
    let f = fixture();
    f.write_policy(&f.holder.to_hex(), 1);
    assert!(
        f.verdict(),
        "an exact-match entry naming this root's grantee, with non-empty grants, is the \
         operator's own statement — the conferral form §7 names"
    );
}

/// ⛔ **THE `default` ENTRY NAMES NO ONE** (rev 7 R-2).
///
/// ⚠ **This is the row that matters most, because the natural implementation
/// is wrong.** The policy lookup every other call site uses
/// (`lookup_policy_entry`) falls through hex → Base58 → `default` by design,
/// and reusing it here would make **every authenticated stranger**
/// operator-chosen: the bound would answer `true` for everyone and bound
/// nothing, while reading as fully implemented.
#[test]
fn the_default_policy_entry_reaches_no_seam() {
    let f = fixture();
    f.write_policy("default", 1);
    assert!(
        !f.verdict(),
        "rev 7 R-2: *\"The floor and the `default` entry name no one\"* — a capability \
         whose authority comes from them alone reaches no seam, however it is stored"
    );
}

/// ⛔ **An exact-match entry with `grants: []` is the policy WITHDRAWAL form**,
/// not a choice of a party.
///
/// The discriminating input for `is_some` vs `> 0`. An operator writes this
/// entry *in order to grant nothing*; reading its presence as a choice would
/// make the withdrawal form confer the one thing it exists to remove.
#[test]
fn an_exact_match_entry_granting_nothing_reaches_no_seam() {
    let f = fixture();
    f.write_policy(&f.holder.to_hex(), 0);
    assert!(
        !f.verdict(),
        "`grants: []` is the withdrawal form; an entry that grants nothing names no one"
    );
}

/// No policy at all — the floor. Refused.
#[test]
fn a_chain_with_no_policy_entry_behind_it_reaches_no_seam() {
    let f = fixture();
    assert!(!f.verdict());
}

/// ⛔ **An unresolvable chain is REFUSED, not admitted.**
///
/// Every uncertainty fails closed here, because *"the failure mode of the other
/// direction is permanent state a stranger wrote."*
#[test]
fn an_unresolvable_chain_fails_closed() {
    let f = fixture();
    f.write_policy(&f.holder.to_hex(), 1);
    let local = LocalPeer::new(&f.local_pid, f.local_identity);
    let verdict = entity_protocol::seam_chain_allowed(
        &Hash::compute("t", b"no-such-cap"),
        &local,
        |h| f.store.get(h),
        &f.choices(),
    );
    assert!(!verdict);
}

/// ⛔ **A MINTED root is not a BOUND root** (rev 7's *"however the capability
/// is stored"*).
///
/// `capability:request` puts the token it mints in the content store — that is
/// how the caller's chain resolves later — and binds no `grants/` path. If a
/// future change starts binding minted tokens, `operator_bound_root_for` stops
/// telling a floor-minted root from an operator-chosen one and the bound
/// collapses **silently**. This row is what makes that change visible: the cap
/// below is in the store, under the floor, with no policy entry, and must stay
/// refused.
#[test]
fn a_root_merely_present_in_the_content_store_is_not_an_operator_act() {
    let f = fixture();
    // The leaf is already in the store (see `fixture`) and granted by this
    // peer's identity — exactly the shape a floor mint leaves behind.
    assert!(f.store.get(&f.leaf).is_some());
    assert!(
        !f.verdict(),
        "presence in the content store is not an operator act: `authenticate` and \
         `capability:request` mint under the floor and store the token so the caller's \
         chain resolves. Only a BOUND root counts."
    );
}

/// The other half of the row above: a root **bound** under this peer's own
/// grants directory, granted by this peer, is an operator act.
#[test]
fn a_root_bound_under_this_peers_grants_directory_is_an_operator_act() {
    let f = fixture();
    f.index.set(
        &format!("/{}/system/capability/grants/some/pattern", f.local_pid),
        f.leaf,
    );
    assert!(
        f.verdict(),
        "*\"the grantee of a root link this peer bound by an act of its operator\"*"
    );
}

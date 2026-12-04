//! ⛔ **S-9 §7.7 — a peer key can be revoked `[MUST]`** (post-`0.8.3.25`).
//!
//! **The defect.** A `peer_id` *is* its key, and nothing in the core let a
//! peer learn that a key is no longer to be trusted. So a stolen key opens
//! sessions, holds the floor, receives its policy grants, renews them, and
//! signs — **until every counterparty edits its policy by hand.** The
//! register's revision-2 sentence *"beyond rotation and revocation"* cited
//! mechanisms the core did not have.
//!
//! **From first principles.** The only party that can speak for a key without
//! a third party is the key itself. A statement it signs that it is revoked
//! can be carried by anyone, forged by no one, and — **signed by a thief —
//! can only destroy the key, never extend it** (OpenPGP's self-revocation).
//! That asymmetry is the whole reason such a statement is accepted *from any
//! caller*, including one whose request is then refused.
//!
//! Measured red at this seat as
//! `security.peer_revocation_carried_by_another_refuses_authenticate` (*"the
//! revoked key authenticated `200`"*) and `_ends_live_session` (*"the revoked
//! key's live session still served `200` after 3 s"*).
//!
//! ⚠ **`peer_revocation_by_wrong_signer_ignored` passes at both seats today
//! FOR THE WRONG REASON** — go says so in terms: *"you ignore every carried
//! revocation"* (`-07-c` §2). A test suite that only drives the negative
//! cannot tell *correctly refuses a forgery* from *refuses everything*, so
//! every negative row below is paired with the positive it is the control for.

use std::collections::BTreeMap;

use entity_crypto::Keypair;
use entity_ecf::{text, to_ecf, uinteger, Value};
use entity_entity::Entity;
use entity_hash::{peer_deny_path, peer_revocation_path, Hash};
use entity_peer::revocation::{
    accept_carried_peer_revocation, peer_revocation_subject, BoundedRevocationCache,
    PeerRevocationView, RevocationRetention, TYPE_PEER_REVOCATION,
};
use entity_protocol::RevocationView;
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::SignatureData;

const LOCAL: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct Victim {
    kp: Keypair,
    identity: Entity,
    hash: Hash,
    pid: String,
}

fn victim(seed: u8) -> Victim {
    let mut b = [0u8; 32];
    b[0] = seed;
    let kp = Keypair::from_seed(b);
    let identity = kp.peer_entity().unwrap();
    let hash = identity.content_hash;
    let pid = kp.peer_id().to_string();
    Victim {
        kp,
        identity,
        hash,
        pid,
    }
}

/// A `system/peer/revocation` naming `subject`.
fn revocation_entity(subject: &Hash) -> Entity {
    Entity::new(
        TYPE_PEER_REVOCATION,
        to_ecf(&Value::Map(vec![
            (text("peer"), Value::Bytes(subject.to_bytes().to_vec())),
            (text("revoked_at"), uinteger(1_700_000_000_000)),
            (text("reason"), text("key compromised")),
        ])),
    )
    .unwrap()
}

fn signature(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    SignatureData {
        target,
        signer,
        algorithm: kp.key_type().label().to_string(),
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

struct Fixture {
    cs: MemoryContentStore,
    li: MemoryLocationIndex,
    cache: BoundedRevocationCache,
    included: BTreeMap<Hash, Entity>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            cs: MemoryContentStore::new(),
            li: MemoryLocationIndex::new(),
            cache: BoundedRevocationCache::new(8),
            included: BTreeMap::new(),
        }
    }

    fn view(&self) -> PeerRevocationView<'_> {
        PeerRevocationView::new(LOCAL, &self.cs, &self.li)
            .with_included(&self.included)
            .with_cache(&self.cache)
    }

    /// Deliver a revocation the way the wire does **under rev 9**: it arrives in
    /// the envelope's `included`, with its signature, and **nothing is bound or
    /// stored by arriving**.
    ///
    /// ⚠ **This fixture used to bind the signature at the signer's §3.5 pointer
    /// first, and that is what §6.5's ingest did.** Rev 9's *"carrying a thing
    /// persists nothing"* removed that step for every caller — and the old
    /// fixture does not merely over-prepare, it **inverts two rows**: a bound
    /// signature is itself a statement this peer keeps, so under S-9's
    /// bound-statement tier (go's R9-1) every carried revocation would make its
    /// own key *hold authority here* and the third tier would collapse to
    /// *Bound*. `open a session, revoke yourself, repeat` would grow the
    /// permanent subtree again, through the retention split rather than past it.
    fn deliver(
        &mut self,
        revocation: &Entity,
        sig: &Entity,
        _signer_pid: &str,
    ) -> RevocationRetention {
        self.included.insert(sig.content_hash, sig.clone());
        self.included
            .insert(revocation.content_hash, revocation.clone());
        let view = PeerRevocationView::new(LOCAL, &self.cs, &self.li)
            .with_included(&self.included)
            .with_cache(&self.cache);
        accept_carried_peer_revocation(revocation, &view, &self.cs, &self.li, &self.cache)
    }

    /// Give `v` a durable policy entry — one of the three things S-9 counts as
    /// authority a revocation must cancel permanently.
    fn give_policy_entry(&self, v: &Victim) {
        let entry = Entity::new(
            "system/capability/policy-entry",
            to_ecf(&Value::Map(vec![(text("peer_pattern"), text(&v.pid))])),
        )
        .unwrap();
        let h = entry.content_hash;
        self.cs.put(entry).unwrap();
        self.li.set(
            &format!("/{LOCAL}/system/capability/policy/{}", v.hash.to_hex()),
            h,
        );
    }
}

// ---------------------------------------------------------------------------
// Accepting a carried self-revocation
// ---------------------------------------------------------------------------

/// ⭐ **The positive row, and the control for every negative one below.** A
/// key's own signed revocation, carried by *anybody*, makes the key revoked.
#[test]
fn a_self_signed_revocation_carried_by_anyone_revokes_the_key() {
    let mut f = Fixture::new();
    let v = victim(0xA1);
    f.cs.put(v.identity.clone()).unwrap();
    // A policy entry: the key holds durable authority here, so the revocation
    // is BOUND rather than cached.
    f.give_policy_entry(&v);

    assert!(
        !f.view().key_revoked(&v.hash),
        "control: the key is live before the revocation arrives"
    );

    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::Bound,
        "a key with a policy entry holds durable authority, so its revocation is bound \
         in the grow-only subtree and is permanent"
    );
    assert!(
        f.li.get(&peer_revocation_path(LOCAL, &v.hash)).is_some(),
        "bound at `system/peer/revocations/{{hex(peer)}}`"
    );
    assert!(
        f.view().key_revoked(&v.hash),
        "and the key is revoked everywhere S-9 reads"
    );
}

/// ⛔ **A revocation signed by ANOTHER key is not a statement its subject
/// made** — `peer_revocation_by_wrong_signer_ignored`. Paired with the row
/// above, which is what makes it mean something: go notes both seats pass this
/// today *by ignoring every carried revocation*.
#[test]
fn a_revocation_signed_by_another_key_is_ignored() {
    let mut f = Fixture::new();
    let v = victim(0xA2);
    let eve = victim(0xEE);
    f.cs.put(v.identity.clone()).unwrap();
    f.cs.put(eve.identity.clone()).unwrap();
    f.give_policy_entry(&v);

    // Eve signs a revocation naming the victim, and files it under her own
    // invariant pointer (the only slot her signature can occupy).
    let rev = revocation_entity(&v.hash);
    let eve_sig = signature(&eve.kp, eve.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &eve_sig, &eve.pid),
        RevocationRetention::Refused,
        "only the key itself may revoke the key: *the only party that can speak for a \
         key without a third party is the key itself*. Anything else is EXTENSION-IDENTITY's"
    );
    assert!(!f.view().key_revoked(&v.hash));
}

/// ⛔ **A key with no durable authority goes in the BOUNDED CACHE, not the
/// subtree** — and still refuses that key while it is cached.
///
/// *"Binding it would let any identity grow the store: open a session, revoke
/// itself, repeat."* Identities are free (§1.12 A3), so the retention split is
/// what keeps the permanent store bounded.
#[test]
fn a_floor_only_keys_revocation_is_cached_and_still_refuses_the_key() {
    let mut f = Fixture::new();
    let v = victim(0xA3);
    f.cs.put(v.identity.clone()).unwrap();
    // No policy entry, no deny entry, no stored link — only what any fresh
    // identity gets.

    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::Cached,
        "*only the floor, a session, or a record* → the bounded cache"
    );
    assert!(
        f.li.get(&peer_revocation_path(LOCAL, &v.hash)).is_none(),
        "NOT bound in the permanent subtree — that is the unbounded store S-9 closes"
    );
    assert!(
        f.view().key_revoked(&v.hash),
        "and the cache is CONSULTED: *a revocation of a floor-only key is held in the \
         bounded cache and still refuses that key's `authenticate` while cached* (K-27). \
         A bounded store nothing reads is not a mechanism."
    );
}

/// ⛔ **"Known" must NOT mean "its `system/peer` is in my store."**
///
/// Envelope ingest stores every included identity, so that test lets any
/// caller make its own fresh key known and fill the permanent subtree.
/// Revision 5 withdrew *"a live session"* and *"a live record"* for the same
/// reason, and confirmed go's exclusion of *"stored in the content store"*.
#[test]
fn having_its_identity_in_the_store_does_not_make_a_key_known() {
    let mut f = Fixture::new();
    let v = victim(0xA4);
    // The identity IS in the store — which is the state envelope ingest leaves
    // for every caller that ever connected.
    f.cs.put(v.identity.clone()).unwrap();

    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::Cached,
        "a stored identity is not durable authority. If it were, `open a session, \
         revoke yourself, repeat` would grow the permanent subtree without bound — and \
         the test that catches it is this one, because every OTHER assertion in this \
         file passes either way."
    );
}

/// A deny entry is durable authority in its own right: the operator already
/// has an opinion about this key, so a revocation of it is kept permanently.
///
/// ⭐ **A DATED deny entry, deliberately** — and the two halves of this test
/// are the distinction S-9 draws and that an implementation easily collapses.
/// A deny entry *without* `before` is itself a total revocation (`key_revoked`
/// reads it), so delivering a revocation for such a key is `AlreadyKnown` and
/// says nothing about retention. A deny entry *with* `before` bounds
/// **statements** at or before that time, not the key — so the key is still
/// live, and what the entry establishes is that this key has durable
/// authority here whose revocation must be kept permanently.
#[test]
fn a_dated_deny_entry_is_durable_authority_without_itself_revoking_the_key() {
    let mut f = Fixture::new();
    let v = victim(0xA5);
    f.cs.put(v.identity.clone()).unwrap();
    let deny = Entity::new(
        "system/peer/deny",
        to_ecf(&Value::Map(vec![
            (text("peer"), Value::Bytes(v.hash.to_bytes().to_vec())),
            (text("before"), uinteger(1_000)),
        ])),
    )
    .unwrap();
    let dh = deny.content_hash;
    f.cs.put(deny).unwrap();
    f.li.set(&peer_deny_path(LOCAL, &v.hash), dh);

    assert!(
        !f.view().key_revoked(&v.hash),
        "a deny entry WITH `before` is not a total revocation — it bounds statements,          not the key. Collapsing the two reads as a stricter implementation and          silently turns the lever for request-minted tokens into a key revocation."
    );
    assert!(
        f.view().key_denied_before(&v.hash, Some(999)),
        "…and it does deny a statement before the cut"
    );

    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::Bound,
        "the operator's deny entry is durable authority, so the key's own revocation is          bound permanently rather than cached"
    );
}

/// Idempotence: a second delivery of a revocation already known changes
/// nothing — which the grow-only reservation requires, since it refuses an
/// overwrite.
#[test]
fn a_second_delivery_is_already_known() {
    let mut f = Fixture::new();
    let v = victim(0xA6);
    f.cs.put(v.identity.clone()).unwrap();
    f.give_policy_entry(&v);
    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(f.deliver(&rev, &sig, &v.pid), RevocationRetention::Bound);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::AlreadyKnown
    );
}

/// An entity of the wrong type, or one naming no `peer`, is not a revocation.
#[test]
fn a_malformed_revocation_is_refused() {
    let mut f = Fixture::new();
    let v = victim(0xA7);
    f.cs.put(v.identity.clone()).unwrap();

    let wrong_type = Entity::new(
        "system/error",
        to_ecf(&Value::Map(vec![(
            text("peer"),
            Value::Bytes(v.hash.to_bytes().to_vec()),
        )])),
    )
    .unwrap();
    let sig = signature(&v.kp, v.hash, wrong_type.content_hash);
    assert_eq!(
        f.deliver(&wrong_type, &sig, &v.pid),
        RevocationRetention::Refused
    );

    let no_subject = Entity::new(
        TYPE_PEER_REVOCATION,
        to_ecf(&Value::Map(vec![(text("revoked_at"), uinteger(1))])),
    )
    .unwrap();
    assert!(peer_revocation_subject(&no_subject).is_none());
    let sig2 = signature(&v.kp, v.hash, no_subject.content_hash);
    assert_eq!(
        f.deliver(&no_subject, &sig2, &v.pid),
        RevocationRetention::Refused
    );
}

/// ⭐ **A revocation is TOTAL — there is no date comparison** (rev 4).
///
/// *"Every statement the key ever signed stops counting, whatever its
/// `created_at`, because a thief chooses its own timestamps."* So
/// `revoked_at` is recorded and **never read**, and `reason` likewise. A
/// seat that compared timestamps would be protecting a thief's backdated
/// forgeries as well as honest history.
#[test]
fn a_revocation_is_total_and_revoked_at_is_never_read() {
    let mut f = Fixture::new();
    let v = victim(0xA8);
    f.cs.put(v.identity.clone()).unwrap();
    f.give_policy_entry(&v);

    // `revoked_at` far in the past — before anything this key could have
    // signed. A date-sensitive implementation would let later statements
    // through.
    let rev = Entity::new(
        TYPE_PEER_REVOCATION,
        to_ecf(&Value::Map(vec![
            (text("peer"), Value::Bytes(v.hash.to_bytes().to_vec())),
            (text("revoked_at"), uinteger(1)),
        ])),
    )
    .unwrap();
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(f.deliver(&rev, &sig, &v.pid), RevocationRetention::Bound);
    assert!(
        f.view().key_revoked(&v.hash),
        "total: the key is revoked regardless of when the revocation says it happened"
    );
}

// ---------------------------------------------------------------------------
// ⛔ S-9 rev 9 — the configuration tier is WIDER than policy and deny
// ---------------------------------------------------------------------------
//
// > *"Configuration — this peer's own configuration names the key: a policy
// > entry, a deny entry, **a held group**, or **any entry an extension keys by
// > a party, such as a role assignment**. The revocation is bound in the
// > grow-only subtree and is permanent."*
//
// ⚠ **Both rows below are fail-OPEN when they are missing, and go hit exactly
// this at its own seat (its trap T-4):** *"a role-holding key whose revocation
// was cached would get its role back on eviction."* The same is true of a
// constituent of a group this peer holds — its signature on every root of that
// group counts again once the revocation is evicted.
//
// ⚠ **An eviction is what makes this observable, and nothing in a one-shot
// row sees it.** A cached revocation refuses the key *while it is cached*
// (`key_revoked` reads the cache), so a row that only asserts refusal passes
// either way. The assertion has to be on the **retention**.

/// A `system/capability/multi-granter-group` naming `peer` as a constituent,
/// bound at its own hash — the only referent of *"a group this peer holds"*.
fn bind_group_naming(f: &Fixture, peer: &Hash) {
    let other = Hash::compute("system/peer", b"co-signer");
    let mut signers = vec![*peer, other];
    signers.sort_by_key(|h| h.to_bytes());
    let group = entity_capability::MultiGranter {
        signers,
        threshold: 2,
        audience: None,
    };
    let value = entity_capability::encode_granter(&entity_capability::Granter::Multi(group));
    let entity = Entity::new(entity_types::TYPE_CAP_MULTI_GRANTER_GROUP, to_ecf(&value)).unwrap();
    let h = entity.content_hash;
    f.cs.put(entity).unwrap();
    f.li.set(&entity_hash::multi_granter_group_path(LOCAL, &h), h);
}

#[test]
fn a_held_groups_constituent_has_its_revocation_bound_not_cached() {
    let mut f = Fixture::new();
    let v = victim(0xB1);
    f.cs.put(v.identity.clone()).unwrap();
    bind_group_naming(&f, &v.hash);

    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::Bound,
        "rev 9: a held group is this peer's own configuration, and it is what makes \
         this key's signature count on every root of that group. Cached, an eviction \
         makes those signatures count again — which is NOT *nothing a fresh identity \
         could not already have here*."
    );
    assert!(
        f.li.get(&peer_revocation_path(LOCAL, &v.hash)).is_some(),
        "...bound in the grow-only subtree, where it is permanent"
    );
}

/// ⛔ **Any entry an EXTENSION keys by a party is configuration too**, and the
/// extension has to say so: core cannot import an extension, so
/// `register_party_config` is the seam (go added `RegisterPartyConfig` for the
/// same reason).
///
/// ⚠ **An extension that keys configuration by a party and does not register
/// is fail-open and prints nothing.** This row drives the seam with a stand-in
/// predicate rather than `extensions/role`, because the seam is the mechanism
/// under test — the role wiring's own registration is asserted by the
/// `role_assignment_names_party` unit beside the paths it parses.
#[test]
fn an_extensions_party_keyed_configuration_binds_the_revocation() {
    // The stand-in: a predicate that reads a path only this test writes.
    fn names(li: &dyn LocationIndex, peer: &Hash) -> bool {
        li.get(&format!("/{LOCAL}/app/assignment/{}", peer.to_hex()))
            .is_some()
    }
    entity_peer::revocation::register_party_config("test-extension", names);

    let mut f = Fixture::new();
    let v = victim(0xB2);
    f.cs.put(v.identity.clone()).unwrap();

    // Control first: with nothing at the extension's path, the key holds
    // nothing here and its revocation is CACHED. Without this half, a
    // predicate that answered `true` for everything would pass the row below.
    let rev = revocation_entity(&v.hash);
    let sig = signature(&v.kp, v.hash, rev.content_hash);
    assert_eq!(
        f.deliver(&rev, &sig, &v.pid),
        RevocationRetention::Cached,
        "CONTROL: no extension entry names this key yet"
    );

    // Now the extension's configuration names it.
    let other = victim(0xB3);
    f.cs.put(other.identity.clone()).unwrap();
    let marker = Entity::new("app/assignment", to_ecf(&Value::Map(vec![]))).unwrap();
    let mh = marker.content_hash;
    f.cs.put(marker).unwrap();
    f.li.set(
        &format!("/{LOCAL}/app/assignment/{}", other.hash.to_hex()),
        mh,
    );

    let rev2 = revocation_entity(&other.hash);
    let sig2 = signature(&other.kp, other.hash, rev2.content_hash);
    assert_eq!(
        f.deliver(&rev2, &sig2, &other.pid),
        RevocationRetention::Bound,
        "rev 9: *any entry an extension keys by a party, such as a role assignment*. \
         go's trap T-4: cached, an eviction hands the role back."
    );
}

/// ⛔ **S-9 rev 9's SECOND tier — a chain rooted here, delivered beside the
/// revocation, binds it** (go's row `peer_revocation_beside_chain_rooted_here_bound`).
///
/// > *"A chain — the revocation arrives beside a chain rooted at this peer that
/// > verifies here and names the key. It is bound, and MAY be removed once `D ≥`
/// > that chain's latest `expires_at` + `S_MAX`. Every handshake-minted chain
/// > expires (S-7), so this tier is bounded by lifetimes, as markers are."*
///
/// ⚠ **This is the owner's remedy for a delegated key** — *"deliver the
/// revocation with the chain"* — and it is what keeps a cache flood from
/// reviving a delegation. Revision 5 added the arm, revision 7 narrowed it to
/// chains rooted at an **operator-chosen** grantee, and rev 9 withdrew *chosen*:
/// any chain rooted here counts, because the chain's own expiry bounds the
/// record.
///
/// ⚠ **`VERIFIES`, not *resolves*.** The control below delivers the same chain
/// with no signature over it: a link anyone can file would otherwise make any
/// key's revocation permanent, which is the unbounded store from the other
/// direction.
#[test]
fn a_revocation_beside_a_chain_rooted_here_is_bound_and_an_unsigned_chain_is_not() {
    let local_kp = Keypair::from_seed([0xC1u8; 32]);
    let local_identity_entity = local_kp.peer_entity().unwrap();
    let local_identity = local_identity_entity.content_hash;
    let local_pid = local_kp.peer_id().to_string();

    let delegate = |signed: bool| -> RevocationRetention {
        let cs = MemoryContentStore::new();
        let li = MemoryLocationIndex::new();
        let cache = BoundedRevocationCache::new(8);
        cs.put(local_identity_entity.clone()).unwrap();

        let v = victim(0xC2);
        cs.put(v.identity.clone()).unwrap();

        // A root this peer granted to the victim's key, with a lifetime — the
        // shape the handshake now mints.
        let root = entity_capability::CapabilityToken {
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(vec!["*".into()]),
                operations: entity_capability::IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::single(local_identity),
            grantee: v.hash,
            parent: None,
            created_at: 1,
            expires_at: Some(1_900_000_000_000),
            not_before: None,
            delegation_caveats: None,
        };
        let root_entity = root.to_entity().unwrap();

        let rev = revocation_entity(&v.hash);
        let self_sig = signature(&v.kp, v.hash, rev.content_hash);

        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(rev.content_hash, rev.clone());
        included.insert(self_sig.content_hash, self_sig);
        included.insert(root_entity.content_hash, root_entity.clone());
        included.insert(local_identity, local_identity_entity.clone());
        included.insert(v.hash, v.identity.clone());
        if signed {
            let link_sig = signature(&local_kp, local_identity, root_entity.content_hash);
            included.insert(link_sig.content_hash, link_sig);
        }

        let view = PeerRevocationView::new(&local_pid, &cs, &li)
            .with_identity(local_identity)
            .with_included(&included)
            .with_cache(&cache);
        accept_carried_peer_revocation(&rev, &view, &cs, &li, &cache)
    };

    assert_eq!(
        delegate(true),
        RevocationRetention::Bound,
        "rev 9: the chain is rooted here, verifies here and names the key, so the \
         revocation is bound — and it is bounded by the chain's own `expires_at`, not \
         by a quota"
    );
    assert_eq!(
        delegate(false),
        RevocationRetention::Cached,
        "CONTROL: *verified, never located*. A link with no signature over it is bytes \
         any fresh identity can file; admitting it would make every key's revocation \
         permanent on request, which is the unbounded store from the other side."
    );
}

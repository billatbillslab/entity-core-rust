//! The peer's [`RevocationView`] — S-7's chain walk, S-9's key checks, and the
//! bounded cache S-9 requires.
//!
//! ⭐ **One implementation, consulted from every site that asks "is this
//! revoked".** §5.2 pins the refusal order, which means the handshake, the
//! author check, the chain walk and `connect:renew` must all read the *same*
//! predicate. A seat that spells it four times has four predicates that agree
//! by coincidence, and each one reads as conformant on its own — the class
//! `AGENTS.md` records as the expensive half.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_protocol::RevocationView;
use entity_store::{ContentStore, LocationIndex};

/// An envelope's `included`, whichever map shape the call site holds.
///
/// ⚠ **Two shapes, deliberately, and this is not gratuitous generality.** The
/// dispatch path carries `BTreeMap` (an `Envelope`'s) and the outbound
/// credential path carries `HashMap` (a chain bundle's). A view that took only
/// one would push the other call site into building a throwaway copy of a map
/// it already holds — on every request.
pub trait IncludedLookup: Send + Sync {
    fn get_included(&self, h: &Hash) -> Option<Entity>;

    /// `signer`'s signature over `target`, from this set.
    ///
    /// Needed because S-7's multi-granter count runs **before** §6.5's
    /// signature ingest binds anything — see
    /// [`entity_protocol::RevocationView::signature_for`].
    fn find_signature(&self, target: &Hash, signer: &Hash) -> Option<Entity>;
}

impl IncludedLookup for BTreeMap<Hash, Entity> {
    fn get_included(&self, h: &Hash) -> Option<Entity> {
        self.get(h).cloned()
    }
    fn find_signature(&self, target: &Hash, signer: &Hash) -> Option<Entity> {
        entity_entity::find_signature_by_signer(self.values(), target, signer).cloned()
    }
}

impl IncludedLookup for HashMap<Hash, Entity> {
    fn get_included(&self, h: &Hash) -> Option<Entity> {
        self.get(h).cloned()
    }
    fn find_signature(&self, target: &Hash, signer: &Hash) -> Option<Entity> {
        entity_entity::find_signature_by_signer(self.values(), target, signer).cloned()
    }
}

/// S-9 §7.7 — **the bounded cache of revocations for keys this peer does not
/// know.**
///
/// ⛔ **Binding every revocation it receives is an unbounded store any free
/// identity can grow: open a session, revoke itself, repeat.** Identities are
/// free (§1.12 A3), so S-9 splits retention by *the authority the key holds
/// here*:
///
/// - **durable authority** (named in a policy or deny entry, holds or granted a
///   stored link with no `expires_at`, or signed a statement whose S-10 floor
///   we keep) → bound in the grow-only subtree, permanent;
/// - **authority that expires** (a stored link with `expires_at`, or the
///   revocation arrives beside a chain rooted here that names the key) → bound,
///   removable once `D ≥` that authority's end `+ S_MAX`;
/// - **only the floor, a session, or a record** → **this cache**.
///
/// ⚠ **"Known" must NOT mean "its `system/peer` is in my store."** Envelope
/// ingest stores every included identity (ours does, `ingest.rs` phase 1), so
/// that test lets any caller make its own fresh key known and fill the subtree.
/// Revision 5 withdrew *"a live session"* and *"a live record"* for the same
/// reason. What counts is a policy entry, a deny entry, or a stored link.
///
/// **Dropping an entry loses nothing a fresh identity could not already have
/// here** — and that sentence is true only of this case, which is why the
/// split exists at all. A floor-minted capability SHOULD carry `expires_at`
/// (S-9), so an eviction exposes only what a fresh identity holds, and only
/// until then.
#[derive(Debug)]
pub struct BoundedRevocationCache {
    /// Declared size (S-9: *"a bounded cache of declared size"*).
    capacity: usize,
    inner: Mutex<CacheInner>,
}

#[derive(Debug, Default)]
struct CacheInner {
    /// `system/peer` content hash → the revocation entity's hash.
    entries: HashMap<Hash, Hash>,
    /// Insertion order, for the eviction S-9 permits **only here**.
    order: VecDeque<Hash>,
}

/// The declared capacity. Stated as a constant rather than left implicit
/// because S-9 requires the bound to be *declared*.
pub const REVOCATION_CACHE_CAPACITY: usize = 1024;

impl Default for BoundedRevocationCache {
    fn default() -> Self {
        Self::new(REVOCATION_CACHE_CAPACITY)
    }
}

impl BoundedRevocationCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(CacheInner::default()),
        }
    }

    /// Hold a revocation for a key with no durable authority here.
    pub fn insert(&self, peer_entity: Hash, revocation: Hash) {
        let mut g = self.inner.lock().unwrap();
        if g.entries.insert(peer_entity, revocation).is_none() {
            g.order.push_back(peer_entity);
            while g.order.len() > self.capacity {
                if let Some(evicted) = g.order.pop_front() {
                    g.entries.remove(&evicted);
                }
            }
        }
    }

    pub fn contains(&self, peer_entity: &Hash) -> bool {
        self.inner.lock().unwrap().entries.contains_key(peer_entity)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The §5.1 / §7.7 reads, bound to this peer's store, tree and cache.
///
/// `included` is the envelope's, so a chain or a revocation that arrives
/// in-band resolves — §5.1's convention is **store-first, then `included`**,
/// and both halves matter: store-first so a locally-bound marker or identity
/// wins over anything the wire supplies, `included` at all so a references-only
/// frame can be walked.
pub struct PeerRevocationView<'a> {
    local_peer_id: &'a str,
    content_store: &'a dyn ContentStore,
    location_index: &'a dyn LocationIndex,
    included: Option<&'a (dyn IncludedLookup + 'a)>,
    cache: Option<&'a BoundedRevocationCache>,
    /// Entities the caller holds that are in neither place yet — a §7a.2a
    /// in-band presented capability, which is in the store under no hash until
    /// it is folded in. Without it `is_revoked` fails closed on an unwalkable
    /// chain and every in-band presented capability reads as revoked.
    extra: Vec<Entity>,
}

impl<'a> PeerRevocationView<'a> {
    pub fn new(
        local_peer_id: &'a str,
        content_store: &'a dyn ContentStore,
        location_index: &'a dyn LocationIndex,
    ) -> Self {
        Self {
            local_peer_id,
            content_store,
            location_index,
            included: None,
            cache: None,
            extra: Vec::new(),
        }
    }

    pub fn with_included(mut self, included: &'a (dyn IncludedLookup + 'a)) -> Self {
        self.included = Some(included);
        self
    }

    pub fn with_cache(mut self, cache: &'a BoundedRevocationCache) -> Self {
        self.cache = Some(cache);
        self
    }

    pub fn with_entity(mut self, e: Entity) -> Self {
        self.extra.push(e);
        self
    }
}

impl RevocationView for PeerRevocationView<'_> {
    fn resolve(&self, h: &Hash) -> Option<Entity> {
        if let Some(e) = self.extra.iter().find(|e| &e.content_hash == h) {
            return Some(e.clone());
        }
        self.content_store
            .get(h)
            .or_else(|| self.included.and_then(|m| m.get_included(h)))
    }

    fn locate(&self, path: &str) -> Option<Hash> {
        self.location_index.get(path)
    }

    fn local_peer_id(&self) -> &str {
        self.local_peer_id
    }

    /// The invariant pointer **and** this envelope's `included`.
    ///
    /// §6.5's ingest runs after `verify_request`, so on a first request the
    /// constituents' signatures over a multi-granter root exist only in
    /// `included` — and the trait default, reading the pointer alone, counted
    /// none of them and refused the capability as revoked.
    fn signature_for(&self, target: &Hash, signer: &Hash) -> Option<Entity> {
        if let Some(sig) = self.included.and_then(|m| m.find_signature(target, signer)) {
            return Some(sig);
        }
        // The durable half: a signature bound at the §3.5 pointer by an
        // earlier envelope's ingest. Kept second so a verified binding is
        // preferred only when the wire supplies nothing — both are verified
        // by the caller either way.
        let identity = self.resolve(signer)?;
        let peer = entity_types::PeerData::from_entity(&identity).ok()?;
        let signer_pid = peer.canonical_peer_id()?;
        let sig_hash = self.locate(&entity_hash::invariant_signature_path(&signer_pid, target))?;
        self.resolve(&sig_hash)
    }

    /// The trait default **widened by the cache**, which is the only thing a
    /// peer may add: S-9 requires the cache to be *"consulted wherever the
    /// subtree is"*, so a floor-only key's revocation refuses that key while it
    /// is held even though nothing was bound in the tree.
    fn key_revoked(&self, peer_entity: &Hash) -> bool {
        if let Some(cache) = self.cache {
            if cache.contains(peer_entity) {
                return true;
            }
        }
        // The durable subtrees, via the one implementation of the rule.
        RevocationView::key_revoked_durable(self, peer_entity)
    }
}

/// A view over an `Arc`-held store, for the sites that do not have borrows to
/// hand (the handshake, `connect:renew`, the liveness sweep).
pub struct OwnedRevocationView {
    pub local_peer_id: String,
    pub content_store: Arc<dyn ContentStore>,
    pub location_index: Arc<dyn LocationIndex>,
    pub cache: Arc<BoundedRevocationCache>,
}

impl RevocationView for OwnedRevocationView {
    fn resolve(&self, h: &Hash) -> Option<Entity> {
        self.content_store.get(h)
    }

    fn locate(&self, path: &str) -> Option<Hash> {
        self.location_index.get(path)
    }

    fn local_peer_id(&self) -> &str {
        &self.local_peer_id
    }

    fn key_revoked(&self, peer_entity: &Hash) -> bool {
        self.cache.contains(peer_entity) || RevocationView::key_revoked_durable(self, peer_entity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    #[test]
    fn the_cache_is_bounded_and_evicts_in_insertion_order() {
        let cache = BoundedRevocationCache::new(2);
        let a = Hash::compute("t", b"a");
        let b = Hash::compute("t", b"b");
        let c = Hash::compute("t", b"c");
        cache.insert(a, a);
        cache.insert(b, b);
        assert!(cache.contains(&a) && cache.contains(&b));
        cache.insert(c, c);
        assert_eq!(cache.len(), 2, "S-9: the cache has a DECLARED bound");
        assert!(!cache.contains(&a), "the oldest entry is the one dropped");
        assert!(cache.contains(&b) && cache.contains(&c));
    }

    /// ⭐ **The cache is read by `key_revoked`, not only written.** A bounded
    /// store nothing consults is not a mechanism, and the failure is silent:
    /// every durable-authority test still passes.
    #[test]
    fn a_cached_revocation_refuses_the_key_with_nothing_bound_in_the_tree() {
        let cs = MemoryContentStore::new();
        let li = MemoryLocationIndex::new();
        let cache = BoundedRevocationCache::new(8);
        let key = Hash::compute("system/peer", b"stolen");

        let view = PeerRevocationView::new("peer1", &cs, &li).with_cache(&cache);
        assert!(
            !view.key_revoked(&key),
            "control: nothing bound, nothing cached"
        );

        cache.insert(key, Hash::compute("system/peer/revocation", b"r"));
        assert!(
            view.key_revoked(&key),
            "S-9: a floor-only key's revocation is held in the cache and still refuses \
             that key while it is cached"
        );
    }
}

// ---------------------------------------------------------------------------
// S-9 §7.7 — accepting a carried `system/peer/revocation`
// ---------------------------------------------------------------------------

/// `system/peer/revocation`.
pub const TYPE_PEER_REVOCATION: &str = "system/peer/revocation";

/// Where a verified carried revocation was put.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationRetention {
    /// Bound in the grow-only subtree — the key holds **durable authority**
    /// here (a policy or deny entry, or a stored link).
    Bound,
    /// Held in the bounded cache — the key has **only** what any fresh
    /// identity gets.
    Cached,
    /// Already known; nothing changed.
    AlreadyKnown,
    /// Not a verified self-revocation, so not a statement at all.
    Refused,
}

/// ⛔ **S-9 §7.7 — *"A revocation is accepted from anywhere, and kept as long
/// as the authority it cancels"* `[MUST]`.**
///
/// > *"A peer that receives a `system/peer/revocation` — in the `included` of
/// > any envelope, **including one whose request is then refused** — verifies
/// > that its signature's `signer` is `peer` and that it verifies against that
/// > key."*
///
/// The *"including one whose request is then refused"* clause is why this runs
/// where envelope ingest runs rather than inside a handler: a caller with no
/// capability still has to be able to deliver a key's own revocation, and the
/// only party that can speak for a key without a third party is the key
/// itself. **Signed by a thief, such a statement can only destroy the key,
/// never extend it** (OpenPGP's self-revocation), which is what makes
/// accepting it from anyone safe.
///
/// **What is kept where** — the retention split exists because identities are
/// free (§1.12 A3), so binding every revocation received is an unbounded store
/// any identity can grow: open a session, revoke itself, repeat.
///
/// ⚠ **"Known" must NOT mean "its `system/peer` is in my store."** Envelope
/// ingest stores every included identity (`ingest.rs` phase 1 does), so that
/// test lets any caller make its own fresh key known. Revision 5 withdrew *"a
/// live session"* and *"a live record"* for the same reason, and confirmed go's
/// exclusion of *"stored in the content store"*. What counts is a **policy
/// entry, a deny entry, or a stored capability link**.
pub fn accept_carried_peer_revocation(
    revocation: &Entity,
    view: &PeerRevocationView<'_>,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    cache: &BoundedRevocationCache,
) -> RevocationRetention {
    use entity_protocol::RevocationView;

    if revocation.entity_type != TYPE_PEER_REVOCATION {
        return RevocationRetention::Refused;
    }
    let Some(peer) = peer_revocation_subject(revocation) else {
        return RevocationRetention::Refused;
    };

    // (a) *"verifies that its signature's `signer` is `peer` and that it
    //     verifies against that key"* — a self-revocation, and nothing else.
    //     A revocation signed by anybody but its subject is not a statement
    //     the subject made, and `peer_revocation_by_wrong_signer_ignored` is
    //     the row that drives it. ⚠ go notes both seats pass that row today
    //     *for the wrong reason* — by ignoring every carried revocation —
    //     which is exactly why the positive half below has to work.
    let Some(identity) = view.resolve(&peer) else {
        return RevocationRetention::Refused;
    };
    let Ok(peer_data) = entity_types::PeerData::from_entity(&identity) else {
        return RevocationRetention::Refused;
    };
    let Some(sig) = find_self_signature(revocation, &peer, view) else {
        return RevocationRetention::Refused;
    };
    if !entity_handler::signature_verifies(&peer_data, &sig) {
        return RevocationRetention::Refused;
    }

    if view.key_revoked(&peer) {
        return RevocationRetention::AlreadyKnown;
    }

    // (b) The retention split.
    if key_holds_durable_authority(&peer, view, location_index) {
        let path = entity_hash::peer_revocation_path(view.local_peer_id(), &peer);
        if content_store.put(revocation.clone()).is_ok() {
            location_index.set(&path, revocation.content_hash);
            return RevocationRetention::Bound;
        }
        return RevocationRetention::Refused;
    }

    // *"Dropping it loses nothing a fresh identity could not already have
    // here"* — and that sentence is true ONLY of this case.
    cache.insert(peer, revocation.content_hash);
    RevocationRetention::Cached
}

/// Does this key hold authority here that a revocation needs to cancel
/// durably? (S-9's first two retention classes.)
///
/// ⚠ **Each of the three tests is a thing an attacker cannot manufacture for
/// a key it controls**, which is the property the whole split rests on:
/// a policy entry and a deny entry are the operator's writes, and a stored
/// capability link was granted by this peer or presented on a chain rooted
/// here. Adding a fourth test keyed on anything a caller supplies — *"its
/// identity is in my store"*, *"it has a live session"*, *"it has a record"* —
/// reopens the unbounded store, and revision 5 withdrew exactly the last two.
fn key_holds_durable_authority(
    peer: &Hash,
    view: &PeerRevocationView<'_>,
    location_index: &dyn LocationIndex,
) -> bool {
    use entity_protocol::RevocationView;
    let pid = view.local_peer_id();
    let hex = peer.to_hex();

    // A policy entry, in either §6.2 lookup form.
    if location_index
        .get(&format!("/{pid}/system/capability/policy/{hex}"))
        .is_some()
    {
        return true;
    }
    // A deny entry — the operator already has an opinion about this key.
    if location_index
        .get(&entity_hash::peer_deny_path(pid, peer))
        .is_some()
    {
        return true;
    }
    // A stored capability link this key holds or granted. Scanning the grants
    // subtree is the shape available here; a peer that issues many should keep
    // a reverse index.
    let prefix = format!("/{pid}/system/capability/grants/");
    location_index.list(&prefix).into_iter().any(|entry| {
        view.resolve(&entry.hash)
            .and_then(|e| entity_capability::CapabilityToken::from_entity(&e).ok())
            .is_some_and(|t| {
                &t.grantee == peer
                    || match &t.granter {
                        entity_capability::Granter::Single(h) => h == peer,
                        entity_capability::Granter::Multi(m) => m.signers.contains(peer),
                    }
            })
    })
}

/// The `peer` field of a `system/peer/revocation` — the revoked key's
/// `system/peer` entity hash.
pub fn peer_revocation_subject(revocation: &Entity) -> Option<Hash> {
    let value: ciborium::Value = ciborium::from_reader(revocation.data.as_slice()).ok()?;
    value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("peer"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok())
}

/// The signature over `revocation` whose `signer` is `peer` itself.
///
/// ⭐ **Resolved through the §3.5 invariant pointer, not by scanning the
/// envelope** — and that is a dependency on ordering worth stating: §6.5's
/// signature ingest runs **before** this, and under S-10 it binds a signature
/// only after verifying it. So the pointer under the revoked key's own
/// peer-id either holds a verified self-signature or holds nothing, and
/// scanning `included` would be a second, weaker path to the same answer.
///
/// The signature is re-verified below anyway (`signature_verifies`): the
/// pointer says *somebody verified this*, and S-11's posture is that an
/// authority-bearing statement is checked where it is used, not trusted
/// because a slot is occupied.
fn find_self_signature(
    revocation: &Entity,
    peer: &Hash,
    view: &PeerRevocationView<'_>,
) -> Option<entity_types::SignatureData> {
    use entity_protocol::RevocationView;
    let identity = view.resolve(peer)?;
    let peer_data = entity_types::PeerData::from_entity(&identity).ok()?;
    let signer_pid = peer_data.canonical_peer_id()?;
    let sig_hash = view.locate(&entity_hash::invariant_signature_path(
        &signer_pid,
        &revocation.content_hash,
    ))?;
    let sig_entity = view.resolve(&sig_hash)?;
    let sig = entity_types::SignatureData::from_entity(&sig_entity).ok()?;
    (sig.signer == *peer && sig.target == revocation.content_hash).then_some(sig)
}

/// ⛔ **S-9 §7.7 — end every session with a key whose revocation has just
/// become known `[MUST]`** (rev 4, L-10).
///
/// > *"A key that is revoked mid-session authenticates nothing more on that
/// > session than on a new one."*
///
/// ⚠ **Fired from where every BIND passes, not only from envelope ingest**
/// (go `-07-c` §3.4): *"A deny entry the operator writes through `tree:put`
/// ends sessions too."* The two callers are the wire-ingest path and the
/// reserved-subtree write path; both funnel here so the rule has one body.
///
/// The argument is the revoked key's `system/peer` **content hash**, because
/// that is what a revocation names — and the session registry is keyed by
/// `peer_id`, so the derivation has to happen here. A key whose identity
/// entity we cannot resolve has no session we could be holding under its
/// peer-id either, so that case is a no-op rather than a failure.
pub fn end_sessions_with_key(shared: &crate::PeerShared, peer_entity: &Hash) -> usize {
    end_sessions_with_key_in(
        shared.content_store.as_ref(),
        shared.remote.as_ref(),
        peer_entity,
    )
}

/// [`end_sessions_with_key`] over the two pieces it actually needs.
///
/// ⚠ **Not a `Weak<PeerShared>`, and the reason is a real property of this
/// tree:** `Peer::shared()` constructs a **fresh** `Arc<PeerShared>` on every
/// call (it is a snapshot of cloned handles, not a singleton), so a `Weak` to
/// one would be dead the moment that snapshot dropped — and a hook holding a
/// dead `Weak` is a session-ending rule that silently never fires.
pub fn end_sessions_with_key_in(
    content_store: &dyn ContentStore,
    remote: &crate::remote::RemoteState,
    peer_entity: &Hash,
) -> usize {
    let Some(identity) = content_store.get(peer_entity) else {
        return 0;
    };
    let Ok(peer) = entity_types::PeerData::from_entity(&identity) else {
        return 0;
    };
    let Some(pid) = peer.canonical_peer_id() else {
        return 0;
    };
    let dropped = remote.end_sessions_with(&pid);
    if dropped > 0 {
        tracing::warn!(
            peer_id = %pid,
            dropped,
            "S-9: ended live sessions with a revoked key"
        );
    }
    dropped
}

/// ⛔ **S-9's session-ending clause, fired from where every BIND passes
/// `[MUST]`** (rev 4; go `-07-c` §3.4).
///
/// > *"Binding a revocation, or a deny entry without `before`, ends every
/// > session with that key."*
///
/// ⚠ **Not only from envelope ingest.** go's warning, in terms: *"Put the
/// session-ending hook where every bind passes, not only at ingest. **A deny
/// entry the operator writes through `tree:put` ends sessions too.** go fires
/// it from its single tree-bind choke point (the same one S-10 uses)."* A
/// revocation the operator writes by hand is the case an ingest-only hook
/// misses, and it is precisely the case an operator reaches for when a key is
/// known stolen — so the hole is in the most urgent path.
///
/// The hook watches the two reserved subtrees whose binding has this
/// consequence. A **dated** deny entry does **not** end sessions: it applies
/// to statements at or before its `before`, not to the key.
pub struct PeerRevocationSessionHook {
    local_peer_id: String,
    content_store: Arc<dyn ContentStore>,
    remote: Arc<crate::remote::RemoteState>,
}

impl PeerRevocationSessionHook {
    pub fn new(
        local_peer_id: String,
        content_store: Arc<dyn ContentStore>,
        remote: Arc<crate::remote::RemoteState>,
    ) -> Self {
        Self {
            local_peer_id,
            content_store,
            remote,
        }
    }

    /// The `system/peer` hash a path under one of the two subtrees names, when
    /// binding it should end sessions.
    fn subject_of(&self, path: &str, event: &entity_store::TreeChangeEvent) -> Option<Hash> {
        let revocations = format!(
            "/{}/{}",
            self.local_peer_id,
            entity_protocol::PEER_REVOCATIONS_PREFIX
        );
        let deny = format!(
            "/{}/{}",
            self.local_peer_id,
            entity_protocol::PEER_DENY_PREFIX
        );
        if let Some(hex) = path.strip_prefix(&revocations) {
            return hash_from_hex(hex);
        }
        if let Some(hex) = path.strip_prefix(&deny) {
            // *"a deny entry WITHOUT `before`"* — the `everything` form. A
            // dated one bounds statements, not the key, so ending sessions on
            // it would refuse a peer whose current statements are fine.
            let entry = self.content_store.get(&event.hash)?;
            if deny_entry_has_before(&entry) {
                return None;
            }
            return hash_from_hex(hex);
        }
        None
    }
}

fn hash_from_hex(hex: &str) -> Option<Hash> {
    let hex = hex.split('/').next()?;
    if hex.len() % 2 != 0 {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    Hash::from_bytes(&bytes?).ok()
}

fn deny_entry_has_before(entity: &Entity) -> bool {
    let Ok(value) = ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice()) else {
        return false;
    };
    value
        .as_map()
        .is_some_and(|m| m.iter().any(|(k, _)| k.as_text() == Some("before")))
}

impl entity_store::SyncTreeHook for PeerRevocationSessionHook {
    fn on_tree_change(
        &self,
        event: &entity_store::TreeChangeEvent,
        _ctx: &mut entity_store::ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        // Observe-only: ending a session is never a reason to halt the write
        // that caused it. The revocation must land whatever happens here.
        if let Some(subject) = self.subject_of(&event.path, event) {
            end_sessions_with_key_in(self.content_store.as_ref(), self.remote.as_ref(), &subject);
        }
        Ok(())
    }

    fn name(&self) -> &str {
        "peer-revocation-session-hook"
    }

    fn handler_pattern(&self) -> &str {
        "system/peer"
    }
}

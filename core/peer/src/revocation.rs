//! The peer's [`RevocationView`] — S-7's chain walk over this peer's store,
//! tree and the request's `included`.
//!
//! ⭐ **One implementation, consulted from every site that asks "is this
//! revoked".** §5.2 pins the refusal order, which means the handshake, the
//! author check, the chain walk and `connect:renew` must all read the *same*
//! predicate. A seat that spells it four times has four predicates that agree
//! by coincidence, and each one reads as conformant on its own — the class
//! `AGENTS.md` records as the expensive half.
//!
//! ⛔ **S-9 IS WITHDRAWN AND MOST OF THIS FILE WENT WITH IT** (revision 12).
//! Deleted: `BoundedRevocationCache` and `REVOCATION_CACHE_CAPACITY`, the
//! `key_revoked` override that read it, `TYPE_PEER_REVOCATION`,
//! `accept_carried_peer_revocation` and `RevocationRetention`, the
//! party-configuration registry (`register_party_config` / `PartyConfigNames`),
//! `peer_revocation_subject`, `end_sessions_with_key{,_in}` and
//! `PeerRevocationSessionHook`, and `OwnedRevocationView`'s cache field.
//!
//! Revision 14 §0.4 is the reason: *"A stolen identity key is that identity.
//! What it holds beyond any fresh identity is exactly what policy entries and
//! tokens grant it: the operator withdraws the policy entry (`configure` or
//! `tree:put`) and `revoke`s the tokens it knows… A broadcast self-revocation
//! every peer honours automatically is a distribution mechanism for identity
//! continuity, which landed §1.5a routes to `EXTENSION-IDENTITY`; it belongs
//! there, if anywhere."*
//!
//! ⚠ **We argued to keep the cache and we were arguing the wrong question.**
//! This seat held `BoundedRevocationCache` deliberately, seconded go's `R10-2`
//! to delete S-9's cache *note*, and routed a sharper argument for why the note
//! made the cache wire-observable at `authenticate`. All of that was about
//! whether the core may legislate a cache. Arch deleted **the item**, and the
//! cache question dissolved. *A well-argued position about a mechanism's detail
//! does not survive the mechanism.*

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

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

    /// Every entity in this set, for the one consumer that has to **scan**
    /// rather than look up: S-9's second retention tier asks whether *any* chain
    /// this envelope carries is rooted here and names the revoked key (rev 9),
    /// and the revocation does not say which link that would be.
    ///
    /// ⚠ **Required, not defaulted.** A default returning nothing would make a
    /// map that forgot to implement it read exactly like an envelope carrying no
    /// chain — and the consequence is a revocation silently cached instead of
    /// bound, which an eviction then undoes.
    fn entities(&self) -> Vec<Entity>;
}

impl IncludedLookup for BTreeMap<Hash, Entity> {
    fn get_included(&self, h: &Hash) -> Option<Entity> {
        self.get(h).cloned()
    }
    fn find_signature(&self, target: &Hash, signer: &Hash) -> Option<Entity> {
        entity_entity::find_signature_by_signer(self.values(), target, signer).cloned()
    }
    fn entities(&self) -> Vec<Entity> {
        self.values().cloned().collect()
    }
}

impl IncludedLookup for HashMap<Hash, Entity> {
    fn get_included(&self, h: &Hash) -> Option<Entity> {
        self.get(h).cloned()
    }
    fn find_signature(&self, target: &Hash, signer: &Hash) -> Option<Entity> {
        entity_entity::find_signature_by_signer(self.values(), target, signer).cloned()
    }
    fn entities(&self) -> Vec<Entity> {
        self.values().cloned().collect()
    }
}

/// The §5.1 reads, bound to this peer's store, tree and this request's
/// `included`.
///
/// `included` is the envelope's, so a chain that arrives in-band resolves —
/// §5.1's convention is **store-first, then `included`**, and both halves
/// matter: store-first so a locally-bound marker or identity wins over anything
/// the wire supplies, `included` at all so a references-only frame can be
/// walked.
pub struct PeerRevocationView<'a> {
    local_peer_id: &'a str,
    content_store: &'a dyn ContentStore,
    location_index: &'a dyn LocationIndex,
    included: Option<&'a (dyn IncludedLookup + 'a)>,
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
            extra: Vec::new(),
        }
    }

    pub fn with_included(mut self, included: &'a (dyn IncludedLookup + 'a)) -> Self {
        self.included = Some(included);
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
    /// none of them.
    ///
    /// ⚠ **The consequence moved at revision 14 and the defect did not.** With
    /// the signature count inside `is_revoked` the symptom was `403
    /// capability_revoked`; revision 14 moved the count to landed §5.5 M4, so
    /// the same resolution gap now presents at chain verification. Same cause,
    /// same fix, different status — which is exactly the kind of thing that
    /// makes a row look fixed when the bug moved.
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

    // ⛔ **NO `marker_exists` OVERRIDE, and no `key_revoked` override either.**
    // Revision 10's A-32 withdrew the marker cache; revision 12 withdrew S-9
    // and with it the key tier the cache widened. **The durable marker subtree
    // is the whole of the answer**, which is what `AGENTS.md` records as markers
    // being the sole revocation authority.
}

/// A view over an `Arc`-held store, for the sites that do not have borrows to
/// hand (the handshake, `connect:renew`, the liveness sweep).
pub struct OwnedRevocationView {
    pub local_peer_id: String,
    pub content_store: Arc<dyn ContentStore>,
    pub location_index: Arc<dyn LocationIndex>,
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
}

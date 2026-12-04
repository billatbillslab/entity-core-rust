//! ⛔ **§7 rev 7 R-3 — THE SEAM GATE, and nothing else now `[MUST]`.**
//!
//! > *"With the mode on, a seam operation is authorized like any other, by a
//! > capability covering `system/validate/*`, which **neither the floor (§4.4)
//! > nor the `default` entry may cover**; the harness holds one from the
//! > operator. Without it: **`403 capability_denied`**. … `elapse` then
//! > `discard` raises `R`, which never falls, past every deadline, after which
//! > the peer mints and signs nothing (`F < R`)."*
//!
//! ⛔ **THE DURABLE-WRITE BOUND AND THE CHOSEN SET ARE WITHDRAWN** (rev 9 §15).
//! Revisions 4 to 8 bounded the revocation store with a per-revoker quota and
//! then with *"a party the operator chose"* to charge it to. Both are gone,
//! with every rule conditioned on them: the payer, `charged_to`, the `429`, the
//! root-grant subset test, the chosen arms of S-9 and of ingestion. **The bound
//! is lifetime** — `entity_protocol::chain_verifies_rooted_here` is the
//! predicate that replaced this one, and a record is bound only when its
//! lifetime is computable here.
//!
//! What survives is the *seam* rule, which rev 9 keeps as rev 7 wrote it, and
//! the dispatch-time arm of it that rev 8's §14 records as *"permitted, and it
//! agrees"*. The three reads below are that arm's: a root granted to this peer
//! itself, to a key an exact-match policy entry names with grants, a
//! single-granter root the operator bound, or a multi-granter root of a group
//! this peer holds or has signed.
//!
//! ⚠ **Rev 9 withdrew the *concept* this arm is phrased in and kept the arm.**
//! §7's bullet still reads *"neither may be reachable by a caller the operator
//! did not choose"*, and there is no longer a definition of *chosen* anywhere in
//! the text. So this is a **local hardening on top of the ordinary scope check**
//! (the floor does not cover `system/validate/*`, so a floor-only caller is
//! refused with or without it) — routed to arch, and `entity-core-go` kept the
//! same withdrawn definition for the same reason (`seamChainAllowed`).
//! [`BoundedMarkerCache`] stays: rev 9 keeps the cache, for a revoke whose
//! lifetime is not known here.

use entity_capability::{CapabilityToken, Granter};
use entity_entity::Entity;
use entity_hash::Hash;

use crate::verify::{collect_authority_chain, LocalPeer};

/// What this peer's own configuration says about a chain's root — the reads the
/// seam gate makes. Supplied by the layer that holds the tree, because the
/// predicate is a tree read and this crate has no store.
pub trait OperatorChoices {
    /// Is `identity` named by an **exact-match** `system/capability/policy/{peer}`
    /// entry whose `grants` are **non-empty**?
    ///
    /// ⛔ **The `default` entry MUST NOT satisfy this, and neither may the
    /// floor** (rev 7 R-2: *"The floor names no one"*). An implementation that
    /// lets the fallback entry answer `true` here has re-opened the whole item:
    /// every authenticated stranger becomes operator-chosen, and the bound
    /// bounds nothing. The empty-`grants` form is the **policy withdrawal**
    /// form — an entry that exists in order to grant nothing — so it is not a
    /// choice of a party either.
    fn exact_policy_entry_grants(&self, identity: &Hash) -> bool;

    /// Did this peer's operator **bind** a root link to `identity` in this
    /// peer's own tree? (The second half of *"an operator-chosen grantee"*.)
    ///
    /// ⚠ **A root this peer MINTED is not a root this peer BOUND.** `request`
    /// and `authenticate` mint under the floor and hand the token to the
    /// caller; neither binds it at a tree path. If an implementation ever
    /// starts binding minted tokens, this predicate stops distinguishing a
    /// floor-minted root from an operator-chosen one and the bound collapses —
    /// which is why *"however the capability is stored"* is in the ruling.
    fn operator_bound_root_for(&self, identity: &Hash) -> bool;

    /// Does this peer **hold the group** of a multi-granter root with these
    /// signers and threshold, **or has it signed that root**?
    ///
    /// Either one makes every constituent of the root a party the operator
    /// chose: S-11 (1) lets a peer sign only a held group, *"so its signature
    /// is the record that the operator chose that set"*.
    fn group_held_or_root_signed(&self, root_hash: &Hash, granter: &Granter) -> bool;
}

/// ⛔ **The seam gate: is `system/validate/*` reachable on this chain?** (§7
/// rev 7 R-3, kept by rev 9.)
///
/// `resolve` is the chain resolver — for an inbound EXECUTE it reads the
/// envelope's `included` first, exactly as verification did.
///
/// ⚠ **Fails closed on every uncertainty**, and the list matters: an
/// unresolvable chain, a chain too deep, a root that does not decode and a root
/// whose grantee is nobody's all answer `false`. On the other side of this gate
/// are `elapse`/`discard`, which raise `R` past every deadline, and
/// `discovery-dial`, which dials where its caller aims it.
pub fn seam_chain_allowed<R, C>(leaf: &Hash, local: &LocalPeer<'_>, resolve: R, choices: &C) -> bool
where
    R: Fn(&Hash) -> Option<Entity>,
    C: OperatorChoices + ?Sized,
{
    let Ok(chain) = collect_authority_chain(leaf, &resolve) else {
        return false;
    };
    let Some((root_entity, root_fields)) = chain.last() else {
        return false;
    };

    // A multi-granter root: the group is this peer's own configuration, or this
    // peer's verified signature on the root stands for it (S-11 (1)).
    if let Granter::Multi(_) = &root_fields.granter {
        return choices.group_held_or_root_signed(&root_entity.content_hash, &root_fields.granter);
    }

    // A single-granter root granted to this peer itself is the operator's own
    // tooling — the first of §7's conferral forms, and the one the harness
    // reaches a local seam through.
    let grantee = root_fields.grantee;
    if grantee == local.identity {
        return true;
    }
    choices.exact_policy_entry_grants(&grantee) || choices.operator_bound_root_for(&grantee)
}

/// ⭐ **THE implementation of [`OperatorChoices`], over this peer's tree.**
///
/// ⚠ **One implementation because two callers still ask one of its questions**:
/// the seam gate above, and the `revoke` handler's withdrawal condition, which
/// needs *"this peer holds the root's group or has signed the root"* (S-7 rev 7
/// G-5, which rev 9 keeps). Two spellings would agree by coincidence, and each
/// would read as correct on its own — the class `AGENTS.md` records as the
/// expensive half. The third caller is gone with the bound it served: an inbound
/// EXECUTE's `included` is now request-scoped for everyone (S-10 rev 9).
pub struct TreeOperatorChoices<'a> {
    pub local_peer_id: &'a str,
    pub local_identity: Hash,
    pub content_store: &'a dyn entity_store::ContentStore,
    pub location_index: &'a dyn entity_store::LocationIndex,
    /// ⛔ **This request's signature lookup, and WITHOUT IT THE MULTI-GRANTER
    /// ARM DEADLOCKS.**
    ///
    /// *"the local peer holds the root's group **or has itself signed the
    /// root**"*. Reading only the §3.5 pointer makes that second disjunct
    /// unreachable on a root's **first** use: our signature over the root used
    /// to be bound by §6.5's ingest, and ingest only bound when the verdict was
    /// already yes — which for a multi-granter root is *this very predicate*.
    /// Pointer empty → request-scoped → nothing bound → pointer empty for ever.
    /// **Rev 9 makes carriage persist nothing at all**, so the pointer is now
    /// empty on a first use at every seat and this lookup is the only path.
    ///
    /// ⚠ **Measured, and it presented three steps downstream**: go's
    /// `withdrawal_charged_to_constituent_without_cosignatures` refused a
    /// constituent's withdrawal of a root *"this peer signed and has seen in
    /// use"* — the signing was real, the binding never happened, and the
    /// failure named the withdrawal rather than the ingest.
    ///
    /// `(target, signer) -> signature entity`, resolving `included` first —
    /// the shape of `RevocationView::signature_for`. `None` means *this call
    /// site has no request in hand*, and then the pointer is all there is.
    pub signature_for: Option<&'a SignatureLookup<'a>>,
}

/// `(target, signer) -> the signature entity`, if this request can see one.
pub type SignatureLookup<'a> = dyn Fn(&Hash, &Hash) -> Option<Entity> + 'a;

impl OperatorChoices for TreeOperatorChoices<'_> {
    fn exact_policy_entry_grants(&self, identity: &Hash) -> bool {
        // ⛔ **EXACT match only.** The `default` entry is deliberately not
        // consulted: *"The floor and the `default` entry name no one."* A
        // fallback that answered here would make every authenticated stranger
        // operator-chosen and the bound would bound nothing.
        let hex = identity.to_hex();
        let by_hex = format!("/{}/system/capability/policy/{}", self.local_peer_id, hex);
        if let Some(n) = self.policy_entry_grant_count(&by_hex) {
            return n > 0;
        }
        // The §3.6 v7.65 pre-contact Base58 form is the same entry the operator
        // wrote, before canonicalization had a public key to work from.
        if let Some(b58) = self
            .content_store
            .get(identity)
            .filter(|e| e.entity_type == entity_crypto::TYPE_PEER)
            .and_then(|e| entity_types::PeerData::from_entity(&e).ok())
            .and_then(|p| p.canonical_peer_id())
        {
            let by_b58 = format!("/{}/system/capability/policy/{}", self.local_peer_id, b58);
            if let Some(n) = self.policy_entry_grant_count(&by_b58) {
                return n > 0;
            }
        }
        false
    }

    fn operator_bound_root_for(&self, identity: &Hash) -> bool {
        let prefix = format!("/{}/system/capability/grants/", self.local_peer_id);
        for entry in self.location_index.list(&prefix) {
            let Some(entity) = self.content_store.get(&entry.hash) else {
                continue;
            };
            let Some(token) = self.token_at(&entity) else {
                continue;
            };
            if token.parent.is_some() || &token.grantee != identity {
                continue;
            }
            if token.granter.as_single() == Some(&self.local_identity) {
                return true;
            }
        }
        false
    }

    fn group_held_or_root_signed(&self, root_hash: &Hash, granter: &Granter) -> bool {
        let Some(multi) = granter.as_multi() else {
            return false;
        };
        if self.holds_group(multi) {
            return true;
        }
        // The §3.5 pointer: a signature of ours bound by an earlier envelope.
        if self
            .location_index
            .get(&entity_hash::invariant_signature_path(
                self.local_peer_id,
                root_hash,
            ))
            .is_some()
        {
            return true;
        }
        // …and this request's own `included`, **verified**. See the field doc
        // for why the pointer alone cannot answer this on a first use.
        //
        // ⛔ **VERIFIED, not merely located, and the difference is an
        // escalation.** A signature entity is caller-supplied bytes: an
        // attacker can file one claiming `signer = this peer` for nothing. If
        // locating it were enough, any fresh identity would turn its own root
        // into an operator-chosen one and buy every durable write the bound
        // exists to deny. Verifying it against **our own** key costs one
        // signature check and is exact — only we can produce one.
        let Some(lookup) = self.signature_for else {
            return false;
        };
        let Some(sig_entity) = lookup(root_hash, &self.local_identity) else {
            return false;
        };
        let Ok(sig) = entity_types::SignatureData::from_entity(&sig_entity) else {
            return false;
        };
        if sig.signer != self.local_identity || &sig.target != root_hash {
            return false;
        }
        // Our own identity entity is always in our own store.
        let Some(me) = self.content_store.get(&self.local_identity) else {
            return false;
        };
        let Ok(peer) = entity_types::PeerData::from_entity(&me) else {
            return false;
        };
        entity_handler::signature_verifies(&peer, &sig)
    }
}

impl TreeOperatorChoices<'_> {
    /// `Some(n)` when a `system/capability/policy-entry` is bound there, `n`
    /// being its `grants` length. `Some(0)` is the **policy withdrawal** form —
    /// an entry written in order to grant nothing — which is not a choice of a
    /// party, so the caller tests `> 0` rather than `is_some`.
    fn policy_entry_grant_count(&self, path: &str) -> Option<usize> {
        let h = self.location_index.get(path)?;
        let entity = self.content_store.get(&h)?;
        if entity.entity_type != entity_types::TYPE_CAP_POLICY_ENTRY {
            return None;
        }
        let val: ciborium::Value = ciborium::de::from_reader(entity.data.as_slice()).ok()?;
        for (k, v) in val.as_map()? {
            if k.as_text() == Some("grants") {
                return Some(v.as_array()?.len());
            }
        }
        None
    }

    /// A `system/capability/token`, directly or through the
    /// `system/capability/grant` pointer that `grants/{pattern}` usually holds.
    fn token_at(&self, entity: &Entity) -> Option<CapabilityToken> {
        match entity.entity_type.as_str() {
            entity_types::TYPE_CAP_TOKEN => CapabilityToken::from_entity(entity).ok(),
            entity_types::TYPE_CAP_GRANT => {
                let val: ciborium::Value =
                    ciborium::de::from_reader(entity.data.as_slice()).ok()?;
                let mut token_hash = None;
                for (k, v) in val.as_map()? {
                    if k.as_text() == Some("token") {
                        token_hash = Hash::from_bytes(v.as_bytes()?).ok();
                    }
                }
                let e = self.content_store.get(&token_hash?)?;
                CapabilityToken::from_entity(&e).ok()
            }
            _ => None,
        }
    }

    /// ⛔ **Does this peer HOLD the root's group? One hash, never a scan**
    /// (S-7 / S-11 rev 6 #2, with rev 7's re-check).
    ///
    /// Sort the root's `signers` bytewise ascending, hash `{signers,
    /// threshold}` as a **`system/capability/multi-granter-group`** entity (rev
    /// 8 R-e), and look at `system/capability/multi-granters/{hex(h)}`. Then
    /// **re-check what was found** — each clause load-bearing:
    ///
    /// - **its content hash is `h`**, because a location index maps a path to a
    ///   hash and does not promise the entity there is the one the path names,
    ///   and the path is computed from caller-influenced bytes;
    /// - **`signers` sorted and distinct, M3 holds** — `validate_group`;
    /// - **the type is the group's**, which is what rev 8 bought: the
    ///   *audience-absent* predicate this used to need is gone, because a root's
    ///   granter and a held group no longer share a type string and so can never
    ///   hash to each other's path.
    ///
    /// `h` is computed under **this peer's own** content-hash format: the group
    /// is local configuration, so the root issuer's format does not apply.
    /// `Entity::new` reads the process home, which is right here and is the
    /// opposite of the `hello`-authoring rule — stated because the two sit one
    /// `Entity::new` apart and the correct answer differs.
    pub fn holds_group(&self, multi: &entity_capability::MultiGranter) -> bool {
        let Some(h) = multi_granter_group_hash(multi) else {
            return false;
        };
        let path = entity_hash::multi_granter_group_path(self.local_peer_id, &h);
        let Some(bound) = self.location_index.get(&path) else {
            return false;
        };
        if bound != h {
            return false;
        }
        let Some(entity) = self.content_store.get(&bound) else {
            return false;
        };
        // ⛔ **The GROUP type, not the granter's** (rev 8 R-e). A root's granter
        // carries an `audience` and is `system/capability/multi-granter`; a
        // group is `{signers, threshold}` and is
        // `system/capability/multi-granter-group`. With one type string for
        // both, *"a root stored under a group path would vouch for its own
        // group"* and the predicate needed an audience-absent clause to say so;
        // the type string is inside the hashed bytes, so it says it instead.
        if entity.content_hash != h
            || entity.entity_type != entity_types::TYPE_CAP_MULTI_GRANTER_GROUP
        {
            return false;
        }
        let value: ciborium::Value = match ciborium::de::from_reader(entity.data.as_slice()) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let group = match entity_capability::decode_granter(&value) {
            Ok(Granter::Multi(m)) => m,
            _ => return false,
        };
        group.validate_group().is_ok()
            && group.threshold == multi.threshold
            && group.signers == sorted_signers(multi)
    }
}

/// The root's `signers`, sorted bytewise ascending — the form a held group is
/// bound in, and therefore the form its hash is computed over.
pub fn sorted_signers(multi: &entity_capability::MultiGranter) -> Vec<Hash> {
    let mut signers = multi.signers.clone();
    signers.sort_by_key(|a| a.to_bytes());
    signers
}

/// The hash at which a root's group definition would be bound (rev 6 #2, typed
/// by rev 8 R-e).
pub fn multi_granter_group_hash(multi: &entity_capability::MultiGranter) -> Option<Hash> {
    let group = entity_capability::MultiGranter {
        signers: sorted_signers(multi),
        threshold: multi.threshold,
        // **Absent** — a group is `{signers, threshold}`. One group, many roots.
        // The group type does not carry the field at all (rev 8 R-e), so the
        // encoded bytes are the type's full field set.
        audience: None,
    };
    let value = entity_capability::encode_granter(&Granter::Multi(group));
    Entity::new(
        entity_types::TYPE_CAP_MULTI_GRANTER_GROUP,
        entity_ecf::to_ecf(&value),
    )
    .ok()
    .map(|e| e.content_hash)
}

/// The same question for a leaf token already decoded, when the caller holds
/// the chain in hand rather than a resolver.
pub fn root_grantee_of(chain: &[(Entity, CapabilityToken)]) -> Option<Hash> {
    chain.last().map(|(_, t)| t.grantee)
}

/// ⛔ **The bounded cache a revoke of UNKNOWN LIFETIME lands in `[MUST]`**
/// (rev 9 S-7; rev 7 R-2 put floor-rooted chains here).
///
/// > *"A revoke whose target this peer cannot resolve to a chain rooted here is
/// > held in a bounded cache of declared size, consulted wherever the marker
/// > subtree is, and answered `200` with `cached: true`: **a record of unknown
/// > lifetime would be a record that never expires**, and the revoker's remedy
/// > is to present the chain."*
///
/// ⭐ **The revocation still takes effect.** This is not a quiet no-op dressed
/// up as a success: the cache is read by `RevocationView::marker_exists`, so
/// the revoked link is refused for as long as the entry survives. What is
/// bounded is *permanence*, not effect.
///
/// ⚠ **Rev 9 changed WHICH revokes land here, in both directions.** A
/// floor-rooted chain presented in full now resolves and its marker is **bound**
/// (the chain expires, so the marker does); a case-**(a)** revoke of a bare
/// hash this peer cannot resolve now lands **here**, where rev 7 bound it
/// permanently because case (a) was `revoke`'s own authorized effect.
///
/// ⚠ **`cached: true` in the `revoke-result` is the ONLY way a caller learns
/// this**, which is why rev 7 had to give `revoke` a return type at all: a
/// case-(b) revoker typically holds no read on `system/capability/` and so
/// cannot look.
///
/// Distinct from S-9's `BoundedRevocationCache`, which holds **peer**
/// revocations keyed by `system/peer` hash. This one holds **capability**
/// markers keyed by the revoked link's hash; conflating them would make a
/// revoked key and a revoked link evict each other.
#[derive(Debug)]
pub struct BoundedMarkerCache {
    capacity: usize,
    inner: std::sync::Mutex<MarkerCacheInner>,
}

#[derive(Debug, Default)]
struct MarkerCacheInner {
    /// the revoked link's hash → the marker entity's hash
    entries: std::collections::HashMap<Hash, Hash>,
    order: std::collections::VecDeque<Hash>,
}

/// The declared capacity. Stated as a constant because S-9's sentence — *"a
/// bounded cache of **declared** size"* — makes the declaration part of the
/// requirement, not an implementation note.
pub const MARKER_CACHE_CAPACITY: usize = 1024;

impl Default for BoundedMarkerCache {
    fn default() -> Self {
        Self::new(MARKER_CACHE_CAPACITY)
    }
}

impl BoundedMarkerCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: std::sync::Mutex::new(MarkerCacheInner::default()),
        }
    }

    pub fn insert(&self, link: Hash, marker: Hash) {
        let mut g = self.inner.lock().unwrap();
        if g.entries.insert(link, marker).is_none() {
            g.order.push_back(link);
            while g.order.len() > self.capacity {
                if let Some(evicted) = g.order.pop_front() {
                    g.entries.remove(&evicted);
                }
            }
        }
    }

    pub fn get(&self, link: &Hash) -> Option<Hash> {
        self.inner.lock().unwrap().entries.get(link).copied()
    }

    pub fn contains(&self, link: &Hash) -> bool {
        self.inner.lock().unwrap().entries.contains_key(link)
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

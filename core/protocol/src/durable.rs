//! ⛔ **§7 — THE SEAM GATE, and nothing else now `[MUST]`.**
//!
//! > *"With the mode on, a seam operation is authorized like any other, by a
//! > capability covering `system/validate/*`, which **neither the floor (§4.4)
//! > nor the `default` entry may cover**; the harness holds one from the
//! > operator. Without it: **`403 capability_denied`**. … `elapse` then
//! > `discard` raises `R`, which never falls, past every deadline, after which
//! > the peer mints and signs nothing (`F < R`); that is why the capability
//! > above is the operator's alone. The capability rule is the whole rule."*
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
//! ⛔ **AND REV 10 DELETED THE SEAM CLAUSE THAT STILL NAMED THE WITHDRAWN
//! CONCEPT** (ruling A-33, on this seat's `ARCH-R9-1`). §7 no longer says *"a
//! caller the operator did not choose"*, so the private copy of *chosen* this
//! gate carried for that one consumer — an exact-match policy entry, an
//! operator-bound root — **is gone with it.**
//!
//! What replaced it is the token itself: [`seam_chain_allowed`] admits a chain
//! whose **root names a `system/validate/` handler**, and
//! `entity_capability::without_seam_names` keeps a root this peer mints from
//! naming one unless the operator named the key. That is go's reading (c), the
//! one of three that reads the token alone — **and none of the three is in the
//! text**, so arch owes a ruling (`A-R10-1`). ⚠ **Reading (c) alone is not
//! enough at a peer with a `request` handler**, and that is this seat's finding
//! on top: see `extensions/capability`'s mint, which strips seam names from
//! every root it issues under the floor or `default`.
//!
//! [`OperatorChoices`] survives for its **other** caller — `revoke`'s
//! withdrawal condition needs *"this peer holds the root's group or has itself
//! signed the root"* (S-7 rev 7 G-5) — and that question is not *chosen*.

use entity_capability::{CapabilityToken, Granter};
use entity_entity::Entity;
use entity_hash::Hash;

use crate::verify::collect_authority_chain;

/// What this peer's own configuration says about a chain's root — the reads the
/// seam gate makes. Supplied by the layer that holds the tree, because the
/// predicate is a tree read and this crate has no store.
pub trait OperatorChoices {
    /// Does this peer **hold the group** of a multi-granter root with these
    /// signers and threshold, **or has it signed that root**?
    ///
    /// Either one makes every constituent of the root a party the operator
    /// chose: S-11 (1) lets a peer sign only a held group, *"so its signature
    /// is the record that the operator chose that set"*.
    fn group_held_or_root_signed(&self, root_hash: &Hash, granter: &Granter) -> bool;
}

/// ⛔ **The seam gate: is `system/validate/*` reachable on this chain?** (§7,
/// rev 10's reading (c), replacing rev 7 R-3's withdrawn *chosen* arm.)
///
/// **The chain's ROOT must name a `system/validate/` handler.** A wildcard does
/// not count — the open-access posture the gate runs in grants `*`, which
/// covers every handler, the seams included — and a child's name does not
/// count, because a child is a subset of its parent and so may name what a
/// wildcard parent covers. Only the root says what this peer issued.
///
/// `resolve` is the chain resolver — for an inbound EXECUTE it reads the
/// envelope's `included` first, exactly as verification did.
///
/// ⚠ **Fails closed on every uncertainty**, and the list matters: an
/// unresolvable chain, a chain too deep and a root that does not decode all
/// answer `false`. On the other side of this gate are `elapse`/`discard`, which
/// raise `R` past every deadline, and `discovery-dial`, which dials where its
/// caller aims it.
///
/// ⚠ **It reads the token alone, and that is the point of (c) over (b).** No
/// tree read, no policy lookup, nothing asked of a delegator. The configuration
/// half lives at the mint (`entity_capability::without_seam_names`), where this
/// peer decides what a root of its own may say.
pub fn seam_chain_allowed<R>(leaf: &Hash, resolve: R) -> bool
where
    R: Fn(&Hash) -> Option<Entity>,
{
    let Ok(chain) = collect_authority_chain(leaf, &resolve) else {
        return false;
    };
    let Some((root_entity, _)) = chain.last() else {
        return false;
    };
    // The chain walk decodes only the fields *it* needs (`CapabilityChainFields`
    // carries no grants), so read the root's own bytes. A root that does not
    // decode answers `false` — fail closed, as every other uncertainty here
    // does.
    let Ok(root) = CapabilityToken::from_entity(root_entity) else {
        return false;
    };
    entity_capability::root_names_seams(&root)
}

/// ⛔ **The same gate, asked of an authority already DECODED rather than of a
/// leaf hash** — the in-process sub-dispatch seam, where what the dispatcher
/// holds is the executing handler's grant token and not a pointer to it.
///
/// `leaf` is the authority the dispatch runs under. If it is itself the root
/// (`parent: None` — which every `create_handler_grant` self-grant is), its own
/// grants answer the question; otherwise the walk continues from its parent, so
/// a delegated executing grant is judged on what this peer *issued* and not on
/// what a delegator wrote into a child.
///
/// ⚠ **This is not a convenience wrapper with a different argument type.**
/// [`seam_chain_allowed`] resolves a leaf **by hash**, and a handler grant's
/// hash is not in hand at that seam (`DispatchCeiling` carries the token). A
/// site that reached for the hash-taking form would have had to re-derive the
/// hash by re-encoding the token, which is a second encoding of bytes we
/// already hold and the kind of coincidence-agreement this repo pays for twice.
pub fn seam_root_allowed_for_token<R>(leaf: &CapabilityToken, resolve: R) -> bool
where
    R: Fn(&Hash) -> Option<Entity>,
{
    match leaf.parent {
        None => entity_capability::root_names_seams(leaf),
        Some(parent) => seam_chain_allowed(&parent, resolve),
    }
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

// ⛔ **THE BOUNDED MARKER CACHE IS WITHDRAWN (S-7 rev 10, ruling A-32).**
//
// Rev 9 held a revoke whose target it could not resolve to a chain rooted
// here in a bounded cache and answered `200 cached: true`. **A bounded store
// of records that may still matter is fail-open by construction**: revocations
// are never refused for budget, so anyone who could reach case (a) could evict
// a genuine held record with junk revokes, and the revoked authority was
// honoured again. py's remedy — bind the record when its chain is next
// resolved — closes the window only *after* the first use; *revoke, flood,
// use* still loses it.
//
// Such a revoke is now **`404 target_unresolved`** and nothing is recorded.
// With the cache go its three readers: `RevocationView::marker_exists`'s
// widening, the handshake mint's reuse guard and the outbound path's check,
// each of which now reads the durable marker subtree alone — which is the
// whole of `is_revoked`'s authority again.
//
// ⚠ **S-9's `BoundedRevocationCache` is a DIFFERENT cache and it stays.** That
// one holds **peer** revocations keyed by `system/peer` hash, is a MAY in the
// text, and K-27 still drives *"a revocation of a floor-only key refuses that
// key's `authenticate` while held"* for a peer that declares one. Conflating
// the two was never possible — one is keyed by link, the other by key — and
// deleting the wrong one would silently revive a revoked key.

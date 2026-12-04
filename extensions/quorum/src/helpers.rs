//! K-of-N validation + signer-set resolution + `is_quorum_id`
//! (EXTENSION-QUORUM v1.0 §4).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use entity_attestation::{
    find_attestations_targeting, find_revocations_for, AttestationCtx, AttestationData,
    AttestationIndex,
};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};
use entity_types::TYPE_QUORUM;

use crate::cache::{SignerSet, SignerSetCache};
use crate::data::{hex_segment, path_quorum, QuorumData};
use crate::resolver::{ResolverContext, ResolverRegistry};
use crate::{QuorumError, KIND_QUORUM_UPDATE, RESOLUTION_CONCRETE};

/// Quorum-helper context bundle. Wraps the attestation primitive's
/// context plus quorum-specific dependencies (resolver registry, signer
/// set cache).
pub struct QuorumCtx<'a> {
    pub attestation_index: &'a AttestationIndex,
    pub content_store: &'a Arc<dyn ContentStore>,
    pub location_index: &'a Arc<dyn LocationIndex>,
    pub included: &'a HashMap<Hash, Entity>,
    pub resolver_registry: &'a ResolverRegistry,
    pub signer_set_cache: &'a SignerSetCache,
}

impl<'a> QuorumCtx<'a> {
    pub fn attestation_ctx(&self) -> AttestationCtx<'a> {
        AttestationCtx {
            index: self.attestation_index,
            content_store: self.content_store,
            location_index: self.location_index,
            included: self.included,
        }
    }
}

// ===========================================================================
// §4.3 is_quorum_id — path-based lookup
// ===========================================================================

/// Returns `true` iff `hash` refers to a `system/quorum` entity at the
/// canonical path `system/quorum/{hex(hash)}` on the local tree (per §4.3).
///
/// The lookup is path-based (not content-store-only): a quorum is "known"
/// only when bound at its canonical path. Stateless — re-evaluates per
/// call (per §4.3 race semantics during bootstrap / sync catch-up).
// step 5 (a sync walk callback, which cannot wait): under the synchronous verification stack (QUORUM's registered
// verifier, `current_signer_set`, the sync keepers), which sync hooks reach.
// A read that fails is skipped: the quorum is not found here, which fails
// closed (nothing verifies as Q).
#[allow(clippy::disallowed_methods)]
pub fn is_quorum_id(hash: &Hash, ctx: &QuorumCtx) -> bool {
    // Path is peer-relative per spec. Caller's tree convention may include
    // a `/{peer_id}/` prefix; we walk all paths matching the peer-relative
    // suffix to satisfy the local-peer scope.
    let suffix = path_quorum(hash);
    for entry in ctx.location_index.list("/") {
        if entry.path.ends_with(&suffix) || entry.path == suffix {
            let entity = match ctx.content_store.get(&entry.hash) {
                Some(e) => e,
                None => continue,
            };
            if entity.entity_type == TYPE_QUORUM {
                return true;
            }
        }
    }
    false
}

// ===========================================================================
// §4.2 current_signer_set — walk quorum-update chain
// ===========================================================================

/// ⛔ **The signer set in effect for `quorum_id` — a FRESH walk, every call**
/// (companion DRAFT 10 item 27, DRAFT 11 items 29–31; QUORUM §4.2).
///
/// - **The walk counts only a verified update, forward from the quorum
///   entity** (item 30). An update is a link only if it verifies K-of-N over
///   the set its predecessor puts in effect **and** its predecessor is itself
///   a link, the entity at the root. Presence in the index validates nothing:
///   this took the newest indexed update whatever signed it (S-38), and
///   checking each update over its predecessor without asking whether the
///   predecessor was a link let X own Q in two writes — an unsigned U1 naming
///   X, then a U2 X signed (go's first fix; `quorum_unverified_link_*`).
/// - **The walk is over branches with a head**, not ATTESTATION §5.3's
///   `is_attestation_live` filter, which drops any successor that has a live
///   successor of its own — started at the first update, that answers the
///   entity's set for every chain of three. The head of an event is the head
///   of the one successor branch that has one; else the event itself while in
///   effect (not expired, not revoked); else none, and the level below
///   revives. A revoked link with a live branch above it is passed through,
///   so a retired set revoking the update that installed it cannot roll the
///   chain back (go's A-G-02a-1 reading (a)).
/// - **A fork determines no set** (item 31): two branches that each have a
///   head → [`QuorumError::ChainForked`]. ATTESTATION's `(not_before,
///   content_hash)` tie-break is not used: both are the signer's choice.
/// - **Nothing is cached** (items 27, 30: *a cached entry MUST be what a fresh
///   walk returns*). Every input can change the answer with no write the
///   quorum sees — a late signature, a `not_before` passing, a member's
///   controller — so [`SignerSetCache`] is no longer consulted.
/// - Members resolve under the bound ([`crate::bound`]): a failing slot
///   contributes no signer and the set still resolves (item 29).
pub fn current_signer_set(quorum_id: &Hash, ctx: &QuorumCtx) -> Result<SignerSet, QuorumError> {
    current_signer_set_as_of(quorum_id, None, ctx)
}

/// `current_signer_set` with an explicit `as_of` (§4.2 / SI-16).
pub fn current_signer_set_as_of(
    quorum_id: &Hash,
    as_of: Option<u64>,
    ctx: &QuorumCtx,
) -> Result<SignerSet, QuorumError> {
    let quorum = load_quorum(quorum_id, ctx)?;
    let (signers, threshold) = unresolved_set_as_of(quorum_id, &quorum, as_of, ctx)?;
    let signers = resolve_set(quorum_id, &quorum, &signers, as_of, ctx)?;
    Ok(SignerSet { signers, threshold })
}

/// The `(signers, threshold)` the chain puts in effect at `as_of`, before §5's
/// resolver runs.
fn unresolved_set_as_of(
    quorum_id: &Hash,
    quorum: &QuorumData,
    as_of: Option<u64>,
    ctx: &QuorumCtx,
) -> Result<(Vec<Hash>, u64), QuorumError> {
    let actx = ctx.attestation_ctx();
    let now = as_of.unwrap_or_else(now_epoch_ms);
    // Entitlement first (item 29): only Q's own statements about Q are
    // candidates, and no verifier runs for anything else.
    let updates = find_attestations_targeting(
        quorum_id,
        |a| a.kind() == Some(KIND_QUORUM_UPDATE) && a.attesting == *quorum_id,
        &actx,
    );
    let mut children: HashMap<Option<Hash>, Vec<(Hash, AttestationData)>> = HashMap::new();
    for (h, a) in updates {
        children.entry(a.supersedes).or_default().push((h, a));
    }
    let walk = Walk {
        quorum_id,
        quorum,
        children: &children,
        as_of,
        now,
        ctx,
    };
    let root = (quorum.signers.clone(), quorum.threshold);
    let mut on_path = HashSet::new();
    match walk.head_from(None, &root, &mut on_path) {
        Ok(Some(set)) => Ok(set),
        // The root is always in effect, so a head-less root is unreachable;
        // answer the entity's own set rather than invent one.
        Ok(None) => Ok(root),
        Err(fork_point) => Err(QuorumError::ChainForked {
            quorum_id_hex: hex_segment(quorum_id),
            fork_point_hex: hex_segment(&fork_point.unwrap_or(*quorum_id)),
        }),
    }
}

struct Walk<'w, 'a> {
    quorum_id: &'w Hash,
    quorum: &'w QuorumData,
    children: &'w HashMap<Option<Hash>, Vec<(Hash, AttestationData)>>,
    as_of: Option<u64>,
    now: u64,
    ctx: &'w QuorumCtx<'a>,
}

impl Walk<'_, '_> {
    /// The head of the event `node` (`None` = the quorum entity), whose set is
    /// `node_set`. `Err(fork point)` when two successor branches have heads.
    #[allow(clippy::type_complexity)]
    fn head_from(
        &self,
        node: Option<(Hash, &AttestationData)>,
        node_set: &(Vec<Hash>, u64),
        on_path: &mut HashSet<Hash>,
    ) -> Result<Option<(Vec<Hash>, u64)>, Option<Hash>> {
        let node_hash = node.map(|(h, _)| h);
        let mut heads = Vec::new();
        for (uh, u) in self.children.get(&node_hash).into_iter().flatten() {
            // Content addressing makes a supersedes cycle unconstructible;
            // the guard costs nothing and keeps the walk total regardless.
            if !on_path.insert(*uh) {
                continue;
            }
            let link = self.verifies_over(uh, u, node_set);
            let head = if link {
                update_set(u).map(|u_set| self.head_from(Some((*uh, u)), &u_set, on_path))
            } else {
                None
            };
            on_path.remove(uh);
            if let Some(head) = head {
                if let Some(set) = head? {
                    heads.push(set);
                }
            }
        }
        match heads.len() {
            0 => {}
            1 => return Ok(heads.pop()),
            _ => return Err(node_hash),
        }
        let Some((h, a)) = node else {
            return Ok(Some(node_set.clone()));
        };
        let in_effect = a.not_before.is_none_or(|nb| self.now >= nb)
            && a.expires_at.is_none_or(|exp| self.now < exp);
        if in_effect && !self.revoked(&h, node_set) {
            Ok(Some(node_set.clone()))
        } else {
            Ok(None)
        }
    }

    /// `statement` verifies K-of-N over `set`, its members resolved at the
    /// statement's `not_before` when it has one, else the reader's `as_of`.
    fn verifies_over(
        &self,
        hash: &Hash,
        statement: &AttestationData,
        set: &(Vec<Hash>, u64),
    ) -> bool {
        let at = statement.not_before.or(self.as_of);
        verifies_k_of_n_over(self.quorum_id, self.quorum, hash, set, at, self.ctx)
    }

    /// Item 29: Q revoked its own update `u` — a revocation by Q, in effect at
    /// `as_of`, verified over the set **`u` installed**. The set `u` replaced
    /// cannot revoke it. Liveness is not asked of the revocation: judging a
    /// revocation of it would need Q's current set, which is this walk.
    fn revoked(&self, u: &Hash, u_set: &(Vec<Hash>, u64)) -> bool {
        let actx = self.ctx.attestation_ctx();
        find_revocations_for(u, &actx).iter().any(|(rh, r)| {
            r.attesting == *self.quorum_id
                && r.not_before.is_none_or(|nb| self.now >= nb)
                && r.expires_at.is_none_or(|exp| self.now < exp)
                && self.verifies_over(rh, r, u_set)
        })
    }
}

/// K-of-N over `set`, with Q's resolution mode applied to its members.
fn verifies_k_of_n_over(
    quorum_id: &Hash,
    quorum: &QuorumData,
    hash: &Hash,
    set: &(Vec<Hash>, u64),
    as_of: Option<u64>,
    ctx: &QuorumCtx,
) -> bool {
    match resolve_set(quorum_id, quorum, &set.0, as_of, ctx) {
        Ok(signers) => verify_k_of_n_signatures(hash, &signers, set.1, ctx),
        Err(_) => false,
    }
}

/// Apply §5's resolver to each member slot, under the bound. A slot that
/// meets a resolution in progress, exceeds depth or resolves to nothing
/// contributes no signer (item 29). A mode with no resolver registered is
/// still the set's error (§5.3.1).
fn resolve_set(
    quorum_id: &Hash,
    quorum: &QuorumData,
    signers: &[Hash],
    as_of: Option<u64>,
    ctx: &QuorumCtx,
) -> Result<Vec<Hash>, QuorumError> {
    let mode = quorum.resolution_mode();
    if mode == RESOLUTION_CONCRETE {
        return Ok(signers.to_vec());
    }
    let resolver =
        ctx.resolver_registry
            .lookup(mode)
            .ok_or_else(|| QuorumError::ResolverUnavailable {
                quorum_id_hex: hex_segment(quorum_id),
                mode_name: mode.to_string(),
                available_modes: ctx.resolver_registry.available_modes(),
            })?;
    let mut resolved = Vec::with_capacity(signers.len());
    for s in signers {
        let outcome = crate::bound::resolve_member(*s, as_of, || {
            let mut visited: HashSet<Hash> = HashSet::new();
            let mut rctx = ResolverContext {
                content_store: ctx.content_store,
                location_index: ctx.location_index,
                as_of,
                depth: 0,
                visited: &mut visited,
            };
            resolver(s, &mut rctx).ok()
        });
        match outcome {
            crate::bound::SlotOutcome::Resolved(peer) => resolved.push(peer),
            other => tracing::debug!(
                quorum = %hex_segment(quorum_id),
                member = %hex_segment(s),
                ?other,
                "quorum member slot void (item 29): contributes no signer"
            ),
        }
    }
    Ok(resolved)
}

/// The set an update puts in effect, from its own fields.
fn update_set(att: &AttestationData) -> Option<(Vec<Hash>, u64)> {
    quorum_update_signers(att).zip(quorum_update_threshold(att))
}

/// The set a `quorum-publish` pins, from its own fields (§3.3).
fn publish_set(att: &AttestationData) -> Option<(Vec<Hash>, u64)> {
    let signers = hash_array_property(att, "signers")?;
    let threshold = u64_property(att, "threshold")?;
    Some((signers, threshold))
}

/// ⛔ **QUORUM's registered verifier** (item 26): claims a party for which
/// `is_quorum_id` holds, and verifies K-of-N over the set in effect for the
/// statement — for a successor or a revocation of one of Q's own events, the
/// set **that event** puts in effect, read from its fields (item 29: never
/// `current_signer_set`, whose answer depends on whether this statement
/// counts), a publish's `signers` as written (item 41: keys, never resolved
/// again); a first update over the entity's own set; otherwise — a first
/// publish among them (item 41) — `current_signer_set(attesting, as_of)`. A
/// fork verifies nothing.
pub fn verify_as_quorum(
    att_hash: &Hash,
    att: &AttestationData,
    as_of: Option<u64>,
    ctx: &QuorumCtx,
) -> bool {
    let q = &att.attesting;
    if is_about_a_final_revocation(att, ctx) {
        return false;
    }
    let Ok(quorum) = load_quorum(q, ctx) else {
        return false;
    };
    if att.kind() == Some(crate::KIND_QUORUM_PUBLISH) {
        return publish_verifies(att_hash, att, as_of, ctx);
    }
    if let Some(set) = own_event_set(att, &quorum, ctx) {
        let at = att.not_before.or(as_of);
        return match set.resolved(q, &quorum, at, ctx) {
            Ok((signers, k)) => verify_k_of_n_signatures(att_hash, &signers, k, ctx),
            Err(_) => false,
        };
    }
    match current_signer_set_as_of(q, as_of, ctx) {
        Ok(set) => verify_k_of_n_signatures(att_hash, &set.signers, set.threshold, ctx),
        Err(_) => false,
    }
}

// ===========================================================================
// Item 41 (companion DRAFT 14) — what judges a publish is the chain it is in
// ===========================================================================

/// ⛔ **A `quorum-publish` P of Q verifies iff it is ANCHORED or CONTINUES a
/// chain that verifies** (companion DRAFT 14 item 41). Let C be
/// `current_signer_set(Q)` at the reader's `as_of`:
///
/// 1. **anchored** — P's `signers`, as a set, and `threshold` equal C's, **and
///    K of C sign P**. C's fields without C's signatures carry a retired set's
///    payload (the reviewer's hole A);
/// 2. **continuing** — P supersedes a publish of Q that verifies and that Q
///    has not revoked (item 33), and K of that predecessor's `signers` and
///    `threshold`, as written, sign P (§3.3's pinning).
///
/// **DRAFT 13 judged a superseding publish over its predecessor's keys whether
/// or not the predecessor verified** (`own_event_set`'s `Keys` arm, here until
/// DRAFT 14): a retired set forged a first publish naming itself and a
/// successor of it naming any set, and a reader new to Q accepted the
/// successor. Walked back iteratively: P verifies iff some publish on its
/// `supersedes` chain is anchored and every link above it continues. C is
/// taken once; publishes are not in its walk (§4.2's `kind` filter), so this
/// never recurses into itself. `supersedes` is a content hash, so the chain
/// cannot cycle; `seen` keeps the walk total over a store that lies.
pub fn publish_verifies(
    p_hash: &Hash,
    p: &AttestationData,
    as_of: Option<u64>,
    ctx: &QuorumCtx,
) -> bool {
    let q = p.attesting;
    if !is_publish_of(&q, p) {
        return false;
    }
    // A fork or an unavailable resolver determines no set, so nothing is
    // anchored — a continuing chain still has to reach an anchor.
    let c = current_signer_set_as_of(&q, as_of, ctx).ok();
    let anchored = |h: &Hash, a: &AttestationData| {
        c.as_ref().is_some_and(|c| {
            names_set(a, c) && verify_k_of_n_signatures(h, &c.signers, c.threshold, ctx)
        })
    };
    let (mut h, mut a) = (*p_hash, p.clone());
    let mut seen = HashSet::new();
    loop {
        if !seen.insert(h) {
            return false;
        }
        if anchored(&h, &a) {
            return true;
        }
        let Some((pred_hash, pred)) = publish_predecessor(&q, &a, ctx) else {
            return false;
        };
        if !publish_continues(&h, &pred, ctx) || publish_revoked(&q, &pred_hash, as_of, ctx) {
            return false;
        }
        (h, a) = (pred_hash, pred);
    }
}

/// The head of Q's publish chain at `as_of` (item 41).
#[derive(Debug, Clone)]
pub enum PublishHead {
    /// No publish of Q verifies.
    None,
    /// The one verifying publish that no verifying publish supersedes.
    Head(Hash, Box<AttestationData>),
    /// ⛔ **More than one head is a fork and determines nothing** — whatever
    /// the heads name, first publishes included (item 31's rule for updates).
    Forked(Vec<Hash>),
}

/// [`PublishHead`] for `quorum_id`: a reader that relies on the publish chain,
/// a seeding contact included (IDENTITY §6.3, item 46), uses the head.
pub fn publish_head(quorum_id: &Hash, as_of: Option<u64>, ctx: &QuorumCtx) -> PublishHead {
    let actx = ctx.attestation_ctx();
    let verified: HashMap<Hash, AttestationData> =
        find_attestations_targeting(quorum_id, |a| is_publish_of(quorum_id, a), &actx)
            .into_iter()
            .filter(|(h, a)| publish_verifies(h, a, as_of, ctx))
            .collect();
    // ⛔ **A revoked publish still verifies and still supersedes, and it is
    // not a head** (companion DRAFT 15 item 50). So P1 ← P2, P2 revoked, has
    // no head, and a later publish continuing P1 is the head, not a fork.
    let mut heads: Vec<(Hash, AttestationData)> = verified
        .iter()
        .filter(|(h, _)| !publish_revoked(quorum_id, h, as_of, ctx))
        .filter(|(h, _)| !verified.values().any(|s| s.supersedes.as_ref() == Some(*h)))
        .map(|(h, a)| (*h, a.clone()))
        .collect();
    match heads.len() {
        0 => PublishHead::None,
        1 => {
            let (h, a) = heads.pop().expect("one head");
            PublishHead::Head(h, Box::new(a))
        }
        _ => {
            let mut hs: Vec<Hash> = heads.into_iter().map(|(h, _)| h).collect();
            hs.sort_by_key(|h| h.to_bytes());
            PublishHead::Forked(hs)
        }
    }
}

/// `true` when P's `supersedes` chain runs back to the publish `to`, every
/// link verifying K-of-N over its predecessor's `signers` and `threshold` as
/// written (§3.3's continuity). How a cached anchor MOVES (item 46): along its
/// own chain, never by agreement with a contact's current set.
pub fn publish_links_back(p_hash: &Hash, p: &AttestationData, to: &Hash, ctx: &QuorumCtx) -> bool {
    let q = p.attesting;
    let (mut h, mut a) = (*p_hash, p.clone());
    let mut seen = HashSet::new();
    loop {
        if h == *to {
            return true;
        }
        if !seen.insert(h) {
            return false;
        }
        let Some((pred_hash, pred)) = publish_predecessor(&q, &a, ctx) else {
            return false;
        };
        if !publish_continues(&h, &pred, ctx) {
            return false;
        }
        (h, a) = (pred_hash, pred);
    }
}

/// A `quorum-publish`'s `published_handle`, when it names one.
pub fn published_handle(att: &AttestationData) -> Option<Hash> {
    att.properties
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some("published_handle")).then(|| v.as_bytes()))
        .flatten()
        .and_then(|b| Hash::from_bytes(b).ok())
}

/// `att` is a `quorum-publish` that Q states.
fn is_publish_of(q: &Hash, att: &AttestationData) -> bool {
    att.kind() == Some(crate::KIND_QUORUM_PUBLISH) && att.attesting == *q
}

/// `att`'s `signers`, as a set, and `threshold` equal `c`'s.
fn names_set(att: &AttestationData, c: &SignerSet) -> bool {
    publish_set(att).is_some_and(|(signers, k)| {
        k == c.threshold
            && signers.iter().collect::<HashSet<_>>() == c.signers.iter().collect::<HashSet<_>>()
    })
}

/// The publish of Q that `att` supersedes, when it is one.
fn publish_predecessor(
    q: &Hash,
    att: &AttestationData,
    ctx: &QuorumCtx,
) -> Option<(Hash, AttestationData)> {
    let pred_hash = att.supersedes?;
    let pred = ctx.attestation_index.get(&pred_hash)?;
    is_publish_of(q, &pred).then_some((pred_hash, pred))
}

/// The link alone: K of `pred`'s `signers` and `threshold`, as written, sign
/// `p_hash`. Whether `pred` verifies is the caller's question.
fn publish_continues(p_hash: &Hash, pred: &AttestationData, ctx: &QuorumCtx) -> bool {
    publish_set(pred).is_some_and(|(signers, k)| verify_k_of_n_signatures(p_hash, &signers, k, ctx))
}

/// ⛔ **`p` is a `quorum-publish` its own quorum has revoked** (item 33, so
/// final). A contacts entry naming it is DEAD, not absent (companion DRAFT 15
/// item 50): every recovery against it is refused. `false` for anything that
/// is not a publish this peer holds.
pub fn publish_is_revoked(p_hash: &Hash, ctx: &QuorumCtx) -> bool {
    ctx.attestation_index.get(p_hash).is_some_and(|p| {
        is_publish_of(&p.attesting, &p) && publish_revoked(&p.attesting, p_hash, None, ctx)
    })
}

/// Q revoked `pred`: a revocation by Q, in effect at `as_of`, verified as Q's
/// — over the keys `pred` names (item 29, `own_event_set`'s `Keys` arm). Once
/// verified it is final (item 33).
fn publish_revoked(q: &Hash, pred_hash: &Hash, as_of: Option<u64>, ctx: &QuorumCtx) -> bool {
    let now = as_of.unwrap_or_else(now_epoch_ms);
    find_revocations_for(pred_hash, &ctx.attestation_ctx())
        .iter()
        .any(|(rh, r)| {
            r.attesting == *q
                && r.not_before.is_none_or(|nb| now >= nb)
                && r.expires_at.is_none_or(|exp| now < exp)
                && verify_as_quorum(rh, r, as_of, ctx)
        })
}

/// ⛔ **What a keeper keeps for a `quorum-publish`** (item 41, *"who reads
/// it"*): for a superseding publish, its predecessor's `signers` as written;
/// for any publish that names C, C's as well — the successor §3.3 requires
/// after an update is signed by both. A publish that names neither entitles
/// nobody. `pred` is the publish it supersedes, looked up by the caller.
fn publish_entitled(
    att: &AttestationData,
    pred: Option<&AttestationData>,
    c: Option<&SignerSet>,
) -> Vec<Hash> {
    let mut out: Vec<Hash> = pred
        .filter(|p| is_publish_of(&att.attesting, p))
        .and_then(publish_set)
        .map(|(signers, _)| signers)
        .unwrap_or_default();
    // And its `published_handle`'s (companion DRAFT 15 item 54): only a
    // publish the handle signed seeds an empty contacts entry, so the
    // publishing side carries that signature and a seeding contact keeps it.
    if let Some(h) = published_handle(att) {
        if !out.contains(&h) {
            out.push(h);
        }
    }
    if let Some(c) = c.filter(|c| names_set(att, c)) {
        for s in &c.signers {
            if !out.contains(s) {
                out.push(*s);
            }
        }
    }
    out
}

/// The ENTITLED signers of `att`, a statement attesting a quorum: the members
/// of the set it is judged over (item 29's own-event set, else the current
/// set), resolved. What `quorum:update` / `:publish` keep from what was
/// carried (companion item 23) — a signature by anyone else stays carried.
pub fn entitled_signers(att: &AttestationData, ctx: &QuorumCtx) -> Vec<Hash> {
    let q = &att.attesting;
    if is_about_a_final_revocation(att, ctx) {
        return Vec::new();
    }
    let Ok(quorum) = load_quorum(q, ctx) else {
        return Vec::new();
    };
    if att.kind() == Some(crate::KIND_QUORUM_PUBLISH) {
        let pred = att.supersedes.and_then(|h| ctx.attestation_index.get(&h));
        return publish_entitled(att, pred.as_ref(), current_signer_set(q, ctx).ok().as_ref());
    }
    match own_event_set(att, &quorum, ctx) {
        Some(set) => set
            .resolved(q, &quorum, att.not_before, ctx)
            .map(|(signers, _)| signers)
            .unwrap_or_default(),
        None => current_signer_set(q, ctx)
            .map(|s| s.signers)
            .unwrap_or_default(),
    }
}

/// ⛔ **Item 34's keeper: the entitled signers of a statement arriving by
/// sync**, which may arrive with what selects them — the quorum entity, or the
/// event a successor or revocation is about — in the same merge, not yet
/// bound. **Keeping is not trusting**: this only SELECTS whose carried
/// signatures are kept, `keep` verifies each, and a reader judges the
/// statement afterwards over bound state alone.
///
/// ⛔ **Binds, not carries** (companion DRAFT 13 item 42). It selects from
/// bound state and from `binds`, the hashes the same write binds, and reads
/// the content store only for a hash in `binds` (a quorum id is its entity's
/// content hash; an event is named by its hash). The content store alone was
/// *carried*: a merge's envelope is stored before anything binds, so a caller
/// could carry a predecessor it never binds and choose whose signatures were
/// kept — go's `46467aa`, and ours at `5f161da`. Members are resolved by the
/// quorum's mode, as [`entitled_signers`] resolves them — a keeper that keeps
/// for the unresolved set keeps nothing a reader counts.
// step 5 (a sync walk callback, which cannot wait): QUORUM's and IDENTITY's sync keepers (`PreBindHook`s) call this
// inside the synchronous bind. A read that fails selects no signer: nothing
// is kept, and a reader then counts nothing (fail closed).
#[allow(clippy::disallowed_methods)]
pub fn entitled_signers_arriving(
    att: &AttestationData,
    ctx: &QuorumCtx,
    binds: &HashSet<Hash>,
) -> Vec<Hash> {
    let q = &att.attesting;
    if is_about_a_final_revocation(att, ctx) {
        return Vec::new();
    }
    let bound_by_this_write = |h: &Hash| binds.contains(h).then(|| ctx.content_store.get(h))?;
    let arriving = |h: &Hash| -> Option<AttestationData> {
        ctx.attestation_index.get(h).or_else(|| {
            let e = bound_by_this_write(h)?;
            (e.entity_type == entity_types::TYPE_ATTESTATION)
                .then(|| AttestationData::from_entity(&e).ok())
                .flatten()
        })
    };
    let quorum = match load_quorum(q, ctx) {
        Ok(quorum) => quorum,
        Err(_) => match bound_by_this_write(q)
            .filter(|e| e.entity_type == TYPE_QUORUM)
            .and_then(|e| QuorumData::from_entity(&e).ok())
        {
            Some(quorum) => quorum,
            None => return Vec::new(),
        },
    };
    // The set in effect: the walk's when Q is bound; a quorum arriving in this
    // same sync is not bound yet, so it has no walk and its entity's set is it.
    let in_effect = || {
        current_signer_set(q, ctx).ok().or_else(|| {
            resolve_set(q, &quorum, &quorum.signers, att.not_before, ctx)
                .ok()
                .map(|signers| SignerSet {
                    signers,
                    threshold: quorum.threshold,
                })
        })
    };
    if att.kind() == Some(crate::KIND_QUORUM_PUBLISH) {
        let pred = att.supersedes.and_then(|h| arriving(&h));
        return publish_entitled(att, pred.as_ref(), in_effect().as_ref());
    }
    match own_event_set_via(att, &quorum, &arriving) {
        Some(set) => set
            .resolved(q, &quorum, att.not_before, ctx)
            .map(|(signers, _)| signers)
            .unwrap_or_default(),
        None => in_effect().map(|s| s.signers).unwrap_or_default(),
    }
}

/// ⛔ **A quorum's revocation of its own event is FINAL** (companion DRAFT 12
/// item 33): `true` when `att` (attesting Q) is a revocation or a successor of
/// a revocation R by Q of one of Q's own events. No such statement counts and
/// **no verifier runs for one**, so this is decided by fields alone, before
/// any set is resolved. It fell through to `current_signer_set(Q)` — whose
/// answer depends on whether R counts — and was refused only by the
/// resolution bound, reached through ATTESTATION's generic liveness
/// (`is_attestation_live(E)` → R's liveness → R′'s verify). The walk
/// (`Walk::revoked`) already counted R by its own fields and never asked.
fn is_about_a_final_revocation(att: &AttestationData, ctx: &QuorumCtx) -> bool {
    let q = &att.attesting;
    // About R by either road: a revocation names it in `attested`, a
    // successor (of any kind, a revocation included) in `supersedes`.
    let revoked = (att.kind() == Some(entity_attestation::KIND_REVOCATION)).then_some(att.attested);
    [revoked, att.supersedes]
        .into_iter()
        .flatten()
        .any(|about| {
            ctx.attestation_index.get(&about).is_some_and(|r| {
                r.kind() == Some(entity_attestation::KIND_REVOCATION)
                    && r.attesting == *q
                    && ctx
                        .attestation_index
                        .get(&r.attested)
                        .is_some_and(|e| e.attesting == *q && e.attested == *q)
            })
        })
}

/// The set one of Q's own events puts in effect, and whether its members are
/// still to be resolved.
enum EventSet {
    /// A `quorum-update`'s `new_signers`, or the entity's `signers`: members,
    /// resolved by the quorum's mode (item 29).
    Members((Vec<Hash>, u64)),
    /// A `quorum-publish`'s `signers`: **keys, used as written** (companion
    /// DRAFT 13 item 41). They are what `current_signer_set` resolved at
    /// publication, so resolving them again asks for the controller of a
    /// controller (item 39).
    Keys((Vec<Hash>, u64)),
}

impl EventSet {
    /// The resolved signers and the threshold.
    fn resolved(
        self,
        q: &Hash,
        quorum: &QuorumData,
        as_of: Option<u64>,
        ctx: &QuorumCtx,
    ) -> Result<(Vec<Hash>, u64), QuorumError> {
        match self {
            EventSet::Members((signers, k)) => {
                Ok((resolve_set(q, quorum, &signers, as_of, ctx)?, k))
            }
            EventSet::Keys(set) => Ok(set),
        }
    }
}

/// Item 29: `Some(set)` when `att` (attesting Q) is a successor or a
/// revocation of one of Q's own events — the set that event installed — or a
/// first update — the entity's set. `None` for any other statement, **a first
/// publish included** (item 41: it is about none of Q's own events, so it is
/// judged by `current_signer_set`).
fn own_event_set(att: &AttestationData, quorum: &QuorumData, ctx: &QuorumCtx) -> Option<EventSet> {
    own_event_set_via(att, quorum, &|h| ctx.attestation_index.get(h))
}

/// [`own_event_set`] with the event looked up by `event_of` — the index for
/// every verifier; what the same write binds as well for item 34's keeper.
fn own_event_set_via(
    att: &AttestationData,
    quorum: &QuorumData,
    event_of: &dyn Fn(&Hash) -> Option<AttestationData>,
) -> Option<EventSet> {
    let q = &att.attesting;
    // ⛔ T-1b (`POST-0.8.3.31-A` DRAFT 2 §4, E8): case 3 judges a statement by
    // an own event's set ONLY when it is that event's successor (a
    // `quorum-update`) or its revocation. Any other kind naming an own event
    // in `supersedes` is the quorum's current statement (case 5) — else a
    // retired set signs anything as Q by naming the update that installed it.
    // A publish never reaches here: every caller routes it first (E8's note).
    let is_revocation = att.kind() == Some(entity_attestation::KIND_REVOCATION);
    if !is_revocation && att.kind() != Some(KIND_QUORUM_UPDATE) {
        return None;
    }
    let about = if is_revocation {
        Some(att.attested)
    } else {
        att.supersedes
    };
    let Some(event_hash) = about else {
        return (att.kind() == Some(KIND_QUORUM_UPDATE) && att.attested == *q)
            .then(|| EventSet::Members((quorum.signers.clone(), quorum.threshold)));
    };
    let event = event_of(&event_hash)?;
    if event.attesting != *q || event.attested != *q {
        return None;
    }
    match event.kind() {
        Some(KIND_QUORUM_UPDATE) => update_set(&event).map(EventSet::Members),
        Some(crate::KIND_QUORUM_PUBLISH) => publish_set(&event).map(EventSet::Keys),
        _ => None,
    }
}

/// Register QUORUM's verifier into ATTESTATION (item 26), at install. A
/// second registration on the same index is refused and logged: the first
/// stays bound, fail-closed, as the resolver registry does (PR-6).
pub fn register_attesting_verifier(
    index: &AttestationIndex,
    resolver_registry: ResolverRegistry,
    signer_set_cache: Arc<SignerSetCache>,
) {
    let claims_registry = resolver_registry.clone();
    let claims_cache = signer_set_cache.clone();
    let claims: entity_attestation::AttestingClaimsFn = Arc::new(move |attesting, actx| {
        is_quorum_id(
            attesting,
            &QuorumCtx {
                attestation_index: actx.index,
                content_store: actx.content_store,
                location_index: actx.location_index,
                included: actx.included,
                resolver_registry: &claims_registry,
                signer_set_cache: &claims_cache,
            },
        )
    });
    let verify: entity_attestation::AttestingVerifyFn = Arc::new(move |h, att, actx, as_of| {
        verify_as_quorum(
            h,
            att,
            as_of,
            &QuorumCtx {
                attestation_index: actx.index,
                content_store: actx.content_store,
                location_index: actx.location_index,
                included: actx.included,
                resolver_registry: &resolver_registry,
                signer_set_cache: &signer_set_cache,
            },
        )
    });
    if let Err(e) = index
        .attesting_verifiers()
        .register(QUORUM_VERIFIER_NAME, claims, verify)
    {
        tracing::warn!("quorum attesting verifier not registered: {}", e);
    }
}

/// The name QUORUM registers its attesting verifier under.
pub const QUORUM_VERIFIER_NAME: &str = "quorum";

fn now_epoch_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hash_array_property(att: &AttestationData, key: &str) -> Option<Vec<Hash>> {
    let v = att
        .properties
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))?;
    v.as_array()?
        .iter()
        .map(|item| Hash::from_bytes(item.as_bytes()?).ok())
        .collect()
}

fn u64_property(att: &AttestationData, key: &str) -> Option<u64> {
    let v = att
        .properties
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))?;
    let n: i128 = v.as_integer()?.into();
    u64::try_from(n).ok()
}

fn quorum_update_signers(att: &AttestationData) -> Option<Vec<Hash>> {
    // properties: { kind: "quorum-update", new_signers: [..], new_threshold: K }
    let v = att.properties.iter().find_map(|(k, v)| {
        if k.as_text() == Some("new_signers") {
            Some(v)
        } else {
            None
        }
    })?;
    let arr = v.as_array()?;
    let mut hs = Vec::with_capacity(arr.len());
    for item in arr {
        let bytes = item.as_bytes()?;
        hs.push(Hash::from_bytes(bytes).ok()?);
    }
    Some(hs)
}

fn quorum_update_threshold(att: &AttestationData) -> Option<u64> {
    let v = att.properties.iter().find_map(|(k, v)| {
        if k.as_text() == Some("new_threshold") {
            Some(v)
        } else {
            None
        }
    })?;
    let i = v.as_integer()?;
    let n: i128 = i.into();
    if n < 0 {
        return None;
    }
    Some(n as u64)
}

// step 5 (a sync walk callback, which cannot wait): under the synchronous verification stack (QUORUM's registered
// verifier, `current_signer_set`, the sync keepers), which sync hooks reach.
// A read that fails is skipped: the quorum is not found here, which fails
// closed (nothing verifies as Q).
#[allow(clippy::disallowed_methods)]
fn load_quorum(quorum_id: &Hash, ctx: &QuorumCtx) -> Result<QuorumData, QuorumError> {
    // Per the cross-impl ACME ruling R-7' (Round-6): we walk all paths
    // matching the suffix and CONTINUE on type mismatch / decode failure
    // instead of returning the first hit. The history engine writes
    // transitions at `/{peer}/system/history/head{event.path}` — when
    // event.path is `/{peer}/system/quorum/{q_hex}`, the resulting
    // transition path ends with `system/quorum/{q_hex}` and shadows the
    // real quorum binding (BTreeMap sort order: h < q). Tolerating type
    // mismatch on intermediate matches restores the lookup. Same pattern
    // already used by `is_quorum_id` (line 55) and the substrate's
    // `find_signature*` lookups; `load_quorum` was the only remaining
    // first-hit-or-bust scan.
    let suffix = path_quorum(quorum_id);
    for entry in ctx.location_index.list("/") {
        if !(entry.path.ends_with(&suffix) || entry.path == suffix) {
            continue;
        }
        let entity = match ctx.content_store.get(&entry.hash) {
            Some(e) => e,
            None => continue, // dangling — skip
        };
        if entity.entity_type != TYPE_QUORUM {
            continue; // sibling/parent path coincidence (e.g., history transition)
        }
        return QuorumData::from_entity(&entity);
    }
    Err(QuorumError::NotFound {
        quorum_id_hex: hex_segment(quorum_id),
    })
}

// ===========================================================================
// §4.1 verify_k_of_n_signatures
// ===========================================================================

/// K-of-N validation over an entity. Returns `true` once `threshold` valid
/// signatures by distinct signers in `signer_set` are counted.
///
/// `signer_set` is a RESOLVED set (companion DRAFT 12 item 39): this resolves
/// nothing, and a caller holding `current_signer_set`'s output passes it as is.
pub fn verify_k_of_n_signatures(
    entity_hash: &Hash,
    signer_set: &[Hash],
    threshold: u64,
    ctx: &QuorumCtx,
) -> bool {
    if threshold == 0 {
        return true;
    }
    let mut signed: HashSet<Hash> = HashSet::new();
    for candidate in signer_set {
        if signed.contains(candidate) {
            continue;
        }
        if constituent_signature_found(entity_hash, candidate, ctx) {
            signed.insert(*candidate);
            if signed.len() as u64 >= threshold {
                return true;
            }
        }
    }
    signed.len() as u64 >= threshold
}

/// §6.4's `signed_by`: every distinct constituent of a resolved `signer_set`
/// whose signature over `entity_hash` verifies, in set order. The same check
/// as [`verify_k_of_n_signatures`], without its stop at the threshold, so the
/// list and the verdict cannot disagree about who signed.
pub fn constituents_signed(entity_hash: &Hash, signer_set: &[Hash], ctx: &QuorumCtx) -> Vec<Hash> {
    let mut signed: Vec<Hash> = Vec::new();
    for candidate in signer_set {
        if !signed.contains(candidate) && constituent_signature_found(entity_hash, candidate, ctx) {
            signed.push(*candidate);
        }
    }
    signed
}

// ⛔ **The ONE read recipe** (companion DRAFT 8 items 1, 7; F159): ATTESTATION
// §4.0's `signature_by_signer_found` — `included` located by `target` and
// `signer`, then the constituent's own pointer with no field compared,
// verified under its key from its `key_type`. This had its own copy: a scan of
// every peer's pointer comparing `signer` (a relabel at the constituent's
// pointer was not counted) and an Ed25519-only `Keypair::verify` (QUORUM
// §4.1's *"dispatched per sig_entity.algorithm"* → *"from the signer's
// `key_type`"*).
fn constituent_signature_found(entity_hash: &Hash, candidate: &Hash, ctx: &QuorumCtx) -> bool {
    entity_attestation::helpers::signature_by_signer_found(
        entity_hash,
        candidate,
        &entity_attestation::helpers::AttestationCtx {
            index: ctx.attestation_index,
            content_store: ctx.content_store,
            location_index: ctx.location_index,
            included: ctx.included,
        },
    )
}

//! Validation helpers + graph operations
//! (EXTENSION-ATTESTATION v1.0 §4, §5).
//!
//! All helpers are pure functions taking `&AttestationCtx`. The substrate
//! primitive does not maintain state beyond the in-memory `AttestationIndex`.

use std::collections::HashMap;
use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, StoreError};
use entity_types::PeerData;

use crate::data::AttestationData;
use crate::index::AttestationIndex;
use crate::reads::StoreReads;
use crate::{DEFAULT_MAX_DEPTH, KIND_REVOCATION};

/// Context for attestation helpers (§4 / §5 `ctx` parameter).
///
/// Carries the in-memory index + the underlying content/location stores
/// for signature and identity resolution. `included` is the in-flight
/// envelope-bundled entity map (per V7 envelope semantics) — checked in
/// addition to tree-resident signatures so single-peer ceremonies and
/// cross-peer sync arrivals produce identical post-state (per
/// EXTENSION-IDENTITY §6.2).
///
/// ⛔ **Bodies and bindings are read through `reads`**, which the async
/// caller fills ([`read_ahead_attestation`], or `entity_store::read_ahead`
/// directly): no predicate here reads the content store itself
/// (PLAN-2026-11-18-a step 5 (d1)). `location_index` is kept for listings.
pub struct AttestationCtx<'a> {
    pub index: &'a AttestationIndex,
    pub reads: &'a dyn StoreReads,
    pub location_index: &'a Arc<dyn LocationIndex>,
    pub included: &'a HashMap<Hash, Entity>,
}

/// ⭐ **Run `compute` over an [`AttestationCtx`] whose reads are read ahead**
/// through `content_store` and `location_index` (`entity_store::read_ahead`):
/// the answer a healthy store gives, and ⛔ **`Err` when a read failed** —
/// the caller's `500 storage_error`, never *does not verify*. `compute` runs
/// once per pass, so it must be free of side effects.
pub async fn read_ahead_attestation<R>(
    index: &AttestationIndex,
    content_store: &dyn ContentStore,
    location_index: &Arc<dyn LocationIndex>,
    included: &HashMap<Hash, Entity>,
    compute: impl Fn(&AttestationCtx<'_>) -> R,
) -> Result<R, StoreError> {
    // `included` is the ctx's own: each predicate states its own order
    // (store first, then `included`, for an identity), so nothing is carried
    // into the read-ahead.
    entity_store::read_ahead(
        content_store,
        location_index.as_ref(),
        &HashMap::new(),
        |ra| {
            compute(&AttestationCtx {
                index,
                reads: ra,
                location_index,
                included,
            })
        },
    )
    .await
}

// ===========================================================================
// §4.1 verify_attestation_signature — single-sig validation
// ===========================================================================

/// ⛔ **§4.1 — `att` verified as its `attesting` party's statement, BY THAT
/// PARTY'S KIND** (companion DRAFT 10 item 26). A party `resolve_peer`
/// resolves is verified single-sig; any other goes to the one verifier
/// registered for it (`verifiers.rs`), and a party none or two claim is not
/// verified. This was single-sig for every party, so a quorum's statement —
/// whose `attesting` has no key — never verified under the default, and a
/// reader left on it counted no quorum revocation (S-34, ROLE).
pub fn verify_attestation_signature(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &AttestationCtx,
) -> bool {
    verify_attestation_signature_as_of(att_hash, att, ctx, None)
}

/// [`verify_attestation_signature`] at a reader's `as_of` — a registered
/// verifier resolves the party's signer set as of it.
pub fn verify_attestation_signature_as_of(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &AttestationCtx,
    as_of: Option<u64>,
) -> bool {
    if resolve_identity(&att.attesting, ctx).is_some() {
        return verify_specific_signer(att_hash, att, &att.attesting, ctx);
    }
    ctx.index
        .attesting_verifiers()
        .verify(att_hash, att, ctx, as_of)
}

// ===========================================================================
// §4.2 verify_specific_signer — verify a named signer signed
// ===========================================================================

/// Verify `att` carries a valid signature from `expected_signer` specifically
/// (per §4.2). Used by consumers composing multi-sig topologies on top of the
/// primitive (e.g., identity dual-sig, quorum K-of-N).
pub fn verify_specific_signer(
    att_hash: &Hash,
    _att: &AttestationData,
    expected_signer: &Hash,
    ctx: &AttestationCtx,
) -> bool {
    signature_by_signer_found(att_hash, expected_signer, ctx)
}

/// ⛔ **§4.0's `find_signature_by_signer`, as a predicate — the read recipe,
/// and every reader in this extension calls it** (companion DRAFT 8 item 1; core C §2 item 2).
///
/// True when signer S's signature over `target` is FOUND: a candidate in
/// `included` located by `target` and `signer` (and nothing else carried is
/// one), then S's invariant pointer `/{S's peer_id}/system/signature/{hex}`,
/// where **no field is compared** — the bytes verify over `target` (the hash
/// the caller asks about, never `sig.target`) under S's key, dispatched from
/// S's `key_type`, or the entity there is not S's signature.
///
/// What this replaced, and why each part was wrong under C:
/// - it **scanned every peer's pointer** for a path ending in the target's
///   hex and compared `signer` — a relabel at S's own pointer (S's genuine
///   bytes, `signer` rewritten) was refused, F173 one reader late;
/// - it verified with `Keypair::verify`, **Ed25519 only** — an Ed448 signer
///   was never found;
/// - F178: S's genuine signature over X at S's pointer for T is not S's over
///   T, and verifying over the asked hash is what says so.
///
/// `false` is *not found here*, never *S did not sign*. ⚠ **Named for what
/// it returns:** §4.0 calls it `find_signature_by_signer`, and that NAME is
/// one `signature_lookup_sites.rs` refuses because an `Option`-returning
/// locator by it was F159. This answers a bool and verifies every candidate.
pub fn signature_by_signer_found(target: &Hash, signer: &Hash, ctx: &AttestationCtx) -> bool {
    let Some(identity) = resolve_identity(signer, ctx) else {
        return false;
    };
    // S's invariant pointer, read through the ctx.
    let at_pointer = identity.canonical_peer_id().and_then(|pid| {
        let bound = ctx
            .reads
            .locate(&entity_hash::invariant_signature_path(&pid, target))?;
        ctx.reads.entity(&bound)
    });
    entity_handler::signer_signed(
        ctx.included.values(),
        at_pointer.as_ref(),
        target,
        signer,
        &identity,
    )
}

/// PR-2 (PROPOSAL-SYSTEM-PEER-RENAME): §4.0's `resolve_peer(peer_hash, ctx) →
/// peer_entity`. Store first, then `included` — an inbound EXECUTE's
/// `included` is request-scoped, so a signer's identity routinely exists only
/// there, and a store-only read fails closed as *"does not verify"*.
// Read through the ctx's `reads`: under `read_ahead` a failed read is the
// caller's `Err`, never *does not verify*.
fn resolve_identity(peer_hash: &Hash, ctx: &AttestationCtx) -> Option<PeerData> {
    let entity = ctx
        .reads
        .entity(peer_hash)
        .or_else(|| ctx.included.get(peer_hash).cloned())?;
    PeerData::from_entity(&entity).ok()
}

// ===========================================================================
// §4.3 is_attestation_live — composite liveness
// ===========================================================================

/// Composite liveness check (§4.3): not expired; not superseded; not
/// self-revoked. `as_of` defaults to current epoch ms. The default
/// `admissible` — see [`is_attestation_live_with`].
///
/// **Spec ambiguity (logged in `docs/SPEC-AMBIGUITIES.md`).** §4.3's
/// pseudocode reads only DIRECT supersedes successors, but TV-A4 requires
/// transitive walking (otherwise A stays "live" when A' is dead even
/// though A'' is alive further down the chain). This impl walks the
/// supersedes chain forward transitively to satisfy TV-A4's intent —
/// "all live ... → A'' (live head)" demands transitive semantics.
///
/// Note (§4.3): self-revocation only — authority-revocation (where a
/// non-self peer revokes) is consumer-specific and applied via
/// `find_revocations_for` plus the consumer's authority predicate.
pub fn is_attestation_live(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &AttestationCtx,
    as_of: Option<u64>,
) -> bool {
    is_attestation_live_with(att_hash, att, ctx, as_of, &|h, a| {
        verify_attestation_signature_as_of(h, a, ctx, as_of)
    })
}

/// ⛔ **§4.3 — liveness counts only verified statements `[MUST]`**
/// (companion DRAFT 8 item 15, absorbing A-1).
///
/// A successor or a revocation counts toward liveness only if `admissible`
/// holds for it — by default [`verify_attestation_signature`], the statement
/// verified as its `attesting` party's; a consumer MAY narrow it, never widen
/// it — **and** only if it is the statement of the party entitled to make it:
///
/// - a **successor** of X counts only if its `attesting` is X's own
///   `attesting` (the party entitled to supersede, as `:supersede`'s wrapper
///   already requires) and it is admissible;
/// - a **self-revocation** of X counts only if its `attesting` is X's and it
///   is admissible — the field comparison alone decides nothing.
///
/// *"Signature validation is not part of liveness"* is deleted: **the
/// substrate does not choose the authority policy, and it never counts an
/// unverified statement.** The case it closes: an unsigned entity naming
/// `supersedes: X` killed X; an unsigned self-revocation of a successor killed
/// it, and predecessor revival then brought the rotated-away predecessor, and
/// its key, back to life.
///
/// A successor that does not count is not walked through either: what it
/// supersedes in turn is not X's chain.
pub fn is_attestation_live_with(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &AttestationCtx,
    as_of: Option<u64>,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> bool {
    let now = as_of.unwrap_or_else(now_epoch_ms);
    if !is_self_valid_basic(att, now) {
        return false;
    }
    if is_self_revoked(att_hash, att, ctx, now, admissible) {
        return false;
    }
    // Forward supersedes walk — transitive (per TV-A4 intent).
    if has_valid_descendant(att_hash, att, ctx, now, admissible) {
        return false;
    }
    true
}

/// §4.3 `is_self_revoked`, under the same `admissible` (item 15).
fn is_self_revoked(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &AttestationCtx,
    now: u64,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> bool {
    find_revocations_for(att_hash, ctx)
        .iter()
        .any(|(r_hash, r)| {
            r.attesting == att.attesting
                && admissible(r_hash, r)
                && is_attestation_live_with(r_hash, r, ctx, Some(now), admissible)
        })
}

/// Self-validity check WITHOUT recursing into supersedes-chain. Used by
/// the transitive forward-walk to avoid recursion blow-up.
fn is_self_valid_basic(att: &AttestationData, now: u64) -> bool {
    if let Some(exp) = att.expires_at {
        if now >= exp {
            return false;
        }
    }
    if let Some(nb) = att.not_before {
        if now < nb {
            return false;
        }
    }
    true
}

/// §4.3 `has_live_transitive_descendant`: walk forward through the
/// supersedes graph from `att`, through successors that COUNT (entitled and
/// admissible, item 15). True iff a reachable counted descendant is
/// self-valid and not self-revoked.
fn has_valid_descendant(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &AttestationCtx,
    now: u64,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> bool {
    use std::collections::HashSet;
    let mut stack: Vec<(Hash, AttestationData)> = vec![(*att_hash, att.clone())];
    let mut visited: HashSet<Hash> = HashSet::new();
    while let Some((h, node)) = stack.pop() {
        if !visited.insert(h) {
            continue;
        }
        for (dh, d) in find_attestations_with_supersedes(&h, ctx) {
            if d.attesting != node.attesting || !admissible(&dh, &d) {
                continue;
            }
            if is_self_valid_basic(&d, now) && !is_self_revoked(&dh, &d, ctx, now, admissible) {
                return true;
            }
            stack.push((dh, d));
        }
    }
    false
}

fn now_epoch_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ===========================================================================
// §5 graph operations
// ===========================================================================

/// §5.2 — Walk supersedes chain back to the original (oldest) attestation.
/// Returns `[start, prev, prev_prev, ..., original]`. Broken chains return
/// what was found.
pub fn walk_supersedes_chain(
    start_hash: &Hash,
    start: &AttestationData,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)> {
    let mut chain = vec![(*start_hash, start.clone())];
    let mut current_super = start.supersedes;
    while let Some(prev) = current_super {
        let Some(prev_att) = ctx.index.get(&prev) else {
            break;
        };
        current_super = prev_att.supersedes;
        chain.push((prev, prev_att));
    }
    chain
}

/// §5.3 — Walk supersedes chain FORWARD to find the current live head.
/// Returns the live head of the chain, or `None` if no link in the chain
/// (including `start` itself) is live.
///
/// Walks ALL successors (live or dead) — intermediate dead links are
/// transparent. This matches TV-A4's intent that find_live_head from any
/// link in the chain reaches the head, even if intermediates are
/// superseded.
pub fn find_live_head(
    start_hash: &Hash,
    start: &AttestationData,
    ctx: &AttestationCtx,
) -> Option<(Hash, AttestationData)> {
    find_live_head_with(start_hash, start, ctx, &|h, a| {
        verify_attestation_signature(h, a, ctx)
    })
}

/// [`find_live_head`] under a consumer's `admissible` (item 15).
pub fn find_live_head_with(
    start_hash: &Hash,
    start: &AttestationData,
    ctx: &AttestationCtx,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> Option<(Hash, AttestationData)> {
    use std::collections::HashSet;
    let mut visited: HashSet<Hash> = HashSet::new();
    let mut best: Option<(Hash, AttestationData)> = None;
    let mut stack: Vec<(Hash, AttestationData)> = vec![(*start_hash, start.clone())];
    while let Some((h, a)) = stack.pop() {
        if !visited.insert(h) {
            continue;
        }
        if is_attestation_live_with(&h, &a, ctx, None, admissible) {
            best = match best {
                None => Some((h, a.clone())),
                Some((bh, ba)) => {
                    // Tie-break: prefer higher not_before, then lower
                    // content_hash for determinism.
                    let cmp = a
                        .not_before
                        .unwrap_or(0)
                        .cmp(&ba.not_before.unwrap_or(0))
                        .then_with(|| bh.cmp(&h));
                    if cmp.is_gt() {
                        Some((h, a.clone()))
                    } else {
                        Some((bh, ba))
                    }
                }
            };
        }
        for (dh, d) in find_attestations_with_supersedes(&h, ctx) {
            stack.push((dh, d));
        }
    }
    best
}

/// §5.4 — All attestations targeting `entity_hash`, filtered by `predicate`.
pub fn find_attestations_targeting<F>(
    entity_hash: &Hash,
    predicate: F,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)>
where
    F: Fn(&AttestationData) -> bool,
{
    let hashes = ctx.index.lookup_by_attested(entity_hash);
    hashes
        .into_iter()
        .filter_map(|h| ctx.index.get(&h).map(|a| (h, a)))
        .filter(|(_, a)| predicate(a))
        .collect()
}

/// §5.5 — All attestations whose `attesting` equals `peer_hash`.
pub fn find_attestations_by<F>(
    peer_hash: &Hash,
    predicate: F,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)>
where
    F: Fn(&AttestationData) -> bool,
{
    let hashes = ctx.index.lookup_by_attesting(peer_hash);
    hashes
        .into_iter()
        .filter_map(|h| ctx.index.get(&h).map(|a| (h, a)))
        .filter(|(_, a)| predicate(a))
        .collect()
}

/// §5.6 — All revocation attestations targeting `attestation_hash`.
/// Convenience over `find_attestations_targeting` for the common case.
pub fn find_revocations_for(
    attestation_hash: &Hash,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)> {
    find_attestations_targeting(attestation_hash, |a| a.kind() == Some(KIND_REVOCATION), ctx)
}

/// §5.6a — All attestations whose `supersedes` field equals `predecessor`.
pub fn find_attestations_with_supersedes(
    predecessor: &Hash,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)> {
    ctx.index
        .lookup_by_supersedes(predecessor)
        .into_iter()
        .filter_map(|h| ctx.index.get(&h).map(|a| (h, a)))
        .collect()
}

/// §5.6b — All attestations with `properties.kind == kind_value`.
pub fn find_attestations_with_kind(
    kind_value: &str,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)> {
    ctx.index
        .lookup_by_kind(kind_value)
        .into_iter()
        .filter_map(|h| ctx.index.get(&h).map(|a| (h, a)))
        .collect()
}

// ===========================================================================
// §5.1 default_find_authorizing — normative algorithm
// ===========================================================================

/// §5.1 `default_find_authorizing`: **every** admissible live head that
/// targets `peer_hash`, in ascending `content_hash` order (companion DRAFT 8
/// item 16). Admissible is the default (item 15): an attestation whose
/// signature does not verify as its `attesting` party's is not a candidate
/// (TV-A8).
///
/// Algorithm:
/// 1. Find all attestations where `attested == peer_hash`.
/// 2. Keep those that are admissible and live (per `is_attestation_live`).
/// 3. Resolve each to its live head (per `find_live_head`), admissible too.
/// 4. Distinct heads, ascending `content_hash`.
pub fn find_authorizing_candidates(
    peer_hash: &Hash,
    ctx: &AttestationCtx,
) -> Vec<(Hash, AttestationData)> {
    find_authorizing_candidates_with(peer_hash, ctx, &|h, a| {
        verify_attestation_signature(h, a, ctx)
    })
}

/// [`find_authorizing_candidates`] under a consumer's `admissible` (item 15:
/// narrow it, never widen it) — IDENTITY passes its own, so its walk can only
/// traverse links identity would accept (item 18 step 5).
pub fn find_authorizing_candidates_with(
    peer_hash: &Hash,
    ctx: &AttestationCtx,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> Vec<(Hash, AttestationData)> {
    let candidates = find_attestations_targeting(peer_hash, |_| true, ctx);
    let mut heads: Vec<(Hash, AttestationData)> = Vec::new();
    for (h, a) in &candidates {
        if !admissible(h, a) || !is_attestation_live_with(h, a, ctx, None, admissible) {
            continue;
        }
        if let Some(head) = find_live_head_with(h, a, ctx, admissible) {
            if admissible(&head.0, &head.1) && !heads.iter().any(|(hh, _)| hh == &head.0) {
                heads.push(head);
            }
        }
    }
    heads.sort_by_key(|(h, _)| *h);
    heads
}

/// The lowest-hash candidate [`find_authorizing_candidates`] returns — the
/// TV-A answer for a graph with one terminating chain. ⚠ **A chain walk does
/// not use this pick** (item 16): see [`walk_attesting_chain`].
pub fn default_find_authorizing(
    peer_hash: &Hash,
    ctx: &AttestationCtx,
) -> Option<(Hash, AttestationData)> {
    find_authorizing_candidates(peer_hash, ctx)
        .into_iter()
        .next()
}

// ===========================================================================
// §5.1 walk_attesting_chain — parameterized chain walk
// ===========================================================================

/// Walk attesting back to the first attestation matching `terminate`. Returns
/// `Some(chain)` (start → ... → terminating link) or `None` if no chain
/// terminates within `max_depth`.
///
/// ⛔ **The walk is existential `[MUST]`** (companion DRAFT 8 item 16). With
/// the default `find_authorizing` it tries **every** candidate
/// [`find_authorizing_candidates`] returns, in ascending `content_hash`,
/// depth-first, and returns the first chain that reaches `terminate`; a
/// visited set on `content_hash` and `max_depth` bound it. *"A chain is valid
/// if one exists; the walk does not get to pick a candidate that cannot
/// terminate."* Under the lowest-hash pick, any party able to bind its own
/// correctly signed attestation about a controller, with a lower hash, made
/// that controller's genuine chain fail — verification alone does not stop
/// that; only the existential walk does. It also resolves the multi-context
/// peers note: the walk through the wrong identity does not terminate, and the
/// walk moves to the next candidate.
///
/// A consumer-supplied `find_authorizing` (a single pick) keeps its own
/// semantics.
pub fn walk_attesting_chain<T, A>(
    start_hash: &Hash,
    start: &AttestationData,
    terminate: T,
    find_authorizing: Option<A>,
    max_depth: usize,
    ctx: &AttestationCtx,
) -> Option<Vec<(Hash, AttestationData)>>
where
    T: Fn(&AttestationData, &AttestationCtx) -> bool,
    A: Fn(&Hash, &AttestationCtx) -> Option<(Hash, AttestationData)>,
{
    if let Some(f) = &find_authorizing {
        let mut chain: Vec<(Hash, AttestationData)> = vec![(*start_hash, start.clone())];
        let mut current = start.clone();
        let mut depth = 0;
        while depth < max_depth {
            if terminate(&current, ctx) {
                return Some(chain);
            }
            let (p_hash, p) = f(&current.attesting, ctx)?;
            chain.push((p_hash, p.clone()));
            current = p;
            depth += 1;
        }
        return None;
    }
    walk_attesting_chain_with(start_hash, start, terminate, max_depth, ctx, &|h, a| {
        verify_attestation_signature(h, a, ctx)
    })
}

/// The existential walk under a consumer's `admissible` — IDENTITY's step 5
/// passes its own, so the walk traverses only links identity would accept
/// (companion item 18).
pub fn walk_attesting_chain_with<T>(
    start_hash: &Hash,
    start: &AttestationData,
    terminate: T,
    max_depth: usize,
    ctx: &AttestationCtx,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> Option<Vec<(Hash, AttestationData)>>
where
    T: Fn(&AttestationData, &AttestationCtx) -> bool,
{
    walk_attesting_chain_excluding(
        start_hash,
        start,
        terminate,
        max_depth,
        ctx,
        admissible,
        &|_, _| false,
    )
}

/// [`walk_attesting_chain_with`], less every candidate link `excluded`
/// names. ⚠ **Not the same as narrowing `admissible`**: `admissible` also
/// decides which successors and revocations count, so excluding a link there
/// would let an excluded successor stop superseding — and revive — what it
/// superseded. `excluded` only removes a link from the walk (IDENTITY's
/// recovered and retired certs, signature companion DRAFT 16 item 57).
pub fn walk_attesting_chain_excluding<T>(
    start_hash: &Hash,
    start: &AttestationData,
    terminate: T,
    max_depth: usize,
    ctx: &AttestationCtx,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
    excluded: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> Option<Vec<(Hash, AttestationData)>>
where
    T: Fn(&AttestationData, &AttestationCtx) -> bool,
{
    // §9.1 (`POST-0.8.3.31-A` X-10′): `max_depth` MAY be lowered, MUST NOT be
    // raised above 32.
    let max_depth = max_depth.min(DEFAULT_MAX_DEPTH);
    let mut visited = std::collections::HashMap::new();
    let mut chain = vec![(*start_hash, start.clone())];
    if walk_existential(
        &mut chain,
        &mut visited,
        &terminate,
        0,
        max_depth,
        ctx,
        admissible,
        excluded,
    ) {
        Some(chain)
    } else {
        None
    }
}

/// §5.1's `walk_from(chain, depth)`, transcribed.
///
/// ⛔ **Two rules, both `[MUST]` since `POST-0.8.3.31-A` X-10′ (§9.1):**
///
/// - **The bound is checked BEFORE `terminate`.** A chain is at most
///   `max_depth` attestations, the start included: a terminator at depth 31
///   is accepted and at 32 is not. This walk checked `terminate` first and
///   then `remaining == 0`, so it accepted a 33-attestation chain go refused
///   — one chain split the cohort.
/// - **`visited` is a MIN-DEPTH map** (`content_hash → smallest depth
///   explored`; folded companion item 16). This was a global set, which
///   refuses a chain that exists: in the diamond S→P₁→P₂→P₃→X and S→Q→X with
///   X→T terminating at `max_depth` 5, the long arm reaches X first at depth
///   4, fails the bound, and the short arm's X at depth 2 was then skipped as
///   seen. A path-local set is the other wrong reading (exponential).
#[allow(clippy::too_many_arguments)]
fn walk_existential<T>(
    chain: &mut Vec<(Hash, AttestationData)>,
    visited: &mut std::collections::HashMap<Hash, usize>,
    terminate: &T,
    depth: usize,
    max_depth: usize,
    ctx: &AttestationCtx,
    admissible: &dyn Fn(&Hash, &AttestationData) -> bool,
    excluded: &dyn Fn(&Hash, &AttestationData) -> bool,
) -> bool
where
    T: Fn(&AttestationData, &AttestationCtx) -> bool,
{
    let (current_hash, current) = chain.last().expect("non-empty").clone();
    if visited.get(&current_hash).is_some_and(|&d| d <= depth) {
        return false;
    }
    visited.insert(current_hash, depth);
    if depth >= max_depth {
        return false;
    }
    if terminate(&current, ctx) {
        return true;
    }
    for (p_hash, p) in find_authorizing_candidates_with(&current.attesting, ctx, admissible) {
        if excluded(&p_hash, &p) {
            continue;
        }
        chain.push((p_hash, p));
        if walk_existential(
            chain,
            visited,
            terminate,
            depth + 1,
            max_depth,
            ctx,
            admissible,
            excluded,
        ) {
            return true;
        }
        chain.pop();
    }
    false
}

/// Convenience: max_depth defaults to `DEFAULT_MAX_DEPTH` (32) and
/// `find_authorizing` defaults to `default_find_authorizing`.
pub fn walk_attesting_chain_default<T>(
    start_hash: &Hash,
    start: &AttestationData,
    terminate: T,
    ctx: &AttestationCtx,
) -> Option<Vec<(Hash, AttestationData)>>
where
    T: Fn(&AttestationData, &AttestationCtx) -> bool,
{
    walk_attesting_chain::<T, fn(&Hash, &AttestationCtx) -> Option<(Hash, AttestationData)>>(
        start_hash,
        start,
        terminate,
        None,
        DEFAULT_MAX_DEPTH,
        ctx,
    )
}

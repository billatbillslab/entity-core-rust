//! ⛔ **A lifecycle event answers to the READER'S OWN ANCHOR, never to a
//! chain's root** (signature companion DRAFT 15 item 55, DRAFT 16 items
//! 56–60; IDENTITY §3.6, §9.4).
//!
//! `identity_topology_for` judges a recovery or a retirement K-of-N over its
//! own `attesting` quorum, and nothing tied `target_cert` to that quorum: Q′
//! signed a retirement of the victim's controller cert, it verified, and
//! `process_attestation` revoked the victim's peer→controller cap at the
//! victim's own agent — live here until this module (go measured it at
//! `b0d610f`). A chain's root is not an authority either: a quorum certifies
//! any key (item 54), so Q′ can end a chain from the victim's cert at Q′.
//!
//! So the reader decides, with an anchor it HOLDS, found by a NAMED lookup:
//!
//! | reader | anchor |
//! |---|---|
//! | its own quorum certified the named handle (item 58) | `trusts_quorum`, alone |
//! | a contact holding an entry for the named handle | the entry's publish's quorum (§9.4 for a recovery) |
//! | otherwise | `trusts_quorum` |
//! | none of these | not applied |
//!
//! A mismatch is `400 attestation_not_verified` (item 52); a target that is
//! not found is `404 attestation_not_found` (item 55).

use entity_attestation::AttestationData;
use entity_hash::Hash;

use crate::data::PeerConfigData;
use crate::kinds::{
    KIND_IDENTITY_CERT, KIND_IDENTITY_RETIREMENT, KIND_IDENTITY_ROTATION_HANDOFF,
    KIND_IDENTITY_ROTATION_RECOVERY,
};
use crate::paths::{
    path_contact_quorum_publish, path_internal_cert, path_public_cert, PATH_PEER_CONFIG,
};
use crate::validation::{identity_verify_cert, read_function, read_mode, IdentityCtx};

/// Why this reader does not apply a lifecycle event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LifecycleRefusal {
    /// `target_cert` is not found: `404 attestation_not_found` (item 55).
    TargetNotFound(String),
    /// Any other mismatch: `400 attestation_not_verified` (item 52) — one
    /// code, and no reason a caller can branch on.
    NotVerified(String),
}

fn not_verified(msg: impl Into<String>) -> LifecycleRefusal {
    LifecycleRefusal::NotVerified(msg.into())
}

fn prop_hash(att: &AttestationData, key: &str) -> Option<Hash> {
    att.properties
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some(key)).then(|| v.as_bytes()))
        .flatten()
        .and_then(|b| Hash::from_bytes(b).ok())
}

/// A lifecycle event's `target_cert`, as named (not resolved).
pub(crate) fn target_cert_of(att: &AttestationData) -> Option<Hash> {
    prop_hash(att, "target_cert")
}

/// A recovery's `old_handle`, when it names one.
pub(crate) fn old_handle(att: &AttestationData) -> Option<Hash> {
    prop_hash(att, "old_handle").filter(|h| *h != Hash::zero())
}

fn qualified(ctx: &IdentityCtx, bare: &str) -> String {
    format!("/{}/{}", ctx.local_peer_id, bare)
}

/// An attestation found as any entity is found: held, or carried with the
/// request (item 55, *"carried with the event, held, or fetched"*).
// step 5: kept for the synchronous verification stack (`identity_verify_cert`
// and the lifecycle walks the sync hooks reach); a failed read is *not
// found*, which fails closed. The invoked road uses [`load_attestation`].
#[allow(clippy::disallowed_methods)]
pub(crate) fn find_attestation(h: &Hash, ctx: &IdentityCtx) -> Option<AttestationData> {
    ctx.attestation_index.get(h).or_else(|| {
        let e = ctx
            .included
            .get(h)
            .cloned()
            .or_else(|| ctx.content_store.get(h))?;
        (e.entity_type == entity_types::TYPE_ATTESTATION)
            .then(|| AttestationData::from_entity(&e).ok())
            .flatten()
    })
}

/// [`find_attestation`] as a read that may wait and fail: the same order —
/// the index, then `included`, then the store — and **`Err` when the store
/// could not read it**, never *not an attestation*.
pub(crate) async fn load_attestation(
    h: &Hash,
    ctx: &IdentityCtx<'_>,
) -> Result<Option<AttestationData>, entity_store::StoreError> {
    if let Some(a) = ctx.attestation_index.get(h) {
        return Ok(Some(a));
    }
    let e = match ctx.included.get(h).cloned() {
        Some(e) => e,
        None => match ctx.content_store.load(h).await? {
            Some(e) => e,
            None => return Ok(None),
        },
    };
    Ok((e.entity_type == entity_types::TYPE_ATTESTATION)
        .then(|| AttestationData::from_entity(&e).ok())
        .flatten())
}

fn is_lifecycle(att: &AttestationData) -> bool {
    matches!(
        att.kind(),
        Some(
            KIND_IDENTITY_ROTATION_HANDOFF
                | KIND_IDENTITY_ROTATION_RECOVERY
                | KIND_IDENTITY_RETIREMENT
        )
    )
}

/// The `target_cert` of a handoff, recovery or retirement. `Ok(None)` for a
/// kind that names no target.
pub(crate) fn lifecycle_target(
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<Option<(Hash, AttestationData)>, LifecycleRefusal> {
    if !is_lifecycle(att) {
        return Ok(None);
    }
    let t = prop_hash(att, "target_cert")
        .ok_or_else(|| not_verified("lifecycle event names no target_cert"))?;
    let target = find_attestation(&t, ctx).ok_or_else(|| {
        LifecycleRefusal::TargetNotFound(format!("target_cert {t:?} is not found"))
    })?;
    Ok(Some((t, target)))
}

/// Item 55's reader-independent half: a recovery's `old_handle` is its
/// target's `attested`, the key that now holds the function (after a
/// handoff, the handoff's `attested`, so a recovery of a handoff binds); a
/// handoff's `attesting` is its target's `attested` (the dual signature
/// already requires that key, and the field is then not a second, unchecked
/// claim).
pub(crate) fn lifecycle_bindings(
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<Option<(Hash, AttestationData)>, LifecycleRefusal> {
    let Some((t, target)) = lifecycle_target(att, ctx)? else {
        return Ok(None);
    };
    match att.kind() {
        Some(KIND_IDENTITY_ROTATION_RECOVERY) => {
            if old_handle(att).is_some_and(|h| h != target.attested) {
                return Err(not_verified(
                    "recovery old_handle is not target_cert's attested",
                ));
            }
        }
        Some(KIND_IDENTITY_ROTATION_HANDOFF) => {
            if att.attesting != target.attested {
                return Err(not_verified(
                    "handoff attesting is not target_cert's attested",
                ));
            }
        }
        _ => {}
    }
    Ok(Some((t, target)))
}

/// The reader's anchor as one of the identity's agents: `peer-config`'s
/// `trusts_quorum`, the anchor `resolve_controller_for_grants` already uses.
// step 5: read by the §6.3 phase-2 cap effects and the lifecycle walks, which
// stay synchronous (the verdict walks cannot wait). ⚠ A `peer-config` that
// fails to read is no anchor here; on the awaited road the cap effects read
// it first through `read_peer_config_on`, so a failure there is reported
// before this runs. On the synchronous road (step 5 deletes it) it is not.
#[allow(clippy::disallowed_methods)]
pub(crate) fn agent_anchor(ctx: &IdentityCtx) -> Option<Hash> {
    let pc_hash = ctx.location_index.get(&qualified(ctx, PATH_PEER_CONFIG))?;
    let pc = PeerConfigData::from_entity(&ctx.content_store.get(&pc_hash)?).ok()?;
    (pc.trusts_quorum != Hash::zero()).then_some(pc.trusts_quorum)
}

/// ⛔ **Handle-bearing is one line** (companion DRAFT 16 item 60): an
/// `identity-cert` that is `function=identifier`, or `function=controller`
/// bound under `system/identity/public/cert/`. An internal controller is
/// not, whether or not sub-controller chains end at it — an entry is keyed by
/// what contacts hold, and in the four-key shape that is the identifier. A
/// rotation (handoff or recovery) is handle-bearing iff its target is.
pub(crate) fn handle_bearing(
    target_hash: &Hash,
    target: &AttestationData,
    ctx: &IdentityCtx,
) -> bool {
    let (mut h, mut a) = (*target_hash, target.clone());
    for _ in 0..entity_attestation::DEFAULT_MAX_DEPTH {
        match a.kind() {
            Some(KIND_IDENTITY_CERT) => {
                return match read_function(&a) {
                    Some("identifier") => true,
                    Some("controller") => bound_public(&h, &a, ctx),
                    _ => false,
                };
            }
            Some(KIND_IDENTITY_ROTATION_HANDOFF | KIND_IDENTITY_ROTATION_RECOVERY) => {
                match lifecycle_target(&a, ctx) {
                    Ok(Some(next)) => (h, a) = next,
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    false
}

/// ⛔ **Is this statement under `system/identity/public/`?** — §9.2's and
/// step 4a's question (repair set §7.7). Where it is bound first; a lifecycle
/// event's tier is its target's (§5.3 `same_tier_path`); a cert bound nowhere
/// is placed by its `mode` ([`bound_public`]). ⚠ **Step 4a asked only "is it
/// bound at the public path"**, a second statement of this rule, so a
/// confined `mode: public` link carried in `included` and bound nowhere
/// authorized the cert below it here and was refused at go (go
/// `underPublic`): one statement, two verdicts, decided by storage.
// step 5: a sync walk callback (`identity_verify_cert` step 4a, under the
// resolver and the verifier, which cannot wait). ⚠ On a medium whose
// synchronous index read answers *unbound* on a failure, a public binding
// reads as unbound and the statement is placed by its `mode` instead.
#[allow(clippy::disallowed_methods)]
pub(crate) fn under_public(h: &Hash, a: &AttestationData, ctx: &IdentityCtx) -> bool {
    let at = |bare: String| ctx.location_index.get(&qualified(ctx, &bare)) == Some(*h);
    if at(path_public_cert(h)) {
        return true;
    }
    if at(path_internal_cert(h)) {
        return false;
    }
    if a.kind() == Some(KIND_IDENTITY_CERT) {
        return bound_public(h, a, ctx);
    }
    let Some(target) = a
        .properties
        .iter()
        .find(|(k, _)| k.as_text() == Some("target_cert"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok())
    else {
        return false;
    };
    match ctx.attestation_index.get(&target) {
        Some(t) if t.kind() == Some(KIND_IDENTITY_CERT) => bound_public(&target, &t, ctx),
        _ => false,
    }
}

/// The cert is bound under `public/cert/`. One this reader holds at no tier
/// path (carried with the event) is placed by its `mode`, which is where §5.3
/// binds it.
// step 5: as `under_public`.
#[allow(clippy::disallowed_methods)]
fn bound_public(h: &Hash, a: &AttestationData, ctx: &IdentityCtx) -> bool {
    let at = |bare: String| ctx.location_index.get(&qualified(ctx, &bare)) == Some(*h);
    if at(path_public_cert(h)) {
        return true;
    }
    if at(path_internal_cert(h)) {
        return false;
    }
    read_mode(a) == Some("public")
}

/// The handle whose anchor judges a REMOVAL of `target` — a retirement (item
/// 55) or a revocation (item 56): its `attested` when it is handle-bearing,
/// else its `attesting`. **Named, never walked**: a chain can pass through
/// handles whose entries name different quorums.
pub(crate) fn named_handle(
    target_hash: &Hash,
    target: &AttestationData,
    ctx: &IdentityCtx,
) -> Hash {
    if handle_bearing(target_hash, target, ctx) {
        target.attested
    } else {
        target.attesting
    }
}

/// Item 58's named lookup: `handle` is on one of `quorum`'s rotation roads
/// for `controller` or `identifier` (repair set §7.12 rule 2) — Q's own cert
/// or recovery whose `attested` is the handle, or a handoff descending from
/// one. ⚠ **Links count as well as heads, and liveness is the DEFAULT, never
/// "has this cert been recovered"**: deciding whether a recovery applies asks
/// this, and asking `identity_is_ended` here would ask itself (go `-10-d`'s
/// second reading, built the same here). A handoff's road is the old key's
/// own signature over its target, so a handle that was handed off is still
/// one Q certified. This matched `attesting == Q` alone, so a handed-off
/// handle was anchored nowhere.
fn own_quorum_certified(quorum: &Hash, handle: &Hash, ctx: &IdentityCtx) -> bool {
    let actx = ctx.attestation_ctx();
    let counts = |h: &Hash, a: &AttestationData| {
        entity_attestation::verify_attestation_signature(h, a, &actx)
            && entity_attestation::is_attestation_live(h, a, &actx, None)
            && (a.kind() != Some(KIND_IDENTITY_ROTATION_HANDOFF)
                || lifecycle_bindings(a, ctx).is_ok())
    };
    ["controller", "identifier"].iter().any(|f| {
        crate::holders::rotation_roads(quorum, f, &counts, &|_, _| false, ctx).on_road(handle)
    })
}

/// ⛔ **Item 58: where the reader's own quorum certified the named handle,
/// `trusts_quorum` ALONE decides** — no contacts entry is consulted for it.
/// Only h's signature seeds an entry (item 54), and recovery exists for the
/// case where h's key is stolen: an entry the thief seeded would otherwise
/// refuse Q's recovery and admit its own at the identity's own agents.
fn own_anchor(named: &Hash, ctx: &IdentityCtx) -> Option<Hash> {
    let anchor = agent_anchor(ctx)?;
    own_quorum_certified(&anchor, named, ctx).then_some(anchor)
}

/// The contacts entry for `handle`: the publish hash it caches.
// step 5: a sync walk callback (§9.4's anchor, read inside the verdict). ⚠
// On a medium whose synchronous index read answers *unbound* on a failure,
// an entry reads as absent: a reader with no entry refuses a contact's
// recovery (fail closed), but `seed_contacts_cache` would then seed as for a
// first contact — gated on the handle's own signature (item 54).
#[allow(clippy::disallowed_methods)]
pub(crate) fn contacts_entry(handle: &Hash, ctx: &IdentityCtx) -> Option<Hash> {
    ctx.location_index
        .get(&qualified(ctx, &path_contact_quorum_publish(handle)))
}

/// The `quorum-publish` a contacts entry names.
pub(crate) fn cached_publish(entry: &Hash, ctx: &IdentityCtx) -> Option<AttestationData> {
    find_attestation(entry, ctx).filter(|p| p.kind() == Some(entity_quorum::KIND_QUORUM_PUBLISH))
}

/// ⛔ **A contacts entry whose publish its quorum revoked is DEAD, not
/// absent** (item 50). Revocation is final (item 33), so deadness is a
/// property of the publish and travels with the hash: an entry copied to a
/// new handle stays dead.
pub(crate) fn entry_dead(entry: &Hash, ctx: &IdentityCtx) -> bool {
    entity_quorum::publish_is_revoked(entry, &ctx.quorum_ctx())
}

/// The quorum a removal of a target naming `named` must come from at this
/// reader: item 58's own anchor, else the contacts entry's quorum, else
/// `trusts_quorum`. What `revoke_attestation` authors with (item 56) — a
/// revocation authored by a chain's root would not count here.
pub(crate) fn reader_anchor_for(named: &Hash, ctx: &IdentityCtx) -> Option<Hash> {
    if let Some(anchor) = own_anchor(named, ctx) {
        return Some(anchor);
    }
    if let Some(entry) = contacts_entry(named, ctx) {
        return cached_publish(&entry, ctx).map(|p| p.attesting);
    }
    agent_anchor(ctx)
}

/// A retirement (item 55) or a revocation (item 56) by quorum `r` of a target
/// whose named handle is `named`, at this reader. A DEAD entry applies it
/// (item 59): it removes a function and grants nothing, and refusing it would
/// keep trusted a cert its own quorum wants dead. K-of-N over `r`'s current
/// set is the event's own verification, which the caller runs.
pub(crate) fn removal_answers_to_anchor(
    named: &Hash,
    r: &Hash,
    ctx: &IdentityCtx,
) -> Result<(), LifecycleRefusal> {
    if let Some(anchor) = own_anchor(named, ctx) {
        return (anchor == *r).then_some(()).ok_or_else(|| {
            not_verified(
                "the reader's own quorum certified the named handle and is not the event's quorum",
            )
        });
    }
    if let Some(entry) = contacts_entry(named, ctx) {
        return cached_publish(&entry, ctx)
            .is_some_and(|p| p.attesting == *r)
            .then_some(())
            .ok_or_else(|| {
                not_verified("the event does not answer to the contacts entry its target names")
            });
    }
    (agent_anchor(ctx) == Some(*r))
        .then_some(())
        .ok_or_else(|| {
            not_verified(
                "no anchor this reader holds for the target's identity is the event's quorum",
            )
        })
}

/// The `signers` and `threshold` a `quorum-publish` names — §9.4's second
/// anchor, which a recovery must ALSO meet (item 49). One reading, for the
/// check and for the keeper that keeps what the check counts.
pub(crate) fn publish_signer_set(publish: &AttestationData) -> (Vec<Hash>, u64) {
    let signers: Vec<Hash> = publish
        .properties
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some("signers")).then(|| v.as_array()))
        .flatten()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
                .collect()
        })
        .unwrap_or_default();
    let threshold: u64 = publish
        .properties
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some("threshold")).then(|| v.as_integer()))
        .flatten()
        .and_then(|i| u64::try_from(i128::from(i)).ok())
        .unwrap_or(0);
    (signers, threshold)
}

/// §9.4, as companion items 46, 49 and 50 amend it: a recovery naming
/// `old_handle` is validated K-of-N against the cached publish for that
/// handle, over the publish's `signers` and `threshold` as written, and only
/// against a cached publish whose `attesting` is the recovery's. No entry, or
/// a dead one, refuses. **In addition to** `identity_verify_cert`, never in
/// place of it (item 49: both anchors).
pub(crate) fn recovery_anchored(
    ev_hash: &Hash,
    ev: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), &'static str> {
    let Some(old) = old_handle(ev) else {
        return Ok(());
    };
    let entry =
        contacts_entry(&old, ctx).ok_or("no cached quorum-publish for old_handle (§9.4)")?;
    let publish = cached_publish(&entry, ctx).ok_or("cached quorum-publish entity missing")?;
    if entry_dead(&entry, ctx) {
        return Err("cached quorum-publish is revoked: the entry is dead (item 50)");
    }
    if publish.attesting != ev.attesting {
        return Err("cached quorum-publish is not the recovery's quorum's (§9.4, item 46)");
    }
    let (signers, threshold) = publish_signer_set(&publish);
    if signers.is_empty() || threshold == 0 {
        return Err("cached quorum-publish has empty signer set");
    }
    if !entity_quorum::verify_k_of_n_signatures(ev_hash, &signers, threshold, &ctx.quorum_ctx()) {
        return Err("recovery K-of-N does not satisfy cached quorum-publish signer set");
    }
    Ok(())
}

/// ⛔ **Item 55 in full: whether THIS reader applies a lifecycle event** that
/// has already passed `identity_verify_cert`.
///
/// - a handoff: the bindings, and its target has not been recovered or
///   retired here — the recovery exists because the old key is not trusted,
///   and a handoff by that key would undo it;
/// - a recovery by R: the bindings, then ONE anchor — item 58's own anchor
///   for `old_handle`; else a contact's entry for it, judged by §9.4; else
///   `trusts_quorum`;
/// - a retirement by R: [`removal_answers_to_anchor`] over the handle its
///   target names (items 58–60).
///
/// A cert issued below a sub-controller has no entry at a contact, so its
/// retirement does not reach contacts — item 55's stated cost.
pub(crate) fn lifecycle_applies(
    ev_hash: &Hash,
    ev: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), LifecycleRefusal> {
    let Some((t, target)) = lifecycle_bindings(ev, ctx)? else {
        return Ok(());
    };
    match ev.kind() {
        Some(KIND_IDENTITY_ROTATION_HANDOFF) => {
            if target_ended(&t, ctx) {
                return Err(not_verified(
                    "handoff of a target that has been recovered or retired",
                ));
            }
            return Ok(());
        }
        Some(KIND_IDENTITY_ROTATION_RECOVERY) => {
            if let Some(old) = old_handle(ev) {
                if let Some(anchor) = own_anchor(&old, ctx) {
                    return (anchor == ev.attesting).then_some(()).ok_or_else(|| {
                        not_verified("the reader's own quorum certified old_handle and is not the recovery's quorum")
                    });
                }
                if contacts_entry(&old, ctx).is_some() {
                    return recovery_anchored(ev_hash, ev, ctx).map_err(not_verified);
                }
            }
        }
        Some(KIND_IDENTITY_RETIREMENT) => {
            return removal_answers_to_anchor(&named_handle(&t, &target, ctx), &ev.attesting, ctx);
        }
        _ => {}
    }
    (agent_anchor(ctx) == Some(ev.attesting))
        .then_some(())
        .ok_or_else(|| {
            not_verified(
                "no anchor this reader holds for the target's identity is the event's quorum",
            )
        })
}

/// The recoveries and retirements naming `target` as their `target_cert`.
fn removals_of(target: &Hash, ctx: &IdentityCtx) -> Vec<(Hash, AttestationData)> {
    [KIND_IDENTITY_ROTATION_RECOVERY, KIND_IDENTITY_RETIREMENT]
        .iter()
        .flat_map(|k| ctx.attestation_index.lookup_by_kind(k))
        .filter_map(|h| ctx.attestation_index.get(&h).map(|a| (h, a)))
        .filter(|(_, a)| prop_hash(a, "target_cert") == Some(*target))
        .collect()
}

/// ⛔ **`target` has been recovered or retired, as THIS reader applies it**
/// (companion DRAFT 16 item 57; IDENTITY §5.1.1): a recovery or retirement
/// of it verifies here and [`lifecycle_applies`]. Such a target is treated as
/// a retired cert: no `enumerate_live_*`, controller walk or identity
/// `find_authorizing` step returns it, and every rotation descending from it
/// loses its chain with it. **The recovery keeps the function**: it reads it
/// from the target's properties, not the target's liveness.
pub(crate) fn target_ended(target: &Hash, ctx: &IdentityCtx) -> bool {
    removals_of(target, ctx).iter().any(|(h, a)| {
        identity_verify_cert(h, a, ctx).is_ok() && lifecycle_applies(h, a, ctx).is_ok()
    })
}

/// [`target_ended`] for an enumeration under `quorum_id` — `configure`'s and
/// the controller walk's. That quorum is the anchor (item 55): a first
/// `configure` has no `peer-config` yet to read `trusts_quorum` from.
pub(crate) fn ended_under(target: &Hash, quorum_id: &Hash, ctx: &IdentityCtx) -> bool {
    removals_of(target, ctx).iter().any(|(h, a)| {
        a.attesting == *quorum_id
            && lifecycle_bindings(a, ctx).is_ok_and(|t| t.is_some_and(|(t, _)| t == *target))
            && identity_verify_cert(h, a, ctx).is_ok()
    })
}

//! ⛔ **IDENTITY's keeper on the sync path** (signature companion DRAFT 12
//! item 34, restating item 22; IDENTITY §8 *"the receiving side keeps each
//! synced statement's entitled signatures"*). An identity cert, a rotation or
//! retirement, or a revocation of one, arriving by `tree:merge`, has its
//! entitled signers' carried signatures kept BEFORE it binds — held until then
//! by a local window the binding's commit replaces. Bound first, a reader saw
//! the cert and not its signature, and nothing kept it at all: a synced cert
//! never verified at the contact with nothing carried.
//!
//! Entitled is what IDENTITY's verify counts (`identity_statement_verified`'s
//! arms), so the two cannot drift. Nothing here judges or refuses: a cert
//! whose signatures were not carried binds and is unverifiable, as before.

use std::collections::{HashMap, HashSet};

use entity_attestation::AttestationData;
use entity_entity::Entity;
use entity_hash::Hash;

use crate::handler::IdentityHandler;
use crate::kinds::{identity_lifecycle_kinds, KIND_IDENTITY_CERT};
use crate::validation::{identity_topology_for, IdentityCtx, Topology};

pub(crate) fn is_identity_kind(att: &AttestationData) -> bool {
    att.kind()
        .is_some_and(|k| k == KIND_IDENTITY_CERT || identity_lifecycle_kinds().contains(&k))
}

/// The signers whose signatures IDENTITY's verify counts for `att`, for a
/// statement that may arrive with its quorum in the same sync — selected from
/// bound state and from `binds`, what the same write binds, never from what
/// it only carries (companion DRAFT 13 item 42).
pub fn identity_entitled_signers_arriving(
    att: &AttestationData,
    ctx: &IdentityCtx,
    binds: &HashSet<Hash>,
) -> Vec<Hash> {
    let mut signers = identity_entitled_by_topology(att, ctx, binds);
    if att.kind() == Some(crate::kinds::KIND_IDENTITY_ROTATION_RECOVERY) {
        // A recovery's `attested` key signs it too, so the contacts entry can
        // follow its handle (companion DRAFT 15 item 54): kept, or a contact
        // never finds it.
        let mut entitled = vec![att.attested];
        // ⛔ **And K of the CACHED publish's set** (item 49: a recovery passes
        // both anchors). This kept the current set's signatures only, so once
        // Q had updated away from the set its contacts cached, every correct
        // recovery's second-anchor signatures ended with the merge and §9.4
        // refused it (go's `identity_d17_two_peer_a_recovery_passes_both_
        // anchors` control; go `-11-05-d` §2 shape 1). The entry is selected
        // from bound state, as §9.4 reads it.
        if let Some(publish) = crate::lifecycle::old_handle(att)
            .and_then(|old| crate::lifecycle::contacts_entry(&old, ctx))
            .and_then(|entry| crate::lifecycle::cached_publish(&entry, ctx))
            .filter(|p| p.attesting == att.attesting)
        {
            entitled.extend(crate::lifecycle::publish_signer_set(&publish).0);
        }
        for s in entitled {
            if !signers.contains(&s) {
                signers.push(s);
            }
        }
    }
    signers
}

// step 4: reads only for a hash in `binds` — a write the sync keeper
// (`PreBindHook`) is inside, synchronously; a local create passes no `binds`
// and reads nothing here. A quorum this write binds that fails to read is not
// seen as one: nothing is kept for it (fail closed).
#[allow(clippy::disallowed_methods)]
fn identity_entitled_by_topology(
    att: &AttestationData,
    ctx: &IdentityCtx,
    binds: &HashSet<Hash>,
) -> Vec<Hash> {
    // ⛔ **A controller cert whose quorum THIS WRITE binds is K-of-N** (go
    // R-G-05f-1; item 42). `identity_topology_for` asks whether `attesting` is
    // a quorum from bound state alone; a merge binds `system/identity/…`
    // before `system/quorum/…`, so the cert read as a sub-controller's
    // single-sig by Q, nothing was kept, and the arrival pass unbound it.
    if crate::validation::read_function(att) == Some("controller")
        && !crate::validation::identity_is_quorum_link(att, ctx)
        && binds.contains(&att.attesting)
        && ctx
            .content_store
            .get(&att.attesting)
            .is_some_and(|e| e.entity_type == entity_types::TYPE_QUORUM)
    {
        return entity_quorum::helpers::entitled_signers_arriving(att, &ctx.quorum_ctx(), binds);
    }
    match identity_topology_for(att, ctx) {
        Some(Topology::KofN { signers, .. }) | Some(Topology::Dual { signers }) => signers,
        Some(Topology::Single { expected_signer }) => vec![expected_signer],
        // No identity topology — a revocation, or a quorum's K-of-N whose
        // quorum is not bound yet: the party's own, by its kind (item 26).
        None => {
            let by_quorum =
                entity_quorum::helpers::entitled_signers_arriving(att, &ctx.quorum_ctx(), binds);
            if by_quorum.is_empty() {
                vec![att.attesting]
            } else {
                by_quorum
            }
        }
    }
}

impl entity_store::PreBindHook for IdentityHandler {
    fn name(&self) -> &str {
        "identity/sync-keeper"
    }

    // step 4: a `PreBindHook` runs inside the synchronous bind and cannot
    // wait. A read that fails is `None`: nothing is kept, and the arrival
    // pass then judges the statement over what was kept (fail closed).
    #[allow(clippy::disallowed_methods)]
    fn before_bind(
        &self,
        _path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Option<entity_store::PreBindRelease> {
        let entity = self.content_store.get(&hash)?;
        if entity.entity_type != entity_types::TYPE_ATTESTATION {
            return None;
        }
        let att = AttestationData::from_entity(&entity).ok()?;
        // What a revocation is about is selected like a keeper's set: bound,
        // or bound by this same write (item 42), never only carried.
        let about_identity = || {
            self.attestation_index
                .get(&att.attested)
                .or_else(|| {
                    let e = binds
                        .contains(&att.attested)
                        .then(|| self.content_store.get(&att.attested))??;
                    AttestationData::from_entity(&e).ok()
                })
                .is_some_and(|t| is_identity_kind(&t))
        };
        let relevant = is_identity_kind(&att)
            || (att.kind() == Some(entity_attestation::KIND_REVOCATION) && about_identity());
        if !relevant {
            return None;
        }
        let window = entity_store::Retentions::new();
        let identities: Vec<(Hash, Entity)> = self
            .entitled_with_carried_signatures(&hash, &att, carried, binds)
            .into_iter()
            .filter_map(|signer| {
                let identity = carried
                    .get(&signer)
                    .cloned()
                    .or_else(|| self.content_store.get(&signer))?;
                Some((signer, identity))
            })
            .collect();
        self.keep_entitled_carried(&hash, &identities, carried, &window);
        Some(Box::new(move || drop(window)))
    }
}

impl IdentityHandler {
    /// The entitled signers of `att` (one selection for both roads) with at
    /// least one signature over `hash` in `carried`: the only ones whose
    /// identity a keep needs.
    pub(crate) fn entitled_with_carried_signatures(
        &self,
        hash: &Hash,
        att: &AttestationData,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Vec<Hash> {
        let ictx = self.ctx(carried);
        identity_entitled_signers_arriving(att, &ictx, binds)
            .into_iter()
            .filter(|s| !entity_entity::signatures_by_signer(carried.values(), hash, s).is_empty())
            .collect()
    }

    /// ⛔ **Keep the entitled signers' carried signatures over `att`, BEFORE
    /// it binds** — held until then by `window` (item 22). One selection for
    /// both roads: a `tree:merge` ([`PreBindHook`](entity_store::PreBindHook))
    /// and a local `create`, `supersede` or `revoke_attestation`, which kept
    /// nothing carried until companion DRAFT 15 item 52 made a local create
    /// verify — so every create carrying its signatures would have answered
    /// `400 attestation_not_verified`.
    ///
    /// The keep loop over resolved `(signer, identity)` pairs — selected by
    /// [`Self::entitled_with_carried_signatures`]; each road resolves the
    /// identities its own way (a local create waits on `load` and refuses a
    /// failed read; the sync hook cannot wait, step 4).
    pub(crate) fn keep_entitled_carried(
        &self,
        hash: &Hash,
        identities: &[(Hash, Entity)],
        carried: &HashMap<Hash, Entity>,
        window: &entity_store::Retentions,
    ) {
        for (signer, identity) in identities {
            for candidate in entity_entity::signatures_by_signer(carried.values(), hash, signer) {
                let (kept, _effect) = entity_handler::keep_ahead(
                    candidate,
                    identity,
                    self.content_store.as_ref(),
                    self.location_index.as_ref(),
                    window,
                );
                if kept.is_ok() {
                    break;
                }
            }
        }
    }
}

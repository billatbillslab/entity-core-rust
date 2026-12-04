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
use crate::road::{on_the_sync_road, Road};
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

// step 5 (a sync walk callback, which cannot wait): reads only for a hash in `binds` — a write the sync keeper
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

impl IdentityHandler {
    /// ⛔ **The keeper, once, for both forms of the hook** (step 4, rule 2):
    /// the body reads go through the road, and the keep through its pipeline.
    /// A keeper keeps; it judges nothing and refuses nothing, so **a read
    /// that fails keeps nothing** — the arrival pass then judges the
    /// statement over what was kept, and it does not verify (fail closed).
    async fn keep_arriving_on(
        &self,
        road: Road,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Option<entity_store::PreBindRelease> {
        let entity = self.body_on(road, &hash).await.ok()??;
        if entity.entity_type != entity_types::TYPE_ATTESTATION {
            return None;
        }
        let att = AttestationData::from_entity(&entity).ok()?;
        // What a revocation is about is selected like a keeper's set: bound,
        // or bound by this same write (item 42), never only carried.
        let about_identity = match self.attestation_index.get(&att.attested) {
            Some(t) => is_identity_kind(&t),
            None if binds.contains(&att.attested) => self
                .body_on(road, &att.attested)
                .await
                .ok()
                .flatten()
                .and_then(|e| AttestationData::from_entity(&e).ok())
                .is_some_and(|t| is_identity_kind(&t)),
            None => false,
        };
        let relevant = is_identity_kind(&att)
            || (att.kind() == Some(entity_attestation::KIND_REVOCATION) && about_identity);
        if !relevant {
            return None;
        }
        let window = entity_store::Retentions::new();
        let mut identities: Vec<(Hash, Entity)> = Vec::new();
        for signer in self.entitled_with_carried_signatures(&hash, &att, carried, binds) {
            let identity = match carried.get(&signer).cloned() {
                Some(i) => i,
                None => match self.body_on(road, &signer).await {
                    Ok(Some(i)) => i,
                    // Not held, or not readable: nothing is kept for it.
                    Ok(None) | Err(_) => continue,
                },
            };
            identities.push((signer, identity));
        }
        // A keep the store could not do keeps nothing: fail closed, as above.
        let _ = self
            .keep_entitled_carried_on(road, &hash, &identities, carried, &window)
            .await;
        Some(Box::new(move || drop(window)))
    }
}

impl entity_store::PreBindHook for IdentityHandler {
    fn name(&self) -> &str {
        "identity/sync-keeper"
    }

    // step 5 deletes: the synchronous form, for the synchronous write road.
    fn before_bind(
        &self,
        _path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Option<entity_store::PreBindRelease> {
        on_the_sync_road(async {
            Ok::<_, entity_store::StoreError>(
                self.keep_arriving_on(Road::Sync, hash, carried, binds)
                    .await,
            )
        })
        .ok()
        .flatten()
    }

    /// The awaited form: bodies through `load`, the keep through the awaited
    /// keep (`keep_ahead_async`) on the peer's pipeline.
    fn before_bind_async<'a>(
        &'a self,
        _path: &'a str,
        hash: Hash,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> entity_store::PipelineFuture<'a, Option<entity_store::PreBindRelease>> {
        Box::pin(self.keep_arriving_on(Road::Awaited, hash, carried, binds))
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
    /// failed read; the keeper keeps nothing on one).
    pub(crate) async fn keep_entitled_carried_on(
        &self,
        road: Road,
        hash: &Hash,
        identities: &[(Hash, Entity)],
        carried: &HashMap<Hash, Entity>,
        window: &entity_store::Retentions,
    ) -> Result<(), entity_store::StoreError> {
        let pipeline = self.pipeline_on(road);
        for (signer, identity) in identities {
            for candidate in entity_entity::signatures_by_signer(carried.values(), hash, signer) {
                let (kept, _effect) = entity_handler::keep_ahead_async(
                    candidate,
                    identity,
                    self.content_store.as_ref(),
                    pipeline.as_ref(),
                    window,
                    entity_store::EmitContext::default(),
                )
                .await;
                match kept {
                    Ok(_) => break,
                    // ⛔ A keep the store could not do is not a candidate
                    // that did not verify (step 4): the caller decides — a
                    // local create refuses, the keeper keeps nothing.
                    Err(entity_handler::KeepRefusal::Storage {
                        status, message, ..
                    }) => {
                        return Err(if status == entity_handler::STATUS_INSUFFICIENT_STORAGE {
                            entity_store::StoreError::Full(message)
                        } else {
                            entity_store::StoreError::Internal(message)
                        })
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(())
    }
}

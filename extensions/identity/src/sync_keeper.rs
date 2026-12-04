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

use std::collections::HashMap;

use entity_attestation::AttestationData;
use entity_entity::Entity;
use entity_hash::Hash;

use crate::handler::IdentityHandler;
use crate::kinds::{identity_lifecycle_kinds, KIND_IDENTITY_CERT};
use crate::validation::{identity_topology_for, IdentityCtx, Topology};

fn is_identity_kind(att: &AttestationData) -> bool {
    att.kind()
        .is_some_and(|k| k == KIND_IDENTITY_CERT || identity_lifecycle_kinds().contains(&k))
}

/// The signers whose signatures IDENTITY's verify counts for `att`, for a
/// statement that may arrive with its quorum in the same sync.
pub fn identity_entitled_signers_arriving(att: &AttestationData, ctx: &IdentityCtx) -> Vec<Hash> {
    match identity_topology_for(att, ctx) {
        Some(Topology::KofN { signers, .. }) | Some(Topology::Dual { signers }) => signers,
        Some(Topology::Single { expected_signer }) => vec![expected_signer],
        // No identity topology — a revocation, or a quorum's K-of-N whose
        // quorum is not bound yet: the party's own, by its kind (item 26).
        None => {
            let by_quorum =
                entity_quorum::helpers::entitled_signers_arriving(att, &ctx.quorum_ctx());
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

    fn before_bind(
        &self,
        _path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
    ) -> Option<entity_store::PreBindRelease> {
        let entity = self.content_store.get(&hash)?;
        if entity.entity_type != entity_types::TYPE_ATTESTATION {
            return None;
        }
        let att = AttestationData::from_entity(&entity).ok()?;
        let about_identity = || {
            self.attestation_index
                .get(&att.attested)
                .or_else(|| {
                    let e = self.content_store.get(&att.attested)?;
                    AttestationData::from_entity(&e).ok()
                })
                .is_some_and(|t| is_identity_kind(&t))
        };
        let relevant = is_identity_kind(&att)
            || (att.kind() == Some(entity_attestation::KIND_REVOCATION) && about_identity());
        if !relevant {
            return None;
        }
        let ictx = self.ctx(carried);
        let signers = identity_entitled_signers_arriving(&att, &ictx);
        let window = entity_store::Retentions::new();
        for signer in &signers {
            let Some(identity) = carried
                .get(signer)
                .cloned()
                .or_else(|| self.content_store.get(signer))
            else {
                continue;
            };
            for candidate in entity_entity::signatures_by_signer(carried.values(), &hash, signer) {
                let (kept, _effect) = entity_handler::keep_ahead(
                    candidate,
                    &identity,
                    self.content_store.as_ref(),
                    self.location_index.as_ref(),
                    &window,
                );
                if kept.is_ok() {
                    break;
                }
            }
        }
        Some(Box::new(move || drop(window)))
    }
}

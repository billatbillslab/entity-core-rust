//! `AttestationStore` impl per EXTENSION-IDENTITY v3.2 §10.1 / §12.3.
//!
//! Looks up live `identity-cert(function="agent")` attestations whose
//! `attested == peer_identity_hash`. Returns the issuing controller as
//! `public_identity` and the cert hash for audit.

use std::sync::Arc;

use entity_attestation::{
    find_attestations_targeting, is_attestation_live, verify_attestation_signature, AttestationCtx,
    AttestationIndex,
};
use entity_handler::{AttestationStatus, AttestationStore};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

use crate::kinds::KIND_IDENTITY_CERT;
use crate::validation::read_function;

/// Implementation of `AttestationStore` over the in-memory
/// `AttestationIndex` populated by the attestation primitive's handler
/// (and the SyncTreeHook for cross-peer arrivals).
pub struct IdentityAttestationStore {
    attestation_index: Arc<AttestationIndex>,
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
}

impl IdentityAttestationStore {
    pub fn new(
        attestation_index: Arc<AttestationIndex>,
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
    ) -> Self {
        Self {
            attestation_index,
            content_store,
            location_index,
        }
    }
}

impl IdentityAttestationStore {
    /// The lookup over `reads` — one statement for both forms.
    fn lookup_over(
        &self,
        reads: &dyn entity_attestation::StoreReads,
        peer_identity_hash: &Hash,
    ) -> AttestationStatus {
        let included = std::collections::HashMap::new();
        let ctx = AttestationCtx {
            index: &self.attestation_index,
            reads,
            location_index: &self.location_index,
            included: &included,
        };
        // Find live identity-cert(function=agent) with attested = peer.
        let candidates = find_attestations_targeting(
            peer_identity_hash,
            |a| a.kind() == Some(KIND_IDENTITY_CERT) && read_function(a) == Some("agent"),
            &ctx,
        );
        for (h, a) in candidates {
            // ⛔ A cert counts only when its signature does (companion DRAFT 8
            // §0: *"presence in a tree or index is neither"*). This answered
            // `Attested` on liveness alone. An agent cert is single-sig from
            // its issuing controller (`attesting`).
            if verify_attestation_signature(&h, &a, &ctx) && is_attestation_live(&h, &a, &ctx, None)
            {
                return AttestationStatus::Attested {
                    public_identity: a.attesting,
                    attestation_hash: h,
                };
            }
        }
        AttestationStatus::NotAttested
    }

    /// The lookup through reads that wait and fail
    /// (`entity_store::read_ahead`): ⛔ a read that failed is `Err`, never
    /// `NotAttested`. The form a caller that can wait uses.
    pub async fn lookup_awaited(
        &self,
        peer_identity_hash: &Hash,
    ) -> Result<AttestationStatus, entity_store::StoreError> {
        entity_store::read_ahead(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &std::collections::HashMap::new(),
            |ra| self.lookup_over(ra, peer_identity_hash),
        )
        .await
    }
}

/// `AttestationStore::lookup` is [`IdentityAttestationStore::lookup_awaited`]
/// (step 5 (d2) deleted the synchronous form, which read a failed read as
/// `NotAttested`).
impl AttestationStore for IdentityAttestationStore {
    fn lookup<'a>(
        &'a self,
        peer_identity_hash: &'a Hash,
    ) -> entity_store::PipelineFuture<'a, Result<AttestationStatus, entity_store::StoreError>> {
        Box::pin(self.lookup_awaited(peer_identity_hash))
    }
}

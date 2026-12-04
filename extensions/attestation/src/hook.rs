//! SyncTreeHook adapter that populates `AttestationIndex` for cross-peer
//! `system/attestation` arrivals (Phase 6 wiring per
//! MIGRATION-IDENTITY-V3.2.md).
//!
//! Local handler writes (via `AttestationHandler:create`/`:supersede`/
//! `:revoke`) populate the index directly. This hook covers the
//! complementary path: cross-peer sync delivers a `system/attestation`
//! entity at some path on the local tree → hook fires → index updates.
//!
//! Per spec §I1–I3 invariants, the index entry MUST appear before
//! subsequent `find_*` calls return. The hook fires synchronously in
//! Phase 1 of the cascade (before broadcast), satisfying this.

use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ContentStore, ExecutionContext, PipelineFuture, SyncTreeHook, TreeChangeEvent,
};
use entity_types::TYPE_ATTESTATION;

use crate::data::AttestationData;
use crate::index::AttestationIndex;

/// SyncTreeHook that maintains the attestation index in response to
/// `system/attestation` entity writes from any source.
pub struct AttestationIndexHook {
    index: Arc<AttestationIndex>,
    content_store: Arc<dyn ContentStore>,
    qualified_pattern: String,
}

impl AttestationIndexHook {
    pub fn new(
        index: Arc<AttestationIndex>,
        content_store: Arc<dyn ContentStore>,
        local_peer_id: String,
    ) -> Self {
        // Hook attribution path matches the substrate handler so
        // cascade-halt reports name it consistently.
        let qualified_pattern = format!("/{}/system/attestation", local_peer_id);
        Self {
            index,
            content_store,
            qualified_pattern,
        }
    }
}

impl AttestationIndexHook {
    /// The decision, for both forms: index `hash` when `entity` (its body) is
    /// an attestation. Only writes (create/modify) — deletions don't remove
    /// index entries (per I4 — revoked attestations stay indexed).
    fn admit(&self, hash: Hash, entity: &Entity) {
        if entity.entity_type != TYPE_ATTESTATION {
            return;
        }
        if let Ok(att) = AttestationData::from_entity(entity) {
            self.index.insert(hash, att);
        }
    }
}

/// ⛔ **A bound attestation this hook could not read is an ERRORED halt**
/// (`500 storage_error` / `507`), never *not an attestation*: left out of the
/// index silently, a revocation or supersede that arrived is invisible to
/// every reader, and its target looks live. The write answers `207` naming
/// this consumer; the binding stays.
fn unread_halt(e: &entity_store::StoreError, path: &str) -> CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    CascadeHalt {
        consumer_name: CONSUMER.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: format!("the entity bound at {path} could not be read to index it: {e}"),
        is_error: true,
    }
}

const CONSUMER: &str = "attestation/index-maintainer";

impl SyncTreeHook for AttestationIndexHook {
    // step 5 deletes: the synchronous form, for the synchronous write road
    // (a body that fails to read there is still skipped).
    #[allow(clippy::disallowed_methods)]
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        _ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let Some(new_hash) = event.new_hash else {
            return Ok(());
        };
        if let Some(entity) = self.content_store.get(&new_hash) {
            self.admit(new_hash, &entity);
        }
        Ok(())
    }

    /// The awaited form reads through `load`: a body this peer holds and
    /// cannot read halts the write, where the synchronous form skips it.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            let Some(new_hash) = event.new_hash else {
                return Ok(());
            };
            match self.content_store.load(&new_hash).await {
                Ok(Some(entity)) => self.admit(new_hash, &entity),
                Ok(None) => {}
                Err(e) => return Err(unread_halt(&e, &event.path)),
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        CONSUMER
    }

    fn handler_pattern(&self) -> &str {
        &self.qualified_pattern
    }
}

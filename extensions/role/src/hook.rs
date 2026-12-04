//! Reactive fleet sweep hook (EXTENSION-ROLE v1.6 §6.5 / IA8).
//!
//! When an exclusion entity arrives at
//! `[/{peer_id}/]system/role/{context}/excluded/{excluded_peer_hex}` via
//! tree sync (or any other write source), every peer holding role-
//! derived tokens for `(context, excluded_peer)` MUST sweep its local
//! `system/capability/grants/role-derived/{context}/{excluded_peer_hex}/...`
//! subtree.
//!
//! Without this bridge, `alice_phone` would keep issuing/holding
//! role-derived tokens for Bob even after `alice_desktop` excluded him,
//! defeating the fleet-wide intent of layer 1.
//!
//! The hook fires synchronously in Phase 1 of the cascade so layer-1
//! enforcement is observable on the same write that delivered the
//! exclusion.
//!
//! **SI-17 v1.6 compliance.** This implementation uses the
//! "idempotent-hook" pattern: the cascade re-runs on every relevant
//! write (handler-originated AND sync-originated), but the cascade is a
//! no-op if there are no tokens to sweep. Per the proposal, this
//! satisfies the SI-17 MUST without needing to inspect
//! `event.context.handler_pattern`.

use std::sync::Arc;

use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ContentStore, ExecutionContext, LocationIndex, PipelineFuture, SyncTreeHook,
    TreeChangeEvent, WritePipeline,
};
use entity_types::TYPE_ROLE_EXCLUSION;

use crate::helpers::Road;
use crate::paths::parse_exclusion_path;

/// Sweeps role-derived tokens whenever a `system/role/exclusion` entity
/// is bound on the tree.
///
/// Per RA-7 in `docs/SPEC-AMBIGUITIES-ROLE.md`, this implements the broad
/// reading: every token at the (context, excluded_peer) prefix is
/// removed, regardless of which peer issued it. Each peer in the fleet
/// runs the same hook on its local view; together they make exclusion
/// fleet-wide.
pub struct RoleExclusionSweepHook {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// What the awaited sweep writes through ([`Self::with_pipeline`]); ⚠
    /// until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` (on a peer the dispatcher's synchronous write).
    pipeline: Arc<dyn WritePipeline>,
    local_peer_id: String,
    /// This peer's identity hash — the `revoked_by` of every marker the sweep
    /// writes (rev 8 R-h: *"a marker this peer writes on its own decision …
    /// names this peer"*). A parameter, so a hook cannot be built that sweeps
    /// without being able to mark.
    identity_hash: Hash,
    qualified_pattern: String,
}

impl RoleExclusionSweepHook {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
        identity_hash: Hash,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/role", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            local_peer_id,
            identity_hash,
            qualified_pattern,
        }
    }
}

impl RoleExclusionSweepHook {
    /// ⭐ **The peer's write pipeline** (the same object as the index): the
    /// awaited sweep's markers and unbinds then wait, run each consumer's
    /// awaited form, and report a write that did not commit.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    /// The hook, once, for both forms (step 4, rule 2).
    async fn sweep_on(&self, road: Road, event: &TreeChangeEvent) -> Result<(), CascadeHalt> {
        // Only react to writes — removing the exclusion entity does NOT
        // restore tokens (§6.4). The only signal that fires the sweep is
        // a new/updated exclusion entity binding.
        let new_hash = match event.new_hash {
            Some(h) => h,
            None => return Ok(()),
        };
        // Decompose the path to recover (context, excluded_peer). We use
        // the path-parser rather than the entity's `peer_id` field so the
        // sweep target is the location-keyed peer, not whatever the
        // entity claims (defensive against ill-formed exclusions).
        let parsed = match parse_exclusion_path(&event.path) {
            Some(p) => p,
            None => return Ok(()),
        };
        // ⛔ **K-46: an exclusion this peer holds and cannot read is not *no
        // exclusion*** (arch `-17-f` §3; -K K8). This read was `get`, and on a
        // store that keeps a body over 64 KiB off the heap a large exclusion
        // read `None`, returned `Ok`, and revoked nothing — the hook reporting
        // success. The type is a header question; a header this store cannot
        // answer for a hash it just bound is a store failure, so a halt.
        match self.content_store.header(&new_hash) {
            Some(h) if h.entity_type == TYPE_ROLE_EXCLUSION => {}
            Some(_) => return Ok(()),
            None => {
                return Err(storage_halt(format!(
                    "the exclusion at {} is bound and its header could not be read",
                    event.path
                )))
            }
        }
        // ⛔ **N1: a MARKER per swept cap, then the unbind** — through the
        // handler's own sweep, so the two roads cannot drift again.
        crate::helpers::sweep_role_derived_tokens_on(
            road,
            self.content_store.as_ref(),
            &self.location_index,
            &self.pipeline,
            &self.local_peer_id,
            self.identity_hash,
            &parsed.context,
            &parsed.peer_id,
        )
        .await
        .map_err(|f| storage_halt(f.to_string()))?;
        Ok(())
    }
}

impl SyncTreeHook for RoleExclusionSweepHook {
    // step 5 deletes: the synchronous form, for the synchronous write road.
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        _ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        crate::helpers::on_the_sync_road(async { Ok(self.sweep_on(Road::Sync, event).await) })
            .map_err(|f| storage_halt(f.to_string()))?
    }

    /// ⛔ **The awaited form lists with `scan_all` and marks and unbinds
    /// through the awaited writes**: a token set it cannot list halts the
    /// write `500 storage_error`, where `list` answered *no tokens* and the
    /// hook reported `Ok`.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(self.sweep_on(Road::Awaited, event))
    }

    fn name(&self) -> &str {
        "role/exclusion-sweep"
    }

    fn handler_pattern(&self) -> &str {
        &self.qualified_pattern
    }
}

/// A store failure inside the sweep: an ERRORED halt, so the write that
/// fired it answers `207` naming this consumer (§2.7A), never `Ok`.
fn storage_halt(error_message: String) -> CascadeHalt {
    CascadeHalt {
        consumer_name: "role/exclusion-sweep".to_string(),
        error_code: entity_handler::STATUS_INTERNAL_ERROR,
        wire_code: "storage_error".to_string(),
        error_message,
        is_error: true,
    }
}

#[cfg(test)]
mod tests {
    // Rows plant and read fixtures through the index's synchronous primitives
    // (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::data::RoleExclusionData;
    use crate::paths::{path_role_exclusion, prefix_role_derived_peer};
    use entity_store::{ChangeType, ExecutionContext, MemoryContentStore, MemoryLocationIndex};

    fn fixture() -> (
        Arc<RoleExclusionSweepHook>,
        Arc<dyn ContentStore>,
        Arc<dyn LocationIndex>,
        String,
    ) {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let pid = "peer42".to_string();
        let hook = Arc::new(RoleExclusionSweepHook::new(
            cs.clone(),
            li.clone(),
            pid.clone(),
            Hash::compute("system/peer", b"this-peer"),
        ));
        (hook, cs, li, pid)
    }

    fn plant_role_derived_token(
        cs: &Arc<dyn ContentStore>,
        li: &Arc<dyn LocationIndex>,
        pid: &str,
        context: &str,
        peer_id: &str,
        token_segment: &str,
    ) -> Hash {
        // Token contents are irrelevant for the sweep — bind a sentinel.
        let stub = entity_entity::Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let h = cs.put(stub).unwrap();
        let path = format!(
            "/{}/{}{}",
            pid,
            prefix_role_derived_peer(context, peer_id),
            token_segment
        );
        li.set(&path, h);
        h
    }

    #[tokio::test]
    async fn hook_sweeps_on_exclusion_arrival() {
        let (hook, cs, li, pid) = fixture();

        plant_role_derived_token(&cs, &li, &pid, "group/team-alpha", "dave", "tok-a");
        plant_role_derived_token(&cs, &li, &pid, "group/team-alpha", "dave", "tok-b");
        // Sentinel token for an unrelated (context, peer) — must NOT be swept.
        plant_role_derived_token(&cs, &li, &pid, "group/team-alpha", "alice", "tok-keep");

        // Plant the exclusion entity (v1.6 SI-3: no peer_id body field).
        let exclusion = RoleExclusionData {
            excluded_by: Hash::zero(),
            excluded_at: 1,
            reason: None,
        };
        let entity = exclusion.to_entity().unwrap();
        let exclusion_hash = cs.put(entity).unwrap();
        let exclusion_path = format!(
            "/{}/{}",
            pid,
            path_role_exclusion("group/team-alpha", "dave")
        );

        let event = TreeChangeEvent {
            path: exclusion_path.clone(),
            hash: exclusion_hash,
            previous_hash: None,
            new_hash: Some(exclusion_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        hook.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // Dave's tokens are gone; alice's untouched.
        let dave_prefix = format!(
            "/{}/{}",
            pid,
            prefix_role_derived_peer("group/team-alpha", "dave")
        );
        assert!(
            li.list(&dave_prefix).is_empty(),
            "dave's tokens must be swept"
        );
        let alice_prefix = format!(
            "/{}/{}",
            pid,
            prefix_role_derived_peer("group/team-alpha", "alice")
        );
        assert_eq!(
            li.list(&alice_prefix).len(),
            1,
            "alice's tokens (different peer) must NOT be swept"
        );
    }

    /// ⛔ **RD-IA8 / N1: an exclusion that arrives by SYNC revokes — a marker
    /// per swept cap**, which is the only thing `is_revoked` reads (S-7).
    ///
    /// `hook_sweeps_on_exclusion_arrival` asserts the prefix is empty, which an
    /// unbind-only hook also satisfies; that is how N1 lived beside it. This
    /// row reads `revocation_marker_path` for each token captured BEFORE the
    /// sweep, and the marker's `revoked_by` is this peer.
    #[tokio::test]
    async fn a_sync_arrived_exclusion_writes_a_marker_for_every_swept_cap() {
        let (hook, cs, li, pid) = fixture();
        let a = plant_role_derived_token(&cs, &li, &pid, "ctx", "dave", "tok-a");
        // The planted stub is one shared entity, so the second token is distinct.
        let b_entity = entity_entity::Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("n"),
                entity_ecf::uinteger(2),
            )])),
        )
        .unwrap();
        let b = cs.put(b_entity).unwrap();
        li.set(
            &format!("/{}/{}tok-b", pid, prefix_role_derived_peer("ctx", "dave")),
            b,
        );
        assert_ne!(a, b, "fixture: distinct tokens");

        let exclusion = RoleExclusionData {
            excluded_by: Hash::zero(),
            excluded_at: 1,
            reason: None,
        };
        let exclusion_hash = cs.put(exclusion.to_entity().unwrap()).unwrap();
        let event = TreeChangeEvent {
            path: format!("/{}/{}", pid, path_role_exclusion("ctx", "dave")),
            hash: exclusion_hash,
            previous_hash: None,
            new_hash: Some(exclusion_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        hook.on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .unwrap();

        for (name, tok) in [("tok-a", a), ("tok-b", b)] {
            let marker = li
                .get(&entity_hash::revocation_marker_path(&pid, &tok))
                .unwrap_or_else(|| {
                    panic!(
                        "{name}: the sync-arrived exclusion unbound the cap and wrote NO marker \
                         — under S-7 that revokes nothing (N1)"
                    )
                });
            let m = cs.load(&marker).await.unwrap().unwrap();
            assert_eq!(m.entity_type, "system/capability/revocation");
        }
        assert!(
            li.list(&format!(
                "/{}/{}",
                pid,
                prefix_role_derived_peer("ctx", "dave")
            ))
            .is_empty(),
            "and the paths are unbound, as bookkeeping"
        );
    }

    /// ⛔ **K-46, the size road: an exclusion whose body a store keeps off the
    /// heap still sweeps, with a marker.** The hook read the body with `get`,
    /// which is `None` for a cold body, and returned `Ok` having revoked
    /// nothing. `ColdBodiesStore` answers `get` with `None` past 64 KiB, as the
    /// browser stores do.
    #[tokio::test]
    async fn a_large_exclusion_still_sweeps_and_marks() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let pid = "peer42".to_string();
        let hook = RoleExclusionSweepHook::new(
            cs.clone(),
            li.clone(),
            pid.clone(),
            Hash::compute("system/peer", b"this-peer"),
        );
        let tok = plant_role_derived_token(&cs, &li, &pid, "ctx", "dave", "tok");
        let exclusion = RoleExclusionData {
            excluded_by: Hash::zero(),
            excluded_at: 1,
            reason: Some("x".repeat(entity_store::LARGE_BODY_BYTES + 1)),
        };
        let exclusion_hash = cs.put(exclusion.to_entity().unwrap()).unwrap();
        cs.load(&exclusion_hash).await.unwrap().expect("held");
        assert_eq!(cold.loads(), 1, "fixture: the body is cold");
        let event = TreeChangeEvent {
            path: format!("/{}/{}", pid, path_role_exclusion("ctx", "dave")),
            hash: exclusion_hash,
            previous_hash: None,
            new_hash: Some(exclusion_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        hook.on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("a large exclusion is an exclusion");
        assert!(
            li.get(&entity_hash::revocation_marker_path(&pid, &tok))
                .is_some(),
            "the large exclusion revoked its peer's token"
        );
    }

    /// ⛔ **K-46, the error road: a marker the store refuses is a HALT, and the
    /// token stays bound.** The sweep ignored the refused marker and unbound
    /// anyway — an unbind that revokes nothing (S-7), reported as success.
    #[tokio::test]
    async fn a_refused_marker_halts_with_storage_error_and_leaves_the_token_bound() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let pid = "peer42".to_string();
        let hook = RoleExclusionSweepHook::new(
            cs.clone(),
            li.clone(),
            pid.clone(),
            Hash::compute("system/peer", b"this-peer"),
        );
        let tok = plant_role_derived_token(&cs, &li, &pid, "ctx", "dave", "tok");
        let exclusion = RoleExclusionData {
            excluded_by: Hash::zero(),
            excluded_at: 1,
            reason: None,
        };
        let exclusion_hash = cs.put(exclusion.to_entity().unwrap()).unwrap();
        cold.set_full(true);
        let event = TreeChangeEvent {
            path: format!("/{}/{}", pid, path_role_exclusion("ctx", "dave")),
            hash: exclusion_hash,
            previous_hash: None,
            new_hash: Some(exclusion_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let halt = hook
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect_err("a refused marker is not a sweep that succeeded");
        assert_eq!(
            (halt.error_code, halt.wire_code.as_str(), halt.is_error),
            (500, "storage_error", true)
        );
        assert_eq!(
            li.list(&format!(
                "/{}/{}",
                pid,
                prefix_role_derived_peer("ctx", "dave")
            ))
            .len(),
            1,
            "the token stays bound, where the next sweep finds it"
        );
        assert!(li
            .get(&entity_hash::revocation_marker_path(&pid, &tok))
            .is_none());
    }

    #[tokio::test]
    async fn hook_ignores_non_exclusion_entities() {
        let (hook, cs, li, pid) = fixture();
        plant_role_derived_token(&cs, &li, &pid, "ctx", "dave", "tok");
        // Bind some random non-exclusion entity at an exclusion-shaped
        // path — the entity-type check should skip it.
        let stub = entity_entity::Entity::new(
            "system/random",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let h = cs.put(stub).unwrap();
        let exclusion_path = format!("/{}/{}", pid, path_role_exclusion("ctx", "dave"));
        li.set(&exclusion_path, h);

        let event = TreeChangeEvent {
            path: exclusion_path,
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        hook.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("ctx", "dave"));
        assert_eq!(
            li.list(&prefix).len(),
            1,
            "non-exclusion-typed entity must not trigger the sweep"
        );
    }

    #[tokio::test]
    async fn hook_no_op_on_removal() {
        let (hook, cs, li, pid) = fixture();
        plant_role_derived_token(&cs, &li, &pid, "ctx", "dave", "tok");
        let event = TreeChangeEvent {
            path: format!("/{}/{}", pid, path_role_exclusion("ctx", "dave")),
            hash: Hash::zero(),
            previous_hash: Some(Hash::zero()),
            new_hash: None,
            change_type: ChangeType::Deleted,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        hook.on_tree_change_async(&event, &mut ctx).await.unwrap();
        let prefix = format!("/{}/{}", pid, prefix_role_derived_peer("ctx", "dave"));
        assert_eq!(li.list(&prefix).len(), 1);
    }
}

//! Startup-time L0 access for role definitions and assignments
//! (EXTENSION-ROLE v1.6 §4.5 / IA13). Renamed from "bootstrap" per
//! SI-28 — the prior name conflated this L0-time setup with the
//! first-contact policy of §4.7.
//!
//! Startup-time is the *only* write path that bypasses the role
//! handler's runtime dispatch. Per §4.5, startup-derived tokens have:
//! - `parent: null` (root cap convention, V7 §5.5)
//! - `granter: local_peer_identity_hash`
//!
//! RL2 does NOT apply at startup-time (no caller capability exists yet
//! — the peer-owner is acting via L0 direct-store). However, **R7 layer
//! 2 (block-new-derivation) still fires** — an excluded peer cannot
//! receive a startup-derived cap (§6.1 layer 2, IA13).
//!
//! IA13 conformance: these helpers are the only L0 derivation entry
//! point. Once the role handler is registered in the dispatch table,
//! callers MUST switch to `system/role:assign`. The helpers don't
//! enforce a runtime "already-registered" gate — that's an SDK-layer
//! invariant. The peer crate calls these helpers only from
//! `PeerBuilder::build()` before serving, which structurally satisfies
//! the rule.
//!
//! ⚠ **The L0 assignment helper is gone** (PLAN-2026-11-18-a step 5 (d1)):
//! `startup_role_assignment` read and wrote through the synchronous store and
//! had no caller in this workspace or `bindings/`. An assignment, at startup
//! or after, is `system/role:assign` (its root cap, its issuance record, its
//! layer-2 check and its `404` are that handler's rows in `tests.rs`).

use std::sync::Arc;

use entity_capability::GrantEntry;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

use crate::data::RoleData;
use crate::paths::path_role_definition;

/// Errors specific to the L0 startup-time path.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("role definition not found at {0}")]
    RoleNotFound(String),
    #[error("role definition decode failed: {0}")]
    RoleDecode(String),
    #[error("assignee is in the context's exclusion subtree")]
    AssigneeExcluded,
    #[error("encode failed: {0}")]
    Encode(String),
    #[error("storage failed: {0}")]
    Store(String),
}

/// L0 helper: install a role *definition* into the startup
/// administrative context. Equivalent to a tree:put of a `system/role`
/// entity.
///
/// `qualified_prefix` is `/{local_peer_id}/`. `context` and `role_name`
/// follow the usual conventions (R10 reserved-name rejection deferred
/// to caller).
// step 5: a synchronous `pub` L0 helper with no caller in this workspace (its
// only callers are this module's rows), so no awaited sibling is added until
// one needs it. ⚠ Its bind cannot report a write that did not commit.
#[allow(clippy::disallowed_methods)]
pub fn startup_role_definition(
    content_store: &Arc<dyn ContentStore>,
    location_index: &Arc<dyn LocationIndex>,
    qualified_prefix: &str,
    context: &str,
    role_name: &str,
    grants: Vec<GrantEntry>,
    metadata: Option<Vec<(ciborium::Value, ciborium::Value)>>,
) -> Result<Hash, StartupError> {
    let role_def = RoleData {
        name: role_name.to_string(),
        grants,
        metadata,
    };
    let entity = role_def
        .to_entity()
        .map_err(|e| StartupError::Encode(e.to_string()))?;
    let hash = content_store
        .put(entity)
        .map_err(|e| StartupError::Store(e.to_string()))?;
    let path = format!(
        "{}{}",
        qualified_prefix,
        path_role_definition(context, role_name)
    );
    location_index.set(&path, hash);
    Ok(hash)
}

#[cfg(test)]
mod tests {
    // Rows plant and read fixtures through the index's synchronous primitives
    // (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_capability::{IdScope, PathScope};
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn fixture() -> (Arc<dyn ContentStore>, Arc<dyn LocationIndex>, String) {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = entity_crypto::Keypair::from_seed([0x77; 32]);
        let prefix = format!("/{}/", kp.peer_id().as_str());
        (cs, li, prefix)
    }

    fn template_grant() -> GrantEntry {
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/{context}/*".into()]),
            operations: IdScope::new(vec!["get".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }
    }

    #[tokio::test]
    async fn startup_definition_persists_role_entity() {
        let (cs, li, prefix) = fixture();
        let hash = startup_role_definition(
            &cs,
            &li,
            &prefix,
            "admin",
            "operator",
            vec![template_grant()],
            None,
        )
        .unwrap();
        let path = format!("{}{}", prefix, path_role_definition("admin", "operator"));
        assert_eq!(li.get(&path), Some(hash));
        let entity = cs.load(&hash).await.unwrap().unwrap();
        let role = RoleData::from_entity(&entity).unwrap();
        assert_eq!(role.name, "operator");
    }
}

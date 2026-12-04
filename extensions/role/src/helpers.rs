//! Shared helpers for the role extension (EXTENSION-ROLE v1.5 §6.2, §5.2).
//!
//! - `is_excluded` — single tree-get used by the runtime assign path
//!   (§4.3 step 4b) and the bootstrap L0 path (§4.5). Per §1.5 RI3 this
//!   helper MUST return a defined answer regardless of bootstrap ordering;
//!   a missing exclusion entity returns `false`.
//! - `resolve_grant_templates` — substitutes `{context}` and `{peer_id}`
//!   into all path-shaped fields of a grant entry per §5.2.

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationEntry, LocationIndex, StoreError, WritePipeline};

use crate::paths::{path_role_exclusion, prefix_role_derived_peer, resolve_template_str};

/// `is_excluded(context, peer_id)` per §6.2. A single tree lookup; returns
/// `true` iff an exclusion entity is bound at
/// `[/{local_peer}/]system/role/{context}/excluded/{peer_id}`.
///
/// Caller passes the qualified path prefix (`/{local_peer_id}/`); supplying
/// an empty prefix yields a bare-path lookup (unit-test convenience).
// step 5: the synchronous form, for the sync walk callbacks
// (`policy.rs`, under `GrantResolver`) and the synchronous startup pass.
// ⚠ On a medium whose synchronous read answers *unbound* on a failure, an
// exclusion reads as absent there: layer 2 then admits an excluded peer.
// The handler reads through [`is_excluded_async`].
#[allow(clippy::disallowed_methods)]
pub fn is_excluded(
    location_index: &Arc<dyn LocationIndex>,
    qualified_prefix: &str,
    context: &str,
    peer_id: &str,
) -> bool {
    location_index
        .get(&exclusion_path(qualified_prefix, context, peer_id))
        .is_some()
}

/// [`is_excluded`] through the read that waits and fails. ⛔ **`Err` is not
/// *not excluded***: layer 2 refuses what it cannot establish (§6.7.6).
pub async fn is_excluded_async(
    location_index: &dyn LocationIndex,
    qualified_prefix: &str,
    context: &str,
    peer_id: &str,
) -> Result<bool, StoreError> {
    location_index
        .probe(&exclusion_path(qualified_prefix, context, peer_id))
        .await
}

fn exclusion_path(qualified_prefix: &str, context: &str, peer_id: &str) -> String {
    format!(
        "{}{}",
        qualified_prefix,
        path_role_exclusion(context, peer_id)
    )
}

/// Which write road a sweep runs on (PLAN-2026-11-18-a step 4, rule 2): the
/// sweep is written once, and the road decides only how the token set is
/// listed and which pipeline the marker and the unbind go through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Road {
    /// Inside a synchronous write (step 5 deletes it): `list`, and the
    /// synchronous writes through `Unhooked` over the index.
    Sync,
    /// A handler, or an awaited write's consumer: `scan_all`, `load`, and
    /// the pipeline's awaited writes.
    Awaited,
}

/// Complete a [`Road::Sync`] future: every read and write on that road is
/// synchronous, so it is ready at its first poll; one that is not is a store
/// error, never blocked on.
pub(crate) fn on_the_sync_road<T>(
    f: impl std::future::Future<Output = Result<T, SweepFailure>>,
) -> Result<T, SweepFailure> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => Err(SweepFailure {
            token: None,
            error: StoreError::Internal(
                "role: a read on the synchronous write road would wait; it was not made".into(),
            ),
        }),
    }
}

/// Why a sweep stopped: the store could not list the tokens (`token: None`),
/// or `token`'s marker or unbind did not land. ⛔ **Nothing past it was
/// unbound without its marker**: an unbind alone revokes nothing (S-7).
#[derive(Debug)]
pub(crate) struct SweepFailure {
    pub(crate) token: Option<Hash>,
    pub(crate) error: StoreError,
}

impl std::fmt::Display for SweepFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.token {
            Some(t) => write!(
                f,
                "the revocation marker for {t} did not land; it stays bound and live: {}",
                self.error
            ),
            None => write!(
                f,
                "the role-derived tokens could not be listed: {}",
                self.error
            ),
        }
    }
}

/// The pipeline a write on `road` goes through.
pub(crate) fn pipeline_on(
    road: Road,
    location_index: &Arc<dyn LocationIndex>,
    pipeline: &Arc<dyn WritePipeline>,
) -> Arc<dyn WritePipeline> {
    match road {
        Road::Awaited => pipeline.clone(),
        Road::Sync => Arc::new(entity_store::Unhooked::new(location_index.clone())),
    }
}

/// ⛔ **Layer 1's sweep — the ONE statement of it** (§6.5, S-7): every
/// role-derived token at `role-derived/{context}/{peer_id}/` gets a revocation
/// **marker** naming this peer (rev 8 R-h), then its path is unbound as
/// bookkeeping. Returns the swept token hashes, or **the failure: the store
/// could not list them, or the first token whose marker did not land**, still
/// bound.
///
/// ⛔ **K-46: a store failure is never an answer of absence** (-K K8;
/// arch `-17-f` §3). An entry whose header cannot be read is swept as a token —
/// a marker over a hash that is not one is harmless, a missing one over a
/// token is a live revoked cap — and a marker that did not land leaves its
/// binding where it is, since an unbind alone revokes nothing (S-7). ⛔ **And
/// on the awaited road a listing that fails is an `Err`**, where `list`
/// answered *no tokens* and the sweep reported done (step 4).
///
/// Both roads in call this: the handler's `exclude` and the
/// `RoleExclusionSweepHook` an exclusion arriving by sync fires. The hook used
/// to keep its own copy that only unbound — **N1**, a sync-arrived exclusion
/// that revoked nothing, since markers are the sole revocation authority —
/// while every handler row stayed green (go `-11-d` §1, arch `-11-d` §1).
#[allow(clippy::too_many_arguments)] // the sweep's inputs, and its road
pub(crate) async fn sweep_role_derived_tokens_on(
    road: Road,
    content_store: &dyn ContentStore,
    location_index: &Arc<dyn LocationIndex>,
    pipeline: &Arc<dyn WritePipeline>,
    local_peer_id: &str,
    identity_hash: Hash,
    context: &str,
    peer_id: &str,
) -> Result<Vec<Hash>, SweepFailure> {
    let prefix = format!(
        "/{}/{}",
        local_peer_id,
        prefix_role_derived_peer(context, peer_id)
    );
    let entries = match road {
        Road::Awaited => entity_store::scan_all(location_index.as_ref(), &prefix)
            .await
            .map_err(|error| SweepFailure { token: None, error })?,
        Road::Sync => sync_listing(location_index.as_ref(), &prefix),
    };
    let pipeline = pipeline_on(road, location_index, pipeline);
    let mut revoked = Vec::new();
    for entry in entries {
        // Each swept cap's signature stays bound: *"a signature is not
        // authority (markers are), and an orphaned signature is harmless"*.
        // `header`, not `get`: a body a store keeps off the heap reads `None`
        // from `get`, and that `None` read as *"not a token"* swept nothing.
        let is_cap = content_store
            .header(&entry.hash)
            .is_none_or(|h| h.entity_type == "system/capability/token");
        let failed = |error| SweepFailure {
            token: Some(entry.hash),
            error,
        };
        if is_cap {
            write_marker_on(
                road,
                content_store,
                pipeline.as_ref(),
                local_peer_id,
                identity_hash,
                entry.hash,
            )
            .await
            .map_err(failed)?;
        }
        let (removed, cascade) = pipeline
            .remove_async(&entry.path, entity_store::EmitContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, &entry.path).map_err(failed)?;
        if removed.is_some() && is_cap {
            revoked.push(entry.hash);
        }
    }
    Ok(revoked)
}

// step 5 deletes: the synchronous road's listing.
#[allow(clippy::disallowed_methods)]
fn sync_listing(location_index: &dyn LocationIndex, prefix: &str) -> Vec<LocationEntry> {
    location_index.list(prefix)
}

/// Write `token`'s revocation marker, `revoked_by` this peer (or the caller),
/// expiring with the token's chain. Idempotent
/// (`entity_handler::write_revocation_marker_async`). ⛔ **`Err`: the store
/// refused it, and nothing is revoked.** ⚠ A chain link that cannot be read
/// gives no `expires_at` — a PERMANENT marker, the direction
/// `write_revocation_marker` documents as safe.
// step 5: calls a synchronous form (K-63).
#[allow(clippy::disallowed_methods)]
pub(crate) async fn write_marker_on(
    road: Road,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    local_peer_id: &str,
    revoked_by: Hash,
    token: Hash,
) -> Result<(), StoreError> {
    let expires_at = match road {
        Road::Awaited => entity_handler::load_earliest_chain_expiry(&token, content_store)
            .await
            .unwrap_or(None),
        Road::Sync => entity_handler::earliest_chain_expiry(&token, content_store),
    };
    entity_handler::write_revocation_marker_async(
        local_peer_id,
        &token,
        revoked_by,
        expires_at,
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        content_store,
        pipeline,
    )
    .await
}

/// Resolve `{context}` and `{peer_id}` template variables in every path
/// string of a grant entry per §5.2. Pure textual substitution — no path
/// canonicalization or validation.
pub fn resolve_grant_templates(grant: &GrantEntry, context: &str, peer_id: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: resolve_path_scope(&grant.handlers, context, peer_id),
        resources: resolve_path_scope(&grant.resources, context, peer_id),
        operations: resolve_id_scope(&grant.operations, context, peer_id),
        peers: grant
            .peers
            .as_ref()
            .map(|p| resolve_id_scope(p, context, peer_id)),
        constraints: grant.constraints.clone(),
        allowances: grant.allowances.clone(),
    }
}

fn resolve_path_scope(scope: &PathScope, context: &str, peer_id: &str) -> PathScope {
    PathScope::with_exclude(
        scope
            .include
            .iter()
            .map(|s| resolve_template_str(s, context, peer_id))
            .collect(),
        scope
            .exclude
            .iter()
            .map(|s| resolve_template_str(s, context, peer_id))
            .collect(),
    )
}

fn resolve_id_scope(scope: &IdScope, context: &str, peer_id: &str) -> IdScope {
    IdScope::with_exclude(
        scope
            .include
            .iter()
            .map(|s| resolve_template_str(s, context, peer_id))
            .collect(),
        scope
            .exclude
            .iter()
            .map(|s| resolve_template_str(s, context, peer_id))
            .collect(),
    )
}

/// ⛔ **A ROLE ASSIGNMENT IS CONFIGURATION KEYED BY A PARTY (core rev 9 S-9)
/// `[MUST]`.**
///
/// > *"Configuration — this peer's own configuration names the key: a policy
/// > entry, a deny entry, a held group, or **any entry an extension keys by a
/// > party, such as a role assignment**. The revocation is bound in the
/// > grow-only subtree and is permanent."*
///
/// ⚠ **Without this, a role-holding key's revocation goes to S-9's evictable
/// cache, and an eviction HANDS THE ROLE BACK.** `entity-core-go` hit exactly
/// this building rev 9 (its trap T-4) and warned every seat: *"S-9's
/// configuration tier is wider than policy and deny."* Registered into
/// `core/peer`'s party-config registry at role wiring, because the crate DAG
/// forbids `core/peer` → `extensions/role`.
///
/// One prefix listing per context is not available here — the context is part
/// of the path — so this lists `system/role/` once and parses each assignment
/// path it finds. A peer with many contexts should keep a reverse index; the
/// listing is the shape available at this layer, as S-9's grants scan is.
// step 5 deletes: a synchronous `pub` predicate with no caller left in this
// crate (S-9's registry, its caller, was withdrawn by rev 12).
#[allow(clippy::disallowed_methods)]
pub fn role_assignment_names_party(
    location_index: &dyn entity_store::LocationIndex,
    peer: &entity_hash::Hash,
) -> bool {
    if peer.is_zero() {
        return false;
    }
    let hex = crate::paths::peer_segment_from_hash(peer);
    location_index
        .list(crate::paths::ROLE_PREFIX)
        .into_iter()
        .any(|entry| {
            crate::paths::parse_assignment_path(&entry.path)
                .is_some_and(|parsed| parsed.peer_id == hex)
        })
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_hash::Hash;
    use entity_store::MemoryLocationIndex;

    #[test]
    fn is_excluded_reads_qualified_path() {
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let dummy = Hash::compute("system/role/exclusion", b"dummy");
        let prefix = "/peer42/";
        assert!(!is_excluded(&li, prefix, "admin", "alice"));
        li.set("/peer42/system/role/admin/excluded/alice", dummy);
        assert!(is_excluded(&li, prefix, "admin", "alice"));
        assert!(!is_excluded(&li, prefix, "admin", "bob"));
        assert!(!is_excluded(&li, prefix, "other", "alice"));
    }

    #[test]
    fn template_resolution_substitutes_path_scopes() {
        let grant = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/{context}/*".into(), "by/{peer_id}/*".into()]),
            operations: IdScope::new(vec!["get".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let resolved = resolve_grant_templates(&grant, "group/team-alpha", "peerXYZ");
        assert_eq!(resolved.resources.include[0], "shared/group/team-alpha/*");
        assert_eq!(resolved.resources.include[1], "by/peerXYZ/*");
    }

    #[test]
    fn template_resolution_substitutes_id_scopes() {
        let grant = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec![]),
            operations: IdScope::new(vec!["op-{context}".into()]),
            peers: Some(IdScope::new(vec!["{peer_id}".into()])),
            constraints: None,
            allowances: None,
        };
        let resolved = resolve_grant_templates(&grant, "ctx", "peerXYZ");
        assert_eq!(resolved.operations.include[0], "op-ctx");
        assert_eq!(resolved.peers.as_ref().unwrap().include[0], "peerXYZ");
    }
}

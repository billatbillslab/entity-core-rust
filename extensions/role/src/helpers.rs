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
use entity_store::{ContentStore, LocationIndex};

use crate::paths::{path_role_exclusion, prefix_role_derived_peer, resolve_template_str};

/// `is_excluded(context, peer_id)` per §6.2. A single tree lookup; returns
/// `true` iff an exclusion entity is bound at
/// `[/{local_peer}/]system/role/{context}/excluded/{peer_id}`.
///
/// Caller passes the qualified path prefix (`/{local_peer_id}/`); supplying
/// an empty prefix yields a bare-path lookup (unit-test convenience).
pub fn is_excluded(
    location_index: &Arc<dyn LocationIndex>,
    qualified_prefix: &str,
    context: &str,
    peer_id: &str,
) -> bool {
    let path = format!(
        "{}{}",
        qualified_prefix,
        path_role_exclusion(context, peer_id)
    );
    location_index.get(&path).is_some()
}

/// ⛔ **Layer 1's sweep — the ONE statement of it** (§6.5, S-7): every
/// role-derived token at `role-derived/{context}/{peer_id}/` gets a revocation
/// **marker** naming this peer (rev 8 R-h), then its path is unbound as
/// bookkeeping. Returns the swept token hashes, or **`Err(token)`: the first
/// token whose marker did not land**, still bound.
///
/// ⛔ **K-46: a store failure is never an answer of absence** (-K K8;
/// arch `-17-f` §3). An entry whose header cannot be read is swept as a token —
/// a marker over a hash that is not one is harmless, a missing one over a
/// token is a live revoked cap — and a marker that did not land leaves its
/// binding where it is, since an unbind alone revokes nothing (S-7).
///
/// Both roads in call this: the handler's `exclude` and the
/// `RoleExclusionSweepHook` an exclusion arriving by sync fires. The hook used
/// to keep its own copy that only unbound — **N1**, a sync-arrived exclusion
/// that revoked nothing, since markers are the sole revocation authority —
/// while every handler row stayed green (go `-11-d` §1, arch `-11-d` §1).
pub(crate) fn sweep_role_derived_tokens(
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
    identity_hash: Hash,
    context: &str,
    peer_id: &str,
) -> Result<Vec<Hash>, Hash> {
    let prefix = format!(
        "/{}/{}",
        local_peer_id,
        prefix_role_derived_peer(context, peer_id)
    );
    let mut revoked = Vec::new();
    for entry in location_index.list(&prefix) {
        // Each swept cap's signature stays bound: *"a signature is not
        // authority (markers are), and an orphaned signature is harmless"*.
        // `header`, not `get`: a body a store keeps off the heap reads `None`
        // from `get`, and that `None` read as *"not a token"* swept nothing.
        let is_cap = content_store
            .header(&entry.hash)
            .is_none_or(|h| h.entity_type == "system/capability/token");
        if is_cap
            && !write_marker(
                content_store,
                location_index,
                local_peer_id,
                identity_hash,
                entry.hash,
            )
        {
            return Err(entry.hash);
        }
        if location_index.remove(&entry.path).is_some() && is_cap {
            revoked.push(entry.hash);
        }
    }
    Ok(revoked)
}

/// Write `token`'s revocation marker, `revoked_by` this peer, expiring with the
/// token's chain. Idempotent (`entity_handler::write_revocation_marker`).
/// `false`: the store refused it, and nothing is revoked.
#[must_use]
pub(crate) fn write_marker(
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
    revoked_by: Hash,
    token: Hash,
) -> bool {
    let expires_at = entity_handler::earliest_chain_expiry(&token, content_store);
    entity_handler::write_revocation_marker(
        local_peer_id,
        &token,
        revoked_by,
        expires_at,
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        content_store,
        location_index,
    )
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

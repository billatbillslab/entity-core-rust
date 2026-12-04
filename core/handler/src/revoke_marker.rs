//! ⛔ **Every operation that revokes writes a MARKER `[MUST]`** (S-7,
//! post-`0.8.3.25`).
//!
//! > *"Markers are the sole revocation authority. A capability's storage path
//! > is an index: a missing or rebound path is not evidence either way. Every
//! > operation that revokes — `revoke`, `EXTENSION-ROLE`'s unassign and
//! > exclude, `EXTENSION-IDENTITY`'s cascade — writes a marker."*
//!
//! ⛔ **This module exists because deleting the path check first turns four
//! revocation paths into silent no-ops.** `entity-core-go` found it building
//! S-7 and warned every seat in the same sentence (`-06-g` §2.1):
//!
//! > *"Write markers before you go markers-only (S-7). At go, role unassign,
//! > exclude and re-derive, and the identity cascade revoked **only by
//! > unbinding a path**. Deleting the path check first would have turned them
//! > into silent no-ops, and no existing test noticed until go added
//! > `TestRoleSweepWritesMarker_*`. **Grep your role and identity revocation
//! > paths for an unbind with no marker write.**"*
//!
//! The grep was run here and the answer was the same: neither
//! `extensions/role` nor `extensions/identity` mentioned
//! `system/capability/revocations/` anywhere. Both revoked by unbinding the
//! cap path and its signature — which the *old* `is_revoked` honoured, through
//! the path-binding rule S-7 deletes. **So landing S-7's walk without this
//! module would have made role unassign, role exclude, role re-derive and the
//! identity controller cascade accept their requests and revoke nothing**, with
//! every existing test still green.
//!
//! ⚠ **Re-derive writes `T_old`'s marker, and that one is easy to miss**: the
//! old token may be **wider** than the new one, so replacing a binding without
//! marking the predecessor leaves the wider authority live.

use entity_ecf::{text, to_ecf, uinteger, Value};
use entity_entity::Entity;
use entity_hash::{revocation_marker_path, Hash};
use entity_store::{ContentStore, EmitContext, LocationIndex, StoreError, WritePipeline};

/// `system/capability/revocation`.
pub const TYPE_REVOCATION: &str = "system/capability/revocation";

/// Write a revocation marker for `token`, idempotently.
///
/// Returns `true` when a marker is in place afterwards (whether this call
/// wrote it or found it). `false` only on a store failure.
///
/// - `revoked_by` is the revoking caller's `system/peer` hash (§3.6, S-7:
///   *"the marker records who revoked"*), and it is **REQUIRED** (rev 8 R-h).
///   ⛔ **A peer-internal sweep with no caller names THIS PEER**, which is what
///   rev 8 ruled: *"a marker this peer writes on its own decision, such as
///   `EXTENSION-ROLE`'s unassign or `EXTENSION-IDENTITY`'s cascade, names this
///   peer."* So `local_identity` is a parameter now rather than this function
///   taking an `Option` it could silently omit — the type is the enforcement
///   point, as `hello.timestamp` taught.
/// - `expires_at` is the **earliest** `expires_at` on the target's chain
///   (*"because the chain dies when its first link does"*). `None` makes the
///   marker permanent, which is the safe direction: a marker that expires too
///   early resurrects a revoked capability.
///
/// ⭐ **Idempotent, and that is a requirement.** S-7's grow-only reservation
/// refuses an overwrite, so a second revocation of the same token through a
/// path that re-wrote the marker would be refused `403 permission_denied` —
/// about a token that is, in fact, revoked. A sweep that runs twice (an
/// exclude after an unassign) hits exactly that.
// step 5 deletes: a synchronous helper kept for other crates' synchronous callers; the awaited sibling is `write_revocation_marker_async`.
#[allow(clippy::disallowed_methods)]
pub fn write_revocation_marker(
    local_peer_id: &str,
    token: &Hash,
    revoked_by: Hash,
    expires_at: Option<u64>,
    revoked_at_ms: u64,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> bool {
    let path = revocation_marker_path(local_peer_id, token);
    if location_index.get(&path).is_some() {
        return true;
    }
    let Some(entity) = revocation_marker(token, revoked_by, expires_at, revoked_at_ms) else {
        return false;
    };
    let Ok(hash) = content_store.put(entity) else {
        return false;
    };
    location_index.set(&path, hash);
    true
}

/// [`write_revocation_marker`] through the awaited write (PLAN-2026-11-18-a
/// step 4). Idempotent as it is. **`Err` is a marker that may not be written**:
/// the existing one could not be read, the store refused the entity, or the
/// pipeline refused the bind — and a revocation that wrote no marker revoked
/// nothing (S-7), so the caller reports it, never treats it as done.
pub async fn write_revocation_marker_async(
    local_peer_id: &str,
    token: &Hash,
    revoked_by: Hash,
    expires_at: Option<u64>,
    revoked_at_ms: u64,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    let path = revocation_marker_path(local_peer_id, token);
    if pipeline.lookup(&path).await?.is_some() {
        return Ok(());
    }
    let entity =
        revocation_marker(token, revoked_by, expires_at, revoked_at_ms).ok_or_else(|| {
            StoreError::Internal(format!("revocation marker for {token}: not encodable"))
        })?;
    let hash = content_store.put(entity)?;
    let cascade = pipeline
        .set_async(&path, hash, EmitContext::default())
        .await;
    crate::refused_as_store_error(&cascade, &path)
}

/// The marker entity: one statement of its fields for both writes.
fn revocation_marker(
    token: &Hash,
    revoked_by: Hash,
    expires_at: Option<u64>,
    revoked_at_ms: u64,
) -> Option<Entity> {
    let mut fields = vec![
        (text("token"), Value::Bytes(token.to_bytes().to_vec())),
        (text("revoked_at"), uinteger(revoked_at_ms)),
    ];
    fields.push((
        text("revoked_by"),
        Value::Bytes(revoked_by.to_bytes().to_vec()),
    ));
    if let Some(exp) = expires_at {
        fields.push((text("expires_at"), uinteger(exp)));
    }
    Entity::new(TYPE_REVOCATION, to_ecf(&Value::Map(fields))).ok()
}

/// The earliest `expires_at` on `token`'s chain, resolving from the store.
///
/// A link that does not resolve contributes nothing and the result is `None` —
/// a **permanent** marker, which is the safe direction.
// step 5 deletes: kept for `extensions/identity` (`link_cascade`) and
// `extensions/role`, whose callers are theirs; [`load_earliest_chain_expiry`]
// is the waiting form.
#[allow(clippy::disallowed_methods)]
pub fn earliest_chain_expiry(token: &Hash, content_store: &dyn ContentStore) -> Option<u64> {
    let mut earliest: Option<u64> = None;
    let mut current = *token;
    for _ in 0..64 {
        let entity = content_store.get(&current)?;
        match chain_step(&entity, &mut earliest) {
            ChainStep::Done(out) => return out,
            ChainStep::Next(p) => current = p,
        }
    }
    // A cycle. Permanent marker.
    None
}

/// [`earliest_chain_expiry`] through reads that may wait and fail: the same
/// answer, and ⛔ **`Err` when a link is held and cannot be READ**. Read as
/// *does not resolve*, an unreadable link answers `None` — which for a marker
/// is permanent (the safe direction) but for a caller BOUNDING a lifetime by
/// it (CONTINUATION §3.6a's dispatch window) is *no bound at all*, the
/// opposite of safe. The caller refuses.
pub async fn load_earliest_chain_expiry(
    token: &Hash,
    content_store: &dyn ContentStore,
) -> Result<Option<u64>, entity_store::StoreError> {
    let mut earliest: Option<u64> = None;
    let mut current = *token;
    for _ in 0..64 {
        let Some(entity) = content_store.load(&current).await? else {
            return Ok(None);
        };
        match chain_step(&entity, &mut earliest) {
            ChainStep::Done(out) => return Ok(out),
            ChainStep::Next(p) => current = p,
        }
    }
    // A cycle. Permanent marker.
    Ok(None)
}

enum ChainStep {
    Done(Option<u64>),
    Next(Hash),
}

/// One link of the expiry walk: fold its `expires_at`, then the next link or
/// the answer. An undecodable link ends the walk at `None` (permanent).
fn chain_step(entity: &Entity, earliest: &mut Option<u64>) -> ChainStep {
    let Ok(decoded) = entity_capability::CapabilityToken::from_entity(entity) else {
        return ChainStep::Done(None);
    };
    if let Some(exp) = decoded.expires_at {
        *earliest = Some(earliest.map_or(exp, |e: u64| e.min(exp)));
    }
    match decoded.parent {
        None => ChainStep::Done(*earliest),
        Some(p) => ChainStep::Next(p),
    }
}

#[cfg(test)]
mod tests {
    // The rows read the marker's binding with the index's synchronous `get`,
    // a storage primitive step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::{MemoryContentStore, MemoryLocationIndex, Unhooked};
    use std::sync::Arc;

    /// The awaited write's pipeline: the bare index, no consumer.
    fn pipeline() -> Unhooked {
        Unhooked::new(Arc::new(MemoryLocationIndex::new()))
    }

    const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// Stands in for the local peer's own `system/peer` hash — what a sweep
    /// with no caller names in `revoked_by` (rev 8 R-h).
    fn this_peer() -> Hash {
        Hash::compute("system/peer", b"local")
    }

    #[tokio::test]
    async fn a_marker_is_written_and_a_second_call_is_a_no_op() {
        let cs = MemoryContentStore::new();
        let li = pipeline();
        let token = Hash::compute("t", b"tok");

        write_revocation_marker_async(PEER, &token, this_peer(), None, 1_000, &cs, &li)
            .await
            .expect("the marker is written");
        let bound = li
            .get(&revocation_marker_path(PEER, &token))
            .expect("the marker is bound");

        // A second sweep — an exclude after an unassign — must not try to
        // overwrite it, because the grow-only reservation would refuse that.
        write_revocation_marker_async(PEER, &token, this_peer(), None, 2_000, &cs, &li)
            .await
            .expect("the marker is written");
        assert_eq!(
            li.get(&revocation_marker_path(PEER, &token)),
            Some(bound),
            "idempotent: *the marker is never overwritten* (S-7)"
        );
    }

    #[tokio::test]
    async fn the_marker_records_who_revoked_and_the_chains_earliest_expiry() {
        let cs = MemoryContentStore::new();
        let li = pipeline();
        let token = Hash::compute("t", b"tok");
        let by = Hash::compute("system/peer", b"operator");

        write_revocation_marker_async(PEER, &token, by, Some(42), 1_000, &cs, &li)
            .await
            .expect("the marker is written");
        let hash = li.get(&revocation_marker_path(PEER, &token)).unwrap();
        let entity = cs.load(&hash).await.unwrap().unwrap();
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let map = value.as_map().unwrap();
        let field = |k: &str| map.iter().find(|(key, _)| key.as_text() == Some(k));
        assert_eq!(
            field("revoked_by")
                .and_then(|(_, v)| v.as_bytes())
                .map(|b| b.as_slice()),
            Some(by.to_bytes().as_slice()),
            "rev 8 R-h: `revoked_by` is REQUIRED and names the revoker — for a sweep \
             with no caller, this peer"
        );
        assert!(field("expires_at").is_some(), "§3.6: `expires_at`");
        assert!(field("revoked_at").is_some());
    }

    /// A marker for a capability with no `expires_at` is **permanent** — the
    /// absent field is the signal, not a zero.
    #[tokio::test]
    async fn an_absent_expiry_leaves_the_marker_permanent() {
        let cs = MemoryContentStore::new();
        let li = pipeline();
        let token = Hash::compute("t", b"tok");
        write_revocation_marker_async(PEER, &token, this_peer(), None, 1_000, &cs, &li)
            .await
            .expect("the marker is written");
        let hash = li.get(&revocation_marker_path(PEER, &token)).unwrap();
        let entity = cs.load(&hash).await.unwrap().unwrap();
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        assert!(
            !value
                .as_map()
                .unwrap()
                .iter()
                .any(|(k, _)| k.as_text() == Some("expires_at")),
            "absent, not zero: *a marker for a capability without `expires_at` is \
             permanent*"
        );
    }
}

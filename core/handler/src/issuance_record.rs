//! ⛔ **A ROOT THIS PEER SIGNED IS HONORED ONLY WHILE ITS ISSUANCE RECORD IS
//! HELD** (-K, post-`0.8.3.33` DRAFT 1, §5.1 / §5.5).
//!
//! > *"Every root whose granter is the local peer, or whose multi-granter
//! > includes the local peer as a signer that signed, and which the peer would
//! > honor if presented to it, is recorded by binding
//! > `system/capability/issued/{hex(h)}` to its content hash `h`. The operation
//! > that signs the root writes the record **before the root leaves the peer**.
//! > If the write fails, the operation fails (`500 storage_error`, `507
//! > storage_full`) and delivers nothing."*
//!
//! Why: a peer that keeps its key and loses its tree re-admitted every bearer
//! root it ever issued, revoked ones included, because root trust consulted
//! nothing stored. The record makes what a marker protects **positive**, so
//! losing state only narrows (P-12).
//!
//! - **By subject, never by list.** Every mint site of a presentable root calls
//!   [`record_issuance`]; children (`parent: Some`) are not recorded — their
//!   chain's root is. A handler's own grant is never presented at this seat and
//!   is checked by its own presence rule.
//! - **A record is not authority.** Root trust needs the record AND a verifying
//!   signature and chain (`verify_capability_chain_structure`).
//! - **A record cannot un-revoke.** Markers are untouched by any of this.
//! - ⚠ **Keep record paths out of anything `revoke` or ROLE's unassign cleans
//!   up** (go's R3): the record check runs in the chain step, BEFORE
//!   revocation, so unbinding it turns a revoked root's `capability_revoked`
//!   into `capability_denied`.

use entity_entity::Entity;
use entity_hash::{issuance_record_path, Hash};
use entity_store::{
    CascadeResult, ContentStore, EmitContext, LocationIndex, StoreError, WritePipeline,
};

/// Write `root`'s issuance record: the token held in the content store and
/// `/{local_peer_id}/system/capability/issued/{hex(h)}` bound to it.
///
/// **Call it before the root leaves the peer**, and treat `Err` as the mint
/// failing: deliver nothing, answer `500 storage_error` / `507 storage_full`
/// ([`StoreError::Full`]).
///
/// ⚠ `LocationIndex::set` has no error channel yet (P5), so the bind is read
/// back: a binding the index dropped is reported as a failure here rather than
/// as a record nobody holds.
// step 5 deletes: a synchronous helper kept for other crates' synchronous callers; the awaited sibling is `record_issuance_async`.
#[allow(clippy::disallowed_methods)]
pub fn record_issuance(
    local_peer_id: &str,
    root: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> Result<(), StoreError> {
    let hash = content_store.put(root.clone())?;
    if hash != root.content_hash {
        return Err(StoreError::Internal(format!(
            "issuance record: the store filed the root under {hash}, not {}",
            root.content_hash
        )));
    }
    let path = issuance_record_path(local_peer_id, &hash);
    location_index.set(&path, hash);
    if location_index.get(&path) != Some(hash) {
        return Err(StoreError::Internal(format!(
            "issuance record: {path} did not bind"
        )));
    }
    Ok(())
}

/// Drop `root`'s issuance record — -K §5.1 *"A peer MAY drop a record at any
/// time"*: the root is then refused here, and **that is not revocation**. Only
/// a record bound to `root` itself is removed.
///
/// ⛔ **Never as part of a revocation** (go's R3): root trust runs before the
/// revocation step, so a revoked root whose record was dropped answers
/// `capability_denied` instead of `capability_revoked`. Call it where the
/// authority is no longer installed (a handler closed, a subscription
/// dropped), not where it is revoked.
// step 5 deletes: a synchronous helper kept for other crates' synchronous callers; the awaited sibling is `drop_issuance_record_async`.
#[allow(clippy::disallowed_methods)]
pub fn drop_issuance_record(local_peer_id: &str, root: &Hash, location_index: &dyn LocationIndex) {
    let path = issuance_record_path(local_peer_id, root);
    if location_index.get(&path) == Some(*root) {
        location_index.remove(&path);
    }
}

/// [`record_issuance`] through the awaited write (PLAN-2026-11-18-a step 4):
/// the record binds with every Phase-1 consumer awaited, and a binding the
/// pipeline refused is `Err` — no read-back, the refusal is reported.
///
/// ⚠ **A consumer halt is not a failure here**: the record is bound, and a
/// halt never reverses a binding. Only a write that did not land is.
pub async fn record_issuance_async(
    local_peer_id: &str,
    root: &Entity,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    let hash = content_store.put(root.clone())?;
    if hash != root.content_hash {
        return Err(StoreError::Internal(format!(
            "issuance record: the store filed the root under {hash}, not {}",
            root.content_hash
        )));
    }
    let path = issuance_record_path(local_peer_id, &hash);
    let cascade = pipeline
        .set_async(&path, hash, EmitContext::default())
        .await;
    refused_as_store_error(&cascade, &path)
}

/// [`drop_issuance_record`] through the awaited write. `Err` when the record
/// could not be read or the removal was refused: the caller then knows the
/// record may still be held.
pub async fn drop_issuance_record_async(
    local_peer_id: &str,
    root: &Hash,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    let path = issuance_record_path(local_peer_id, root);
    if pipeline.lookup(&path).await? != Some(*root) {
        return Ok(());
    }
    match pipeline
        .compare_and_remove_async(&path, *root, EmitContext::default())
        .await
    {
        Ok((_, cascade)) => refused_as_store_error(&cascade, &path),
        // Rebound by someone else since the read: not this root's record.
        Err(_) => Ok(()),
    }
}

/// [`holds_issuance_record`] through a read that waits and fails: `Err` is
/// *could not say*, never *not held*.
pub async fn holds_issuance_record_async(
    local_peer_id: &str,
    root: &Hash,
    location_index: &dyn LocationIndex,
) -> Result<bool, StoreError> {
    Ok(location_index
        .lookup(&issuance_record_path(local_peer_id, root))
        .await?
        == Some(*root))
}

/// A pipeline write that did not land, as the store error its caller answers
/// (`500 storage_error` through [`store_refusal`]).
pub fn refused_as_store_error(cascade: &CascadeResult, path: &str) -> Result<(), StoreError> {
    if cascade.binding_committed {
        return Ok(());
    }
    let why = cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first())
        .map(|h| format!("{} ({})", h.error_message, h.wire_code))
        .unwrap_or_else(|| "refused".to_string());
    Err(StoreError::Internal(format!("{path} did not bind: {why}")))
}

/// ⛔ **A pipeline write that did not land, as a handler's answer** — with the
/// refusal's own pair (`409 cascade_depth_exceeded`, `400 invalid_path`, `500
/// storage_error`), or `None` when the binding committed. For a handler that
/// writes through the awaited pipeline and must not answer success for a
/// write that never happened. A **halt** (committed, chain stopped) is not
/// this: the caller decides whether it answers `207`.
pub fn write_refusal_result(cascade: &CascadeResult, what: &str) -> Option<crate::HandlerResult> {
    if cascade.binding_committed {
        return None;
    }
    let (status, code, why) = match cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first())
    {
        Some(h) => (h.error_code, h.wire_code.as_str(), h.error_message.as_str()),
        None => (crate::STATUS_INTERNAL_ERROR, "storage_error", "refused"),
    };
    Some(crate::HandlerResult::error(
        status,
        crate::error_entity(code, &format!("{what}: {why}")),
    ))
}

/// Core §3.3: `507` Insufficient storage, default code `storage_full`.
pub const STATUS_INSUFFICIENT_STORAGE: u32 = 507;

/// The `(status, code)` a refused store write answers with (core §3.3): a store
/// that refused to hold more is `507 storage_full`, any other failure `500
/// storage_error`. ⚠ Assert the PAIR: both are "the write did not land".
pub fn store_refusal(e: &StoreError) -> (u32, &'static str) {
    match e {
        StoreError::Full(_) => (STATUS_INSUFFICIENT_STORAGE, "storage_full"),
        StoreError::Internal(_) => (crate::STATUS_INTERNAL_ERROR, "storage_error"),
    }
}

/// [`store_refusal`] as a handler's answer.
pub fn store_refusal_result(e: &StoreError, what: &str) -> crate::HandlerResult {
    let (status, code) = store_refusal(e);
    crate::HandlerResult::error(status, crate::error_entity(code, &format!("{what}: {e}")))
}

/// Does this peer hold its issuance record of `root`? -K §5.5's
/// `holds_issuance_record`: bound, and bound to `root` itself.
// step 5 deletes: a synchronous helper kept for other crates' synchronous callers; the awaited sibling is `holds_issuance_record_async`.
#[allow(clippy::disallowed_methods)]
pub fn holds_issuance_record(
    local_peer_id: &str,
    root: &Hash,
    location_index: &dyn LocationIndex,
) -> bool {
    location_index.get(&issuance_record_path(local_peer_id, root)) == Some(*root)
}

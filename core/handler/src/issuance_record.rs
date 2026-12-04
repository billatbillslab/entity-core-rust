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
//!   [`record_issuance_async`]; children (`parent: Some`) are not recorded — their
//!   chain's root is. **A handler grant the peer mints for itself is one**
//!   (DRAFT 2 deleted DRAFT 1's exclusion): NETWORK's self-execute and its
//!   standing continuations present it.
//! - **A record is not authority.** Root trust needs the record AND a verifying
//!   signature and chain (`verify_capability_chain_structure`).
//! - **A record cannot un-revoke.** Markers are untouched by any of this, and
//!   **the record is its own step, after revocation** (DRAFT 3 §3.3, §6.5):
//!   a revoked root answers `capability_revoked`, an expired one
//!   `capability_expired` and an out-of-scope one scope's code, whether or not
//!   its record is held (`entity_protocol::IssuanceStep`). DRAFT 2's pin is
//!   deleted.
//! - ⚠ **Keep record paths out of anything `revoke` or ROLE's unassign cleans
//!   up** (go's R3; DRAFT 2 deleted revoke's optional unbind): a revocation
//!   writes a marker and unbinds nothing. The order keeps the answer
//!   `capability_revoked` even if one does, but a record dropped for one holder
//!   ends every holder of those bytes (§3.2).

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
/// Through the awaited write (PLAN-2026-11-18-a step 4): the record binds with every Phase-1 consumer awaited, and a binding the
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

/// Drop `root`'s issuance record — -K §5.1 *"A peer MAY drop a record at any
/// time"*: the root is then refused here, and **that is not revocation**. Only
/// a record bound to `root` itself is removed.
///
/// ⛔ **Never as part of a revocation** (DRAFT 2 deleted revoke's optional
/// unbind): a revocation is a marker and unbinds nothing. (A revoked root
/// whose record is dropped still answers `capability_revoked` — revocation
/// runs before the record step — so this is about what a revoke writes, not
/// its code.) Call it
/// where the authority is no longer installed (a handler closed, a
/// subscription dropped), or for an expired root (§3.2's sweep).
///
/// Through the awaited write. `Err` when the record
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

/// What one [`sweep_expired_issuance_records_async`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceSweep {
    /// Records dropped: their root is expired past `expires_at + S`.
    pub dropped: usize,
    /// Records kept: a root with no `expires_at`, or not yet expired.
    pub kept: usize,
    /// Records left because the sweep could not establish their root (not
    /// bound to itself, a body that could not be read or decoded, or a drop
    /// that failed). The sweep acts on nothing it could not read.
    pub left: usize,
}

/// ⛔ **-K DRAFT 2 §3.2's sweep**: *"After `expires_at + S` a record decides
/// nothing, and a peer **SHOULD** drop it. A root with no `expires_at` keeps
/// its record for as long as the peer means to honor it."*
///
/// "Expired" is §5.5's predicate ([`entity_capability::capability_validity`]
/// answering `Expired` under `clocks`), never a restatement of it. Each drop
/// is [`drop_issuance_record_async`]'s compare-and-remove, so a record rebound
/// since the listing stays.
///
/// - **A listing that fails drops nothing** (`Err`): the caller tries again.
/// - **A record it cannot establish is left**, never dropped on a guess.
/// - ⚠ **Owes the discard record `R` nothing.** `R` bounds what a peer
///   discarded of its stored NEGATIVES (markers, `once` records), because
///   losing one widens. A record is positive: dropping one only narrows.
pub async fn sweep_expired_issuance_records_async(
    local_peer_id: &str,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    clocks: &entity_capability::Clocks,
) -> Result<IssuanceSweep, StoreError> {
    let prefix = format!("/{local_peer_id}/{}", entity_hash::ISSUED_PREFIX);
    let mut out = IssuanceSweep::default();
    for entry in entity_store::scan_all(pipeline, &prefix).await? {
        let root = entry.hash;
        if entry.path != issuance_record_path(local_peer_id, &root) {
            out.left += 1;
            continue;
        }
        let token = match content_store.load(&root).await {
            Ok(Some(body)) => entity_capability::CapabilityToken::from_entity(&body).ok(),
            Ok(None) | Err(_) => None,
        };
        let Some(token) = token else {
            out.left += 1;
            continue;
        };
        let expired = entity_capability::capability_validity(
            token.created_at,
            token.not_before,
            token.expires_at,
            clocks,
        ) == entity_capability::Validity::Expired;
        if !expired {
            out.kept += 1;
            continue;
        }
        match drop_issuance_record_async(local_peer_id, &root, pipeline).await {
            Ok(()) => out.dropped += 1,
            Err(e) => {
                tracing::warn!(%root, error = %e, "issuance sweep: the drop failed; left");
                out.left += 1;
            }
        }
    }
    Ok(out)
}

/// Does this peer hold its issuance record of `root`? -K §5.5's
/// `holds_issuance_record`: bound, and bound to `root` itself, through a read
/// that waits and fails: `Err` is *could not say*, never *not held*.
pub async fn holds_issuance_record_async(
    local_peer_id: &str,
    root: &Hash,
    location_index: &dyn LocationIndex,
) -> Result<bool, StoreError> {
    let bound = location_index
        .lookup(&issuance_record_path(local_peer_id, root))
        .await?;
    Ok(holds_issuance_record_via(local_peer_id, root, |_| bound))
}

/// -K §5.5's `holds_issuance_record` over a binding read by the caller's own
/// means — `locate` is asked for the record's path — ⭐ **the one statement of
/// the predicate** (bound, and bound to `root` itself), for a synchronous
/// computation that reads bindings through `entity_store::ReadAhead::locate`
/// (the dispatch verify's root trust), and for both forms here.
pub fn holds_issuance_record_via(
    local_peer_id: &str,
    root: &Hash,
    locate: impl FnOnce(&str) -> Option<Hash>,
) -> bool {
    locate(&issuance_record_path(local_peer_id, root)) == Some(*root)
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

//! Resolution log (§11.2 SHOULD) — one entry per top-level `meta_resolve`.
//!
//! Ring-buffer at `resolver-config.resolution_log_capacity` (default 1024);
//! eviction removes the oldest tree pointer but does NOT reset the per-peer
//! monotonic `seq`. `seq` is recovered on startup by walking the
//! `system/registry/resolution-log/` prefix and taking max+1. Cache hits MAY be
//! elided (`log_cache_hits`); transport-fallback re-resolves are NOT written
//! (a flapping endpoint must not write per-retry to the content store).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, WritePipeline};

use crate::data::ResolutionLogData;
use crate::{resolution_log_path, resolution_log_prefix};

/// Current wall-clock in milliseconds since the Unix epoch.
pub(crate) fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A per-peer monotonic, ring-bounded resolution log.
pub struct ResolutionLog {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// What [`Self::record_async`] writes through ([`Self::with_pipeline`]);
    /// ⚠ until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` (on a peer the dispatcher's synchronous write).
    pipeline: Arc<dyn WritePipeline>,
    peer_id: String,
    next_seq: AtomicU64,
    capacity: u64,
}

impl ResolutionLog {
    /// Build a log, recovering `next_seq` from any existing entries in the tree.
    // step 5: a synchronous `pub` constructor (`core/peer`'s synchronous
    // builder calls it). ⚠ On a medium whose synchronous listing fails as
    // *empty*, `seq` restarts below entries already written; the log is §11.2
    // SHOULD observability, and a later write over a reused `seq` replaces it.
    #[allow(clippy::disallowed_methods)]
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        peer_id: String,
        capacity: u64,
    ) -> Self {
        let prefix = resolution_log_prefix(&peer_id);
        let max_seq = location_index
            .list(&prefix)
            .into_iter()
            .filter_map(|e| {
                e.path
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .max();
        let next = max_seq.map(|m| m + 1).unwrap_or(0);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            peer_id,
            next_seq: AtomicU64::new(next),
            capacity: capacity.max(1),
        }
    }

    /// ⭐ **The peer's write pipeline** (the same object as the index):
    /// [`Self::record_async`]'s binds then wait and report.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    /// Write one log entry, returning its content hash. Performs ring eviction
    /// of the oldest pointer once `capacity` is exceeded.
    // step 5 deletes: the synchronous form, kept for callers outside this
    // crate; [`Self::record_async`] is the one every caller here uses.
    #[allow(clippy::disallowed_methods)]
    pub fn record(
        &self,
        name: &str,
        status: &str,
        backend_id: Option<String>,
        reason: Option<String>,
        binding: Option<Hash>,
        is_fallback_reresolve: bool,
    ) -> Option<Hash> {
        let (seq, entity) = self.entry(
            name,
            status,
            backend_id,
            reason,
            binding,
            is_fallback_reresolve,
        )?;
        let hash = entity.content_hash;
        if self.content_store.put(entity).is_err() {
            return None;
        }
        self.location_index
            .set(&resolution_log_path(&self.peer_id, seq), hash);
        // Ring eviction: drop the pointer for seq - capacity (body GC'd later).
        if seq >= self.capacity {
            let evict = seq - self.capacity;
            self.location_index
                .remove(&resolution_log_path(&self.peer_id, evict));
        }
        Some(hash)
    }

    /// [`Self::record`] through the awaited writes. `None` when the entry did
    /// not bind — the log is §11.2 SHOULD observability, so a failed write is
    /// reported here and never fails the resolve it records.
    pub async fn record_async(
        &self,
        name: &str,
        status: &str,
        backend_id: Option<String>,
        reason: Option<String>,
        binding: Option<Hash>,
        is_fallback_reresolve: bool,
    ) -> Option<Hash> {
        let (seq, entity) = self.entry(
            name,
            status,
            backend_id,
            reason,
            binding,
            is_fallback_reresolve,
        )?;
        let hash = entity.content_hash;
        if self.content_store.put(entity).is_err() {
            return None;
        }
        let bound = self
            .pipeline
            .set_async(
                &resolution_log_path(&self.peer_id, seq),
                hash,
                entity_store::EmitContext::default(),
            )
            .await;
        if !bound.binding_committed {
            tracing::warn!(seq, "resolution log: the entry did not bind");
            return None;
        }
        // Ring eviction: drop the pointer for seq - capacity (body GC'd later).
        if seq >= self.capacity {
            let evict = seq - self.capacity;
            let _ = self
                .pipeline
                .remove_async(
                    &resolution_log_path(&self.peer_id, evict),
                    entity_store::EmitContext::default(),
                )
                .await;
        }
        Some(hash)
    }

    /// The next entry and its `seq`: one statement of it for both writes.
    fn entry(
        &self,
        name: &str,
        status: &str,
        backend_id: Option<String>,
        reason: Option<String>,
        binding: Option<Hash>,
        is_fallback_reresolve: bool,
    ) -> Option<(u64, entity_entity::Entity)> {
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let entry = ResolutionLogData {
            seq,
            name: name.to_string(),
            backend_id,
            status: status.to_string(),
            reason,
            binding,
            attempted_at: now_ms(),
            is_fallback_reresolve,
        };
        Some((seq, entry.to_entity().ok()?))
    }

    #[cfg(test)]
    pub fn peek_next_seq(&self) -> u64 {
        self.next_seq.load(Ordering::SeqCst)
    }
}

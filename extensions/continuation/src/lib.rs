//! system/continuation handler — advance, resume, abandon.
//!
//! Implements forward continuations (§3.4) and join continuations (§3.5).
//! Supports suspend/resume/abandon for paused execution chains.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use entity_entity::{Entity, EntityUri};
use entity_handler::{
    Bounds, DeliverySpec, ExecuteFn, ExecuteOptions, Handler, HandlerContext, HandlerError,
    HandlerResult, STATUS_BAD_REQUEST, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
    STATUS_OK, STATUS_RATE_LIMITED,
};
use entity_hash::Hash;
use entity_store::{CasError, ContentStore};
use web_time::Instant;

/// v1.23 §3.4 A.1 — the collect half of the §3.10 marker obligation.
pub mod marker_collect;

pub use marker_collect::{
    collect_expired_markers_async, retention_from_config_async, DEFAULT_MARKER_RETENTION_MS,
    MARKER_RETENTION_CONFIG_PATH, MARKER_RETENTION_FIELD, RETAIN_MARKERS_FOREVER,
};

// ---------------------------------------------------------------------------
// Continuation engine error codes (EXTENSION-CONTINUATION v1.20 Appendix A).
// Canonical home for engine-emitted `code` values; same string is used for
// both `result.data.code` on emitted error descriptions AND the `{reason}`
// path segment on `lost`-variant chain-error markers (§3.10.5 single rule).
// ---------------------------------------------------------------------------

/// An `on_error` deliver-target dispatch failed (transient or permanent).
/// Per v1.9 §3.4 A.1. Maps to `status` 500 on emitted errors.
/// How many compare-and-swap races the `remaining_executions` decrement may
/// lose before it answers instead of retrying.
const MAX_DECREMENT_CAS_RETRIES: usize = 64;

pub const CODE_ON_ERROR_DISPATCH_FAILED: &str = "on_error_dispatch_failed";
/// `result_merge: true` met a non-map post-transform value at chain assembly.
/// Per v1.16 §3.4. Maps to `status` 400.
pub const CODE_MERGE_VALUE_NOT_MAP: &str = "merge_value_not_map";
/// A continuation-transform vocabulary evaluation produced an error.
/// Per §2.2 transform contract. Maps to `status` 400.
#[allow(dead_code)]
pub const CODE_TRANSFORM_FAILED: &str = "transform_failed";
/// The continuation entity at install time was malformed. Per §3.2.
/// Maps to `status` 400.
#[allow(dead_code)]
pub const CODE_CHAIN_CONSTRUCTION_INVALID: &str = "chain_construction_invalid";

// ---------------------------------------------------------------------------
// Per-request transport error codes (V7 §6.12). Used as `{reason}` for lost
// markers when the failure is transport-level (no `EXECUTE_RESPONSE` was
// received). Discriminated from `HandlerError::Internal` error strings; see
// `classify_transport_failure` below.
// ---------------------------------------------------------------------------

const CODE_RECV_TIMEOUT: &str = "recv_timeout";
const CODE_CONNECTION_BROKEN: &str = "connection_broken";
const CODE_PROTOCOL_ERROR: &str = "protocol_error";

/// V7 §3.3 line 736 canonical 403 code (cap-rejection). Used by tests +
/// the cap-rejection-mirror flow (which currently sources the string via
/// `read_result_code`); kept as a named constant for canonical reference.
#[allow(dead_code)]
const CODE_CAPABILITY_DENIED: &str = "capability_denied";

/// Context for the EXTENSION-CONTINUATION §3.4 lost-error markers
/// (A.1 v1.10 and v1.13 / I-8). Threaded from `handle_advance` (which
/// has the `HandlerContext`) down to the dispatch sites so a failed
/// `on_error` delivery (A.1) or a no-`on_error` non-2xx (v1.13) can be
/// recorded as an observation. `chain_id` is the trigger's, or a freshly
/// minted one when the trigger carried no chain (§3.6 step 6) — so the
/// marker path is always well-formed AND names the chain the dispatch
/// actually ran under. The pre-step-6 fallback here was the request id,
/// which is the literal `"internal"` for every handler-to-handler dispatch
/// (`ExecuteOptions::request_id`'s default) — every chain-less advance's
/// markers collided in one meaningless `{chain_id}` slot.
///
/// `step_index` is the **original request ID** for BOTH cases per
/// CONTINUATION v1.9 (A.1) and v1.14 (v1.13 pin). The request ID is the
/// only stable key that makes idempotent re-binding under retry actually
/// idempotent — a flapping target overwrites its own marker rather than
/// accumulating markers under different keys. Pre-v1.14 Rust used
/// `cascade_depth` (not stable across the impl's internal book-keeping);
/// v1.14 absorption moves the field back to request_id.
///
/// The W6 attribution fields (PROPOSAL-CONTINUATION-LOST-ERROR-MARKER-MUST
/// option (ii) security bound) carry the authority split onto the bind's
/// `ExecutionContext`: `handler_grant` is the cap that AUTHORIZED the write
/// (the marker rides component authority), `caller_capability` is the
/// advancing EXECUTE's cap, NOTED for the audit trail. Recorded by any
/// emit-pathway consumer that persists write attribution (history's W6
/// rule); `None`s degrade to the pre-W6 unattributed bind.
#[derive(Debug, Clone)]
struct ChainErr {
    chain_id: String,
    request_id: String,
    step_index: String,
    author: Option<Hash>,
    caller_capability: Option<Hash>,
    handler_grant: Option<Hash>,
    /// The advancing EXECUTE's own bounds, threaded to the dispatch sites
    /// so §3.6 step 6 can hand the child explicit bounds carrying
    /// `chain_id` while still propagating the parent's ttl/budget.
    parent_bounds: Option<Bounds>,
}

/// A fresh chain identifier (§3.6 step 6 `generate_id()`). MUST be a single
/// path segment — it is one verbatim in the §3.10.1 marker path.
fn new_chain_id() -> String {
    format!("chain-{:016x}", rand::random::<u64>())
}

/// Maximum causal continuation-advancement chain depth before the dispatch
/// layer suspends (§3.9, PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION §4/§8).
/// **Peer-local and implementation-defined** — the proposal pins no number
/// (O3); what is cross-peer-observable is that the *value being tested* is
/// global (inherited across the wire, §4), not that any specific ceiling is
/// shared. The runaway this catches is a *synchronous* causal chain; a
/// schedule-paced retry-forever roots fresh each tick (§5) and never reaches it.
const MAX_CHAIN_DEPTH: u64 = 64;

/// §3.9 / ENTITY-CORE-PROTOCOL §5.9 (0.8.1 Ruling 1/2) default continuation
/// resource-backstop TTL. Seeded when a chain roots with no inherited `ttl`,
/// decremented once per dispatch (§5.9). Set **above** the depth ceiling
/// (8× [`MAX_CHAIN_DEPTH`]) so a synchronous self-referential chain brakes on
/// `chain_depth` (the deterministic primary brake, §3.9) *before* TTL could
/// mask it — TTL is a resource backstop, not the chain-length bound. Mirrors
/// core-go's `DefaultChainTTL = 512` (8× ceiling 64).
const DEFAULT_CHAIN_TTL: u64 = 8 * MAX_CHAIN_DEPTH;

/// §3.9 suspension reason for a causal continuation-advancement chain that
/// exceeded [`MAX_CHAIN_DEPTH`]: `bounds_exceeded` (ENTITY-CORE-PROTOCOL
/// §4.10(b), 0.8.1 Ruling 3). **Deliberately NOT `chain_depth_exceeded`** —
/// that spelling is the *capability* authority-chain depth limit (a 400 wire
/// error, `ProtocolError::ChainTooDeep`), a different axis. The §3.9 depth
/// brake is a 429, and this is the reason both the suspend response `code` and
/// the resulting lost-error marker carry (the cross-peer A5 exact-reason
/// string).
const CODE_BOUNDS_EXCEEDED: &str = "bounds_exceeded";

/// STANDING-MODEL §4 mechanism 2: a standing join's round exceeded its
/// `completion_deadline_ms` with slots still missing and was abandoned
/// (Go: `ChainErrorReasonJoinIncomplete`, `join_incomplete`).
const CODE_JOIN_INCOMPLETE: &str = "join_incomplete";
/// STANDING-MODEL §4 mechanism 1: a join round completed the barrier but at
/// least one slot arrived carrying a non-2xx status — the round is
/// observably failed even though it fired (Go: `ChainErrorReasonJoinErrorSlot`,
/// `join_error_slot`).
const CODE_JOIN_ERROR_SLOT: &str = "join_error_slot";
/// STANDING-MODEL §4.1: a slot advance targeted a round the join has already
/// left (a straggler from an abandoned or already-fired round), dropped
/// loudly rather than admitted into the current round (Go:
/// `ChainErrorReasonJoinLate`, `join_late`).
const CODE_JOIN_LATE: &str = "join_late";

/// §3.6 step 6: the bounds for a dispatch made out of an advance.
///
/// Handing the execute seam `None` makes it inherit the parent's bounds and
/// decrement ttl (§5.9) — but a trigger that carried no `chain_id` then
/// dispatches chain-less, and every downstream marker binder falls down its
/// own fallback ladder onto a coordinate of its own invention. So mint the
/// chain here and pass it explicitly.
///
/// Because an explicit override bypasses the seam's inherit-and-decrement,
/// the decrement happens here instead. On exhaustion, return `None` and let
/// the seam re-derive it: the child dispatch then fails `ttl_exhausted` on
/// exactly the terms it does today, rather than through a second code path.
fn dispatch_bounds(chain_err: &ChainErr) -> Option<Bounds> {
    let mut bounds = match chain_err.parent_bounds.as_ref() {
        Some(parent) => parent.decrement().ok()?,
        None => Bounds::default(),
    };
    bounds.chain_id = Some(chain_err.chain_id.clone());
    bounds.chain_depth = Some(next_chain_depth(chain_err.parent_bounds.as_ref()));
    // §5.9 (0.8.1 Ruling 1/2): seed the default resource-backstop TTL when the
    // chain roots with none inherited. Seeded once (a causal hop inherits the
    // parent's decremented ttl, which is `Some`, so this only fires at a root),
    // and set above the depth ceiling so the §3.9 `chain_depth` brake fires
    // first — TTL never masks the depth brake on a self-referential chain.
    if bounds.ttl.is_none() {
        bounds.ttl = Some(DEFAULT_CHAIN_TTL);
    }
    Some(bounds)
}

/// §3.6 step 6 / §4 / §5: `chain_depth = (context.chain_depth or 0) + 1`.
///
/// **O1 signal — the presence of an inherited `bounds.chain_depth`, nothing
/// else** (core-go's pin, confirmed cross-cohort):
/// - **Causal advancement** — dispatched *from within* another advancement's
///   execution — arrives with `parent_bounds.chain_depth` present, so it
///   inherits that value and `+1`s (the chain climbs).
/// - **Standing continuation on a fresh external trigger** (timer tick,
///   `system/peer/status` write, inbound message) arrives with no inherited
///   `chain_depth`, roots at 0, and dispatches at 1 — never accumulating across
///   separate triggers. This is what keeps NETWORK's schedule-paced
///   retry-forever safe while a synchronous zero-delay self-redispatch climbs to
///   the ceiling (§5). Deliberately **not** keyed on `remaining_executions` or
///   trigger type/source — those are the readings that spring apart at the seam.
fn next_chain_depth(parent_bounds: Option<&Bounds>) -> u64 {
    parent_bounds
        .and_then(|b| b.chain_depth)
        .unwrap_or(0)
        .saturating_add(1)
}

/// The continuation handler: system/continuation with advance, resume, abandon.
pub struct ContinuationHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    /// Per-join-path mutex for serializing concurrent slot arrivals.
    join_locks: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    qualified_pattern: String,
    /// Path resolution flows from peer-qualified resource targets;
    /// PROPOSAL-PATH-AS-RESOURCE-HYGIENE removed the install-time `path`
    /// param that previously needed local-peer-id qualification. Still
    /// load-bearing: it roots the §3.10 marker subtree this peer binds into
    /// and — as of v1.23 §3.4 A.1 — collects out of.
    local_peer_id: String,
    /// STANDING-MODEL §4 O5: paths of deadline-carrying joins tracked for the
    /// completion sweep (`maybe_sweep_joins`). Filled from install and touch
    /// (`note_join_path`) — mirrors Go's `joinPaths`.
    join_paths: tokio::sync::Mutex<HashSet<String>>,
    /// Throttle state for the sweep: `None` until the first sweep runs.
    /// Mirrors Go's `lastJoinSweep`.
    last_join_sweep: tokio::sync::Mutex<Option<Instant>>,
    /// v1.23 §3.4 A.1: the deploy-time default retention window for §3.10
    /// chain-error markers, overridden at runtime by the operator's
    /// `system/config/chain-errors` entity. Mirrors Go's `markerRetentionMs`.
    marker_retention_ms: u64,
    /// Throttle state for the marker sweep. A `std` mutex, not a tokio one:
    /// the sweep hangs off [`Self::write_lost_error_marker_ext`], which is a
    /// sync fn on the bind path and has nothing to await.
    last_marker_collect: std::sync::Mutex<Option<Instant>>,
    /// The peer's declared retentions (companion DRAFT 8 item 20): install
    /// retains the dispatch capability's links under its bound-authority
    /// generation at the install path ([`dispatch_authority`]), and the
    /// retention ends when that authority is no longer bound there (DRAFT 9
    /// item 6) — `abandon`, `resume`, its last execution, a plain `tree:put`
    /// removal, or a replacement. A rebinding with a decremented
    /// `remaining_executions` binds the same authority and releases nothing. Shared with the peer's
    /// `system/signature` handler via [`Self::with_retentions`], so a `keep`
    /// from outside sees what this install holds.
    retentions: Arc<entity_store::Retentions>,
}

/// The authority a continuation (or a join) binds: its `dispatch_capability`.
fn dispatch_authority(entity: &Entity) -> Option<String> {
    if entity.entity_type != entity_types::TYPE_CONTINUATION
        && entity.entity_type != entity_types::TYPE_CONTINUATION_JOIN
    {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    value.as_map()?.iter().find_map(|(k, v)| match (k, v) {
        (ciborium::Value::Text(t), ciborium::Value::Bytes(b)) if t == "dispatch_capability" => {
            Some(format!(
                "continuation:{}",
                b.iter().map(|x| format!("{x:02x}")).collect::<String>()
            ))
        }
        _ => None,
    })
}

fn registered(retentions: Arc<entity_store::Retentions>) -> Arc<entity_store::Retentions> {
    retentions.register_authority("continuation", Arc::new(dispatch_authority));
    retentions
}

/// v1.23 §3.4 A.1 marker collection: how often a bind pays for a sweep.
/// Matches Go's `collectThrottle` and the join sweep's floor above.
const MARKER_COLLECT_THROTTLE_MS: u128 = 60_000;

/// STANDING-MODEL §4 O5: sweep throttle floor, matching Go's
/// `joinSweepThrottle` — bounds a full pass over tracked joins to once per
/// minute so a busy peer doesn't pay it per advance.
const JOIN_SWEEP_THROTTLE_MS: u128 = 60_000;

/// Path-safety sanitizer per EXTENSION-CONTINUATION v1.19 §3.10.5 (V7 §1.4
/// path-segment rules). Code strings emitted by canonical homes are already
/// path-safe; this guards against non-conformant handler-emitted codes
/// reaching the path concat. A remote handler's `result.data.code` is
/// remote-controlled, so this is a wire boundary.
///
/// §3.10.5 is explicit about the shape: a non-path-safe code SHOULD be
/// **sentinel-substituted** (`{reason}` = `unspecified_error`) "with the raw
/// `code` preserved in the marker body's `code` field". Round-2 ruling 1
/// generalized exactly this shape to the other two coordinates, so this is no
/// longer a special case — it is [`sanitize_path_segment`] with §3.10.5's
/// landed sentinel, and the body's `code` field carries the original verbatim.
///
/// The dot tokens are the gap this closes: `.` and `..` satisfy §1.4's
/// enumerated rules (UTF-8, no null, non-empty, no `/`) and so passed through
/// verbatim, which is a traversal token in a path segment.
fn sanitize_reason_segment(reason: &str) -> String {
    entity_entity::sanitize_path_segment(reason, entity_entity::SENTINEL_UNSPECIFIED_ERROR)
        .to_string()
}

/// Best-effort extract the target peer ID (base58) from an absolute URI of
/// the form `entity://{peer_id}/...` or `/{peer_id}/...`. Used to populate
/// `target_peer_id` per §3.10.6. Returns `None` for handler-relative URIs.
fn peer_id_from_uri(uri: &str) -> Option<String> {
    if let Some(rest) = uri.strip_prefix("entity://") {
        if let Some(slash) = rest.find('/') {
            return Some(rest[..slash].to_string());
        }
        return Some(rest.to_string());
    }
    if let Some(rest) = uri.strip_prefix('/') {
        if let Some(slash) = rest.find('/') {
            return Some(rest[..slash].to_string());
        }
        return Some(rest.to_string());
    }
    None
}

/// Read `result.data.code` from an emitted error response's result-entity
/// data. Pre-v1.19 helper retained as `error_code_from_result` below for
/// the existing flows; this is the explicit-string accessor used by the
/// v1.19 §3.10.5 `{reason}` = `result.data.code` rule.
fn read_result_code(result_data: &[u8]) -> Option<String> {
    let v: ciborium::Value = ciborium::from_reader(result_data).ok()?;
    let map = v.as_map()?;
    for (k, val) in map {
        if k.as_text() == Some("code") {
            return val.as_text().map(|s| s.to_string());
        }
    }
    None
}

/// Classify a `HandlerError::Internal`-shaped dispatch failure into one of
/// the V7 §6.12 per-request transport codes. The remote-dispatch path
/// (`core/peer/src/remote.rs::send_execute`) returns
/// `PeerError::ConnectionError(...)` for transport-layer failures, which
/// gets flattened to `HandlerError::Internal(format!("remote execute to
/// {}: {}", ...))` in `core/peer/src/connection.rs`. Without restructuring
/// HandlerError to carry typed transport variants, we string-match here
/// to discriminate. Pattern strings track the exact messages emitted by
/// `send_execute` post-Class-G rework.
fn classify_transport_failure(err_text: &str) -> &'static str {
    let lower = err_text.to_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        CODE_RECV_TIMEOUT
    } else if lower.contains("reader task terminated")
        || lower.contains("connection")
        || lower.contains("broken pipe")
        || lower.contains("eof")
    {
        CODE_CONNECTION_BROKEN
    } else if lower.contains("decode") || lower.contains("parse") || lower.contains("malformed") {
        CODE_PROTOCOL_ERROR
    } else {
        // Unknown transport-layer shape — surface as protocol_error per
        // V7 §6.12 (the "consumer has no other code to record" fallback).
        CODE_PROTOCOL_ERROR
    }
}

/// Capture failure-origination timestamp in Unix milliseconds, per
/// EXTENSION-CONTINUATION v1.20 §3.10.6 timestamp-capture discipline.
/// Call this at the failure site, not at marker-bind time.
fn capture_failure_timestamp_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ContinuationHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/continuation", local_peer_id);
        Self {
            content_store,
            location_index,
            join_locks: tokio::sync::Mutex::new(HashMap::new()),
            qualified_pattern,
            local_peer_id,
            join_paths: tokio::sync::Mutex::new(HashSet::new()),
            last_join_sweep: tokio::sync::Mutex::new(None),
            marker_retention_ms: marker_collect::DEFAULT_MARKER_RETENTION_MS,
            last_marker_collect: std::sync::Mutex::new(None),
            retentions: registered(Arc::new(entity_store::Retentions::new())),
        }
    }

    /// Share the peer's declared retentions (see the field).
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        self.retentions = registered(retentions);
        self
    }

    /// Override the deploy-time default retention window for §3.10 chain-error
    /// markers (v1.23 §3.4 A.1). Mirrors Go's `WithMarkerRetention`.
    ///
    /// Precedence, highest first: the operator's `system/config/chain-errors`
    /// → `retention_ms` in this peer's own tree, then this value, then
    /// [`marker_collect::DEFAULT_MARKER_RETENTION_MS`] (24 h). The tree config
    /// is the *runtime* knob and wins whenever it resolves — including an
    /// explicit `0`, the operator turning collection off.
    ///
    /// [`marker_collect::RETAIN_MARKERS_FOREVER`] here disables collection by
    /// default for this peer.
    pub fn with_marker_retention_ms(mut self, retention_ms: u64) -> Self {
        self.marker_retention_ms = retention_ms;
        self
    }

    async fn get_join_lock(&self, path: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.join_locks.lock().await;
        locks
            .entry(path.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// STANDING-MODEL §4 O5: register a deadline-carrying join path as
    /// sweepable. Called from install and from touch (`advance_join_slot`),
    /// so the tracked set fills from ordinary traffic — mirrors Go's
    /// `noteJoinPath`. A wait-forever join (no deadline) is never reapable
    /// and is not tracked.
    async fn note_join_path(&self, path: &str, join: &JoinData) {
        if join.completion_deadline_ms.is_none() {
            return;
        }
        self.join_paths.lock().await.insert(path.to_string());
    }

    async fn forget_join_path(&self, path: &str) {
        self.join_paths.lock().await.remove(path);
    }

    /// v1.23 §3.4 A.1: a throttled sweep of this peer's own §3.10 markers,
    /// run from the marker-**bind** path.
    ///
    /// Bind-time rather than a background task, deliberately, and for the same
    /// reason the join sweep is: this crate owns no task and no lifecycle, and
    /// adding a reaper loop would introduce start/stop/leak-on-drop to solve a
    /// problem that only exists **while markers are being produced**. Binding is
    /// precisely when the tree grows, so it is precisely when a bounded sweep is
    /// worth paying for; a peer that has stopped failing has nothing to collect.
    /// The throttle keeps the amortized cost off the dispatch path.
    ///
    /// The consequence, stated plainly: on a peer that stops binding, the last
    /// batch outlives the window until something binds again. That is conformant
    /// — §3.4 A.1's window is an eligibility threshold, not a deadline — and it
    /// is bounded by one window's worth of markers. Same shape as Go's
    /// `maybeCollectMarkers`, and the same stated cost.
    async fn maybe_collect_markers(&self) {
        let now = Instant::now();
        {
            // Throttle first: both the config lookup and the sweep stay off the
            // bind path except once per window. A poisoned lock is not a reason
            // to skip collection — recover and sweep.
            let mut last = self
                .last_marker_collect
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = *last {
                if now.duration_since(prev).as_millis() < MARKER_COLLECT_THROTTLE_MS {
                    return;
                }
            }
            *last = Some(now);
        }
        self.collect_markers_at(capture_failure_timestamp_ms())
            .await;
    }

    /// The sweep at a caller-supplied `now_ms`, with the effective window
    /// resolved. Split from the throttle so a test can drive it at a fixed
    /// clock (mirrors Go's `maybeCollectMarkersAt`).
    ///
    /// ⛔ A config that could not be read skips the sweep — never the default
    /// window over an operator's unreadable *keep forever*.
    async fn collect_markers_at(&self, now_ms: u64) {
        let retention = match marker_collect::retention_from_config_async(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.local_peer_id,
        )
        .await
        {
            Ok(configured) => configured.unwrap_or(self.marker_retention_ms),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "v1.23 §3.4 A.1: the marker retention config could not be read; sweep skipped"
                );
                return;
            }
        };
        if retention == marker_collect::RETAIN_MARKERS_FOREVER {
            return;
        }
        match marker_collect::collect_expired_markers_async(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.local_peer_id,
            retention,
            now_ms,
        )
        .await
        {
            Ok(collected) if collected > 0 => tracing::debug!(
                collected,
                retention_ms = retention,
                "v1.23 §3.4 A.1: collected expired chain-error marker(s)"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!(
                error = %e,
                "v1.23 §3.4 A.1: the marker listing could not be read; nothing collected"
            ),
        }
    }

    /// STANDING-MODEL §4 O5: throttled pass over every tracked deadline-
    /// carrying join, reaping any whose round has expired — not just the
    /// join being touched by this advance. Bind-time and throttled like the
    /// reap-on-touch it extends: no background timer/goroutine, so a
    /// fully-quiescent peer is not swept (§O6, deferred). Mirrors Go's
    /// `maybeSweepJoins`; reaped joins dispatch/mark under the sweeping
    /// request's own `execute_fn`/`chain_err`.
    async fn maybe_sweep_joins(&self, execute_fn: &ExecuteFn, chain_err: &ChainErr) {
        let now = Instant::now();
        {
            let mut last = self.last_join_sweep.lock().await;
            if let Some(prev) = *last {
                if now.duration_since(prev).as_millis() < JOIN_SWEEP_THROTTLE_MS {
                    return;
                }
            }
            *last = Some(now);
        }
        let paths: Vec<String> = self.join_paths.lock().await.iter().cloned().collect();
        let now_ms = capture_failure_timestamp_ms();
        for path in paths {
            self.sweep_one_join(execute_fn, &path, chain_err, now_ms)
                .await;
        }
    }

    /// Reaps a single tracked join under its own lock, dropping it from the
    /// tracked set if it is no longer a deadline-carrying join at that path.
    /// Mirrors Go's `sweepOneJoin`.
    async fn sweep_one_join(
        &self,
        execute_fn: &ExecuteFn,
        path: &str,
        chain_err: &ChainErr,
        now_ms: u64,
    ) {
        let lock = self.get_join_lock(path).await;
        let _guard = lock.lock().await;

        // ⛔ A join this peer cannot READ is not a gone one: forgetting it
        // stops its deadline being enforced. Keep it tracked, reap nothing on
        // a guess, and try again on the next sweep (K-41).
        let join_hash = match self.location_index.lookup(path).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                self.forget_join_path(path).await;
                return;
            }
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "STANDING-MODEL §4 O5: join unreadable, sweep skipped");
                return;
            }
        };
        let join_entity = match self.content_store.load(&join_hash).await {
            Ok(Some(e)) => e,
            Ok(None) => {
                self.forget_join_path(path).await;
                return;
            }
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "STANDING-MODEL §4 O5: join unreadable, sweep skipped");
                return;
            }
        };
        if join_entity.entity_type != entity_types::TYPE_CONTINUATION_JOIN {
            self.forget_join_path(path).await; // exhausted, abandoned, or replaced
            return;
        }
        let join = match decode_join(&join_entity) {
            Ok(j) => j,
            Err(_) => return, // undecodable: leave it alone rather than act on a guess
        };
        if join.completion_deadline_ms.is_none() {
            self.forget_join_path(path).await;
            return;
        }
        if join_round_incomplete(&join, now_ms) {
            self.reap_join_round(execute_fn, path, join, chain_err, now_ms)
                .await;
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for ContinuationHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "install" => self.handle_install(ctx).await,
            "advance" => self.handle_advance(ctx).await,
            "resume" => self.handle_resume(ctx).await,
            "abandon" => self.handle_abandon(ctx).await,
            _ => Ok(error_result(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown: {}", ctx.operation),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "continuations"
    }

    fn operations(&self) -> &[&str] {
        &["install", "advance", "resume", "abandon"]
    }

    /// ⛔ **THE WHOLE LOCAL SPACE, AND LANDED §5.2 E1 IS WHY — this is the one
    /// legitimate whole-space declaration in the tree** (revision 14's S-15;
    /// go's `-10-12-a` §4.1, which asks arch to rule it).
    ///
    /// > *"Landed §5.2 E1 (`0.8.2.19`) gates dimensions 1–3 of every
    /// > **outbound** sub-dispatch on the executing handler's own grant. A
    /// > presented target-minted credential relaxes only `peers`. A continuation
    /// > dispatches whatever its installer authorized, under its
    /// > `dispatch_capability`. So under revision 14 the continuation handler
    /// > must declare handlers `*`, operations `*`, resources `/*/*`, or every
    /// > cross-peer continuation is refused."*
    ///
    /// ⚠ **This is the opposite of what S-15 wants and it follows from a
    /// LANDED rule, not from this handler being special.** Deleting the default
    /// self-grant was supposed to end whole-store grants; E1 makes the
    /// continuation handler's own grant the ceiling for a dispatch whose
    /// authority is really the **installer's** `dispatch_capability`, so the
    /// ceiling has to admit everything the installer might legitimately have
    /// authorized. go went red on `rexec_delivered` on exactly this and
    /// declares the same thing with the same reason.
    ///
    /// ⛔ **Measured here, not reasoned**: without this, `a12_retry_survives_outage`,
    /// `a12_retry_exhausted_is_terminal_and_recorded` and
    /// `a12_rung3_reconnect_lifecycle` all go red — the standing
    /// network-maintain leg made **zero** dials, because every outbound
    /// sub-dispatch it drives was refused at E1.
    ///
    /// **Arch's ruling is `-10-12-a` §4.1's ask** — *"for a dispatch made under
    /// a presented `dispatch_capability`, does E1's dimensions-1–3 gate read
    /// the handler's grant (then say the continuation handler declares the whole
    /// space) or the presented capability?"* If arch takes the second reading,
    /// this declaration comes out and E1 reads the presented credential instead.
    /// **Until then the narrow choice is the one that breaks working
    /// continuations**, so it is declared and named.
    ///
    /// `peers` stays **absent**, because E1 relaxes `peers` from the presented
    /// credential and §6.2 named `peers: ["*"]` here as specifically wrong.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::unrestricted_handler_scope())
    }
}

// ---------------------------------------------------------------------------
// Advance operation
// ---------------------------------------------------------------------------

impl ContinuationHandler {
    async fn handle_advance(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // §3.3 + §5.2's subject rule (0.8.2.20) — the effective set, never
        // `targets.first()` (`F68`/`CP-12a`).
        let path = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/continuation:advance (the continuation path)",
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(request_id = %ctx.request_id, "continuation advance: resource target refused");
                return Ok(e);
            }
        };

        // Standing-model §3 / O1: classify how this advance was reached. A
        // reactive delivery trigger (the deliverer declared `reactive_trigger`)
        // advances under the continuation's own `dispatch_capability` by
        // delivery-reachability; a bare `advance` EXECUTE is an administrative
        // invoke, path-cap-gated at the wire dispatch seam. Rust enforces caps
        // at that seam (not in this handler), so both are already correct by
        // construction — this records the *declared* classification the cohort
        // converges on rather than leaving it inferred from the dispatch path.
        tracing::debug!(
            request_id = %ctx.request_id,
            path = %path,
            reactive_trigger = ctx.reactive_trigger,
            "continuation advance"
        );

        // Decode advance request: {result: bytes, status: optional uint,
        // round_id: optional uint (STANDING-MODEL §4.1, join-slot-only)}
        let (result_bytes, status, round_id) = decode_advance_request(&ctx.params.data)?;
        let status = status.unwrap_or(STATUS_OK);

        let execute_fn = ctx
            .execute_fn
            .as_ref()
            .ok_or_else(|| HandlerError::Internal("execute_fn not available".into()))?;

        // §3.4 lost-error marker context (A.1 v1.10 + v1.13 / I-8).
        // `chain_id` is the trigger's, else freshly minted per §3.6 step 6 —
        // the same id this advance's dispatches then run under, so a marker
        // names a chain that exists. `step_index` is the original request ID
        // for both cases (A.1 v1.9 + v1.13 v1.14 pin) — using the
        // request id as the key makes idempotent re-binding under retry
        // actually idempotent.
        let chain_err = ChainErr {
            chain_id: ctx
                .bounds
                .as_ref()
                .and_then(|b| b.chain_id.clone())
                .unwrap_or_else(new_chain_id),
            request_id: ctx.request_id.clone(),
            step_index: ctx.request_id.clone(),
            author: ctx.author,
            caller_capability: ctx.capability_hash,
            handler_grant: ctx.handler_grant_hash,
            parent_bounds: ctx.bounds.clone(),
        };

        // STANDING-MODEL §4 O5: extend the reap-on-touch above to a sweep of
        // every tracked deadline-carrying join, not just the one this advance
        // touches — a standing join that goes silent while the peer stays
        // continuation-active must still self-heal, or it wedges forever and
        // never emits the `join_incomplete` marker a peer that DOES sweep
        // would. Throttled, no background timer; piggybacks on this advance's
        // own execute_fn/chain_err, mirroring Go's `maybeSweepJoins` call at
        // the top of `handleAdvance`.
        self.maybe_sweep_joins(execute_fn, &chain_err).await;

        let result = self
            .advance_at_path(
                execute_fn,
                &path,
                &result_bytes,
                status,
                round_id,
                &chain_err,
                &ctx.included,
                ctx.reactive_trigger,
            )
            .await;
        match &result {
            Ok(r) => tracing::debug!(
                request_id = %ctx.request_id,
                path = %path,
                status = r.status,
                "continuation advance: completed"
            ),
            Err(e) => tracing::debug!(
                request_id = %ctx.request_id,
                path = %path,
                error = %e,
                "continuation advance: error"
            ),
        }
        result
    }

    #[allow(clippy::too_many_arguments)] // advance plumbing: every arg is a distinct §3.6 input
    async fn advance_at_path(
        &self,
        execute_fn: &ExecuteFn,
        path: &str,
        result_bytes: &[u8],
        status: u32,
        round_id: Option<u64>,
        chain_err: &ChainErr,
        included: &HashMap<Hash, Entity>,
        reactive_trigger: bool,
    ) -> Result<HandlerResult, HandlerError> {
        // Read entity at path.
        //
        // ⛔ A continuation (or join) this peer cannot READ is `500`, never
        // `advancement_not_found` or a different reading of the path (K-41).
        let at_path = match self.location_index.lookup(path).await {
            Ok(Some(hash)) => match self.content_store.load(&hash).await {
                Ok(found) => found,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: the continuation",
                    ))
                }
            },
            Ok(None) => None,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:advance: the continuation",
                ))
            }
        };
        {
            if let Some(entity) = at_path {
                match entity.entity_type.as_str() {
                    "system/continuation" => {
                        return self
                            .advance_forward(
                                execute_fn,
                                path,
                                &entity,
                                result_bytes,
                                status,
                                chain_err,
                                included,
                                reactive_trigger,
                            )
                            .await;
                    }
                    "system/continuation/join" => {
                        return Ok(error_result(
                            STATUS_BAD_REQUEST,
                            "join_requires_slot_path",
                            "join continuations must be advanced via slot sub-path",
                        ));
                    }
                    _ => {} // fall through
                }
            }
        }

        // Check parent for join
        if let Some(slash_idx) = path.rfind('/') {
            let parent = &path[..slash_idx];
            let slot = &path[slash_idx + 1..];
            let parent_entity = match self.location_index.lookup(parent).await {
                Ok(Some(parent_hash)) => match self.content_store.load(&parent_hash).await {
                    Ok(found) => found,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            "system/continuation:advance: the join",
                        ))
                    }
                },
                Ok(None) => None,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: the join",
                    ))
                }
            };
            {
                if let Some(parent_entity) = parent_entity {
                    if parent_entity.entity_type == "system/continuation/join" {
                        return self
                            .advance_join_slot(
                                execute_fn,
                                parent,
                                slot,
                                &parent_entity,
                                result_bytes,
                                status,
                                round_id,
                                chain_err,
                            )
                            .await;
                    }
                }
            }
        }

        // Nothing found
        Ok(advancement_not_found())
    }

    /// EXTENSION-CONTINUATION §3.4: bind an informational lost-error
    /// marker (e.g. reason `"on_error_dispatch_failed"`, A.1 v1.10 — an
    /// `on_error` dispatch itself failed).
    ///
    /// Bind a `lost`-variant chain-error marker per EXTENSION-CONTINUATION
    /// v1.20 §3.10. Sender / originator side; chain dispatch was attempted
    /// but its outcome was not delivered back to the chain step.
    ///
    /// **`{reason}` value (v1.19 §3.10.5 single rule):** `{reason}` IS the
    /// `code` field of the failure description verbatim. Caller selects the
    /// code from the appropriate canonical home:
    /// - **Engine-internal failure** — EXTENSION-CONTINUATION Appendix A
    ///   (`CODE_ON_ERROR_DISPATCH_FAILED`, `CODE_MERGE_VALUE_NOT_MAP`, …)
    /// - **Response-derived failure** (downstream non-2xx) — `result.data.code`
    ///   from the response (e.g. `capability_denied` for 403, handler codes)
    /// - **Transport-level failure** (no response) — V7 §6.12
    ///   (`recv_timeout`, `connection_broken`, `protocol_error`)
    ///
    /// **Path scheme (v1.20 §3.10.1):**
    /// `/{local_peer_id}/system/runtime/chain-errors/lost/{chain_id}/{step_index}/{reason}/{marker_hash_hex}`
    /// where `{marker_hash_hex}` is the marker entity's own content hash in
    /// V7 §3.5 invariant-pointer hex form (66 chars, `00`-prefixed for ECFv1).
    /// Each distinct occurrence lands at its own path; the tree IS the event
    /// log. Redelivery dedupes naturally because the body's `timestamp`
    /// (captured at failure-origination per v1.20 §3.10.6) is identical on
    /// redelivery.
    ///
    /// **Timestamp-capture discipline (v1.20 §3.10.6):** the caller MUST
    /// pass `timestamp_ms` captured at failure-origination (when the failure
    /// was observed), NOT regenerated at this bind site. Same value across
    /// retries / redeliveries of the same logical event → bytes-identical
    /// body → genuine `tree:put` no-op. Re-occurrences (10 separate flaps)
    /// get distinct timestamps → distinct `content_hash` → 10 distinct paths.
    ///
    /// **Path safety (v1.19 §3.10.5):** `{reason}` is sanitized via
    /// `sanitize_reason_segment`; non-path-safe codes fall back to
    /// `unspecified_error` with the original code preserved in the body.
    ///
    /// **Mirror pointer (v1.20 §3.10.4):** when this lost marker mirrors a
    /// peer's `rejected` marker (the dispatched EXECUTE came back as a 403
    /// carrying `ErrorData.rejected_marker`), pass `rejected_marker_hash` so
    /// the body carries the cross-peer audit reference.
    ///
    /// **Observation sink only** — MUST NOT trigger advancement, retry, or
    /// any reactive behavior. Bind failure logs `tracing::warn!` per
    /// §3.10.8 visibility convention.
    async fn write_lost_error_marker(
        &self,
        ce: &ChainErr,
        failed_uri: &str,
        original_status: u32,
        reason: &str,
        timestamp_ms: u64,
        rejected_marker_hash: Option<Hash>,
    ) {
        self.write_lost_error_marker_ext(
            ce,
            failed_uri,
            original_status,
            reason,
            timestamp_ms,
            rejected_marker_hash,
            None,
            &[],
        )
        .await
    }

    /// STANDING-MODEL §4: the same lost-error marker as
    /// [`Self::write_lost_error_marker`], extended with the two fields a join-
    /// completion failure needs to be diagnosable (Go: `join_path`/
    /// `join_slots`, §6 R3 pin candidate) — which join and which slot(s) the
    /// failure names, distinct from `target_uri` (the join's dispatch
    /// *target*, not the join itself). `original_status` doubles as the
    /// targeted round number for `join_late` (mirrors Go's
    /// `bindJoinLateMarker`, which reuses the status slot rather than adding
    /// a fifth marker-body field for one reason code).
    #[allow(clippy::too_many_arguments)]
    async fn write_lost_error_marker_ext(
        &self,
        ce: &ChainErr,
        failed_uri: &str,
        original_status: u32,
        reason: &str,
        timestamp_ms: u64,
        rejected_marker_hash: Option<Hash>,
        join_path: Option<&str>,
        join_slots: &[String],
    ) {
        // v1.23 §3.4 A.1 self-collection: the binder is the collector, and the
        // sweep runs **before** this bind, not after. Sweeping afterwards would
        // let a marker whose ORIGINATION timestamp is already older than the
        // window — a redelivery of an old failure, legitimate under §3.10.6 —
        // be removed by the very call that wrote it, which reads from outside
        // as the write having silently failed. Throttled, so the dispatch path
        // does not carry a scan. (Same ordering and the same reason as Go's
        // `maybeCollectMarkers` in `advance.go`.)
        self.maybe_collect_markers().await;

        let safe_reason = sanitize_reason_segment(reason);
        // Both coordinates originate on the wire (`bounds.chain_id` and the
        // request id), so neither may name a path segment unvetted (§1.4 /
        // round-2 ruling 1). Sanitized once, ahead of the body, so a marker's
        // recorded coordinate always matches where it is actually bound.
        let chain_id_segment = entity_entity::sanitize_path_segment(
            &ce.chain_id,
            entity_entity::SENTINEL_UNSPECIFIED_CHAIN_ID,
        );
        let step_index_segment = entity_entity::sanitize_path_segment(
            &ce.step_index,
            entity_entity::SENTINEL_UNSPECIFIED_STEP_INDEX,
        );
        // §3.10.6 body fields. Reserved-across-both-kinds: reason, timestamp,
        // chain_id, step_index. Reserved on `lost`: target_uri (was
        // `failed_uri` in pre-v1.20 Rust), target_peer_id (best-effort
        // derived below), status (was `original_status`). Mirror body field
        // (when present): `rejected_marker_hash`.
        //
        // `chain_id`, `step_index`, and `code` hold the ORIGINALS (round-2
        // ruling 2) while the path holds the sanitized forms — the body is
        // the record, the path is an index. That split is what makes
        // collapsing a hostile coordinate lossless.
        let target_peer_id = peer_id_from_uri(failed_uri).unwrap_or_default();
        let mut body_fields = vec![
            (entity_ecf::text("chain_id"), entity_ecf::text(&ce.chain_id)),
            (entity_ecf::text("code"), entity_ecf::text(reason)),
            (entity_ecf::text("reason"), entity_ecf::text(&safe_reason)),
            (
                entity_ecf::text("status"),
                entity_ecf::integer(original_status as i64),
            ),
            (
                entity_ecf::text("step_index"),
                entity_ecf::text(&ce.step_index),
            ),
            (
                entity_ecf::text("target_peer_id"),
                entity_ecf::text(&target_peer_id),
            ),
            (entity_ecf::text("target_uri"), entity_ecf::text(failed_uri)),
            (
                entity_ecf::text("timestamp"),
                entity_ecf::integer(timestamp_ms as i64),
            ),
        ];
        if let Some(h) = rejected_marker_hash {
            body_fields.push((
                entity_ecf::text("rejected_marker_hash"),
                entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
            ));
        }
        if let Some(jp) = join_path {
            body_fields.push((entity_ecf::text("join_path"), entity_ecf::text(jp)));
        }
        if !join_slots.is_empty() {
            let arr: Vec<entity_ecf::Value> = join_slots.iter().map(entity_ecf::text).collect();
            body_fields.push((
                entity_ecf::text("join_slots"),
                entity_ecf::Value::Array(arr),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(body_fields));
        let entity = match Entity::new("system/runtime/chain-error-lost", data) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    chain_id = %ce.chain_id,
                    step_index = %ce.step_index,
                    reason = %safe_reason,
                    error = %e,
                    "F11/§3.10.8: lost-error marker entity build FAILED",
                );
                return;
            }
        };
        // §3.10.1 path scheme: terminal `{marker_hash_hex}` segment in V7
        // §3.5 invariant-pointer hex form (Hash::to_hex — 66 chars,
        // `00`-prefixed for ECFv1-SHA-256).
        let marker_path = format!(
            "/{}/system/runtime/chain-errors/lost/{}/{}/{}/{}",
            self.local_peer_id,
            chain_id_segment,
            step_index_segment,
            safe_reason,
            entity.content_hash.to_hex(),
        );
        match self.content_store.put(entity) {
            Ok(h) => {
                // W6 attribution (marker-proposal option (ii) security
                // bound): the bind is authorized by the HANDLER's own
                // grant (component authority — it cannot 403 under any
                // chain cap), while the advancing EXECUTE's cap rides
                // along as `caller_capability`, noted-not-authorizing.
                // The context write carries the split on the emit
                // pathway so attribution-persisting consumers (history's
                // W6 rule) record it; the binding itself is byte-
                // identical to a plain `set`.
                let bind_ctx = entity_store::ExecutionContext {
                    chain_id: Some(ce.chain_id.clone()),
                    author: ce.author,
                    caller_capability: ce.caller_capability,
                    request_id: Some(ce.request_id.clone()),
                    capability: ce.handler_grant,
                    handler_grant: ce.handler_grant,
                    handler_pattern: Some("system/continuation".to_string()),
                    operation: Some("advance".to_string()),
                    ..Default::default()
                };
                // Best-effort, as the failure it records is the answer the
                // caller gives: a marker that did not bind is logged at
                // error, never reported written.
                let cascade = self
                    .location_index
                    .set_async(&marker_path, h, bind_ctx)
                    .await;
                if let Err(e) = entity_handler::refused_as_store_error(&cascade, &marker_path) {
                    tracing::error!(
                        path = %marker_path,
                        error = %e,
                        "F11/§3.10.8: lost-error marker bind REFUSED",
                    );
                }
            }
            Err(e) => {
                tracing::warn!(
                    path = %marker_path,
                    error = %e,
                    "F11/§3.10.8: lost-error marker bind FAILED",
                );
            }
        }
    }

    /// §3.9 suspend: a causal advancement chain reached [`MAX_CHAIN_DEPTH`].
    /// Persist a `system/continuation/suspended` entity capturing the *pending*
    /// onward dispatch (target/operation/resource/params) so an operator
    /// `resume` can re-issue it — rooting `chain_depth` fresh (§3.7) — rather
    /// than losing the work, and **stop** the chain (do not dispatch). The
    /// suspend reason and the global depth ride the entity body for
    /// observability (§8 anchor 1: the suspension is attributable to the global
    /// depth). The write reuses the same W6 attribution + context-carrying
    /// emit path as the lost-error marker; it is best-effort — a failed persist
    /// still stops the runaway (the load-bearing half), it only costs the
    /// resume affordance.
    #[allow(clippy::too_many_arguments)]
    async fn suspend_for_chain_depth(
        &self,
        chain_err: &ChainErr,
        target: &str,
        operation: &str,
        resource: Option<&entity_capability::ResourceTarget>,
        params: &Entity,
        depth: u64,
    ) -> Result<HandlerResult, HandlerError> {
        let chain_id_segment = entity_entity::sanitize_path_segment(
            &chain_err.chain_id,
            entity_entity::SENTINEL_UNSPECIFIED_CHAIN_ID,
        );
        let suspended_path = format!(
            "/{}/system/continuation/suspended/{}",
            self.local_peer_id, chain_id_segment,
        );

        // `system/continuation/suspended` body — the shape `decode_suspended`
        // reads (target/operation/resource/params), plus `reason`/`chain_id`/
        // `chain_depth` for observation (decode ignores the extras).
        let mut body = vec![
            (
                entity_ecf::text("chain_depth"),
                entity_ecf::integer(depth as i64),
            ),
            (
                entity_ecf::text("chain_id"),
                entity_ecf::text(&chain_err.chain_id),
            ),
            (entity_ecf::text("operation"), entity_ecf::text(operation)),
            (
                entity_ecf::text("params"),
                entity_ecf::Value::Bytes(params.data.clone()),
            ),
            (
                entity_ecf::text("reason"),
                entity_ecf::text(CODE_BOUNDS_EXCEEDED),
            ),
            (entity_ecf::text("target"), entity_ecf::text(target)),
        ];
        if let Some(rt) = resource {
            let targets_arr: Vec<entity_ecf::Value> =
                rt.targets.iter().map(entity_ecf::text).collect();
            let mut rf = vec![(
                entity_ecf::text("targets"),
                entity_ecf::Value::Array(targets_arr),
            )];
            if !rt.exclude.is_empty() {
                let exclude_arr: Vec<entity_ecf::Value> =
                    rt.exclude.iter().map(entity_ecf::text).collect();
                rf.push((
                    entity_ecf::text("exclude"),
                    entity_ecf::Value::Array(exclude_arr),
                ));
            }
            body.push((entity_ecf::text("resource"), entity_ecf::Value::Map(rf)));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(body));

        // ⛔ The answer names `suspended_at`, so a suspension that did not
        // land is not answered as one: a refused bind is that refusal's pair,
        // a refused body `500`/`507`. The chain is stopped either way — this
        // returns before any dispatch.
        match Entity::new("system/continuation/suspended", data) {
            Ok(entity) => match self.content_store.put(entity) {
                Ok(h) => {
                    let bind_ctx = entity_store::ExecutionContext {
                        chain_id: Some(chain_err.chain_id.clone()),
                        author: chain_err.author,
                        caller_capability: chain_err.caller_capability,
                        request_id: Some(chain_err.request_id.clone()),
                        capability: chain_err.handler_grant,
                        handler_grant: chain_err.handler_grant,
                        handler_pattern: Some("system/continuation".to_string()),
                        operation: Some("advance".to_string()),
                        ..Default::default()
                    };
                    let cascade = self
                        .location_index
                        .set_async(&suspended_path, h, bind_ctx)
                        .await;
                    if let Some(refused) = entity_handler::write_refusal_result(
                        &cascade,
                        "system/continuation: the §3.9 suspension (chain still stopped)",
                    ) {
                        return Ok(refused);
                    }
                    tracing::info!(
                        chain_id = %chain_err.chain_id,
                        chain_depth = depth,
                        suspended_path = %suspended_path,
                        "§3.9: chain_depth exceeded — continuation SUSPENDED (chain stopped)"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        chain_id = %chain_err.chain_id,
                        error = %e,
                        "§3.9 suspend: suspended-entity put FAILED (chain still stopped)"
                    );
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation: the §3.9 suspension (chain still stopped)",
                    ));
                }
            },
            Err(e) => {
                tracing::warn!(
                    chain_id = %chain_err.chain_id,
                    error = %e,
                    "§3.9 suspend: suspended-entity build FAILED (chain still stopped)"
                );
            }
        }

        Ok(suspended_result(CODE_BOUNDS_EXCEEDED, &suspended_path))
    }

    #[allow(clippy::too_many_arguments)] // advance plumbing: every arg is a distinct §3.6 input
    async fn advance_forward(
        &self,
        execute_fn: &ExecuteFn,
        path: &str,
        cont_entity: &Entity,
        result_bytes: &[u8],
        status: u32,
        chain_err: &ChainErr,
        included: &HashMap<Hash, Entity>,
        reactive_trigger: bool,
    ) -> Result<HandlerResult, HandlerError> {
        let cont = decode_continuation(cont_entity)?;

        // Error path: if status >= 400 and on_error is set. Per
        // CONTINUATION §3.5, `on_error` is a `system/delivery-spec`;
        // dispatch target = spec.uri, operation = spec.operation. The
        // on_error URI is the sink path — sink handlers (typically
        // `system/inbox/...`) require a `resource` to write to. Pass
        // the on_error URI as the explicit resource so the sink handler
        // stores the error payload at that path. Without this, the
        // child invocation inherits no resource and the sink rejects
        // with 400 `invalid_params` (CROSS-IMPL onerror_routed WARN —
        // entries did not land at the sink).
        if status >= 400 {
            if let Some(on_error) = &cont.on_error {
                let params_entity = Entity::new("primitive/any", result_bytes.to_vec())
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let dispatch_cap = match self
                    .resolve_dispatch_capability(&cont.dispatch_capability)
                    .await
                {
                    Ok(cap) => cap,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            "system/continuation:advance: the dispatch capability",
                        ))
                    }
                };
                let sink_resource = entity_capability::ResourceTarget {
                    targets: vec![on_error.uri.clone()],
                    exclude: Vec::new(),
                };
                let opts = ExecuteOptions {
                    resource: Some(sink_resource),
                    capability: dispatch_cap,
                    ..Default::default()
                };
                let oe_result = execute_fn(
                    on_error.uri.clone(),
                    on_error.operation.clone(),
                    params_entity,
                    opts,
                )
                .await;
                // §3.4 A.1: on_error is best-effort (its result is not
                // propagated). If the compensation delivery itself failed,
                // record an observation marker — no control-flow change.
                let oe_failed = match &oe_result {
                    Err(_) => true,
                    Ok(r) => r.status >= 400,
                };
                if oe_failed {
                    // v1.19 Appendix A engine code. v1.20 §3.10.6 timestamp
                    // captured at failure-origination (here — the on_error
                    // delivery itself failed).
                    let ts = capture_failure_timestamp_ms();
                    self.write_lost_error_marker(
                        chain_err,
                        &on_error.uri,
                        status,
                        CODE_ON_ERROR_DISPATCH_FAILED,
                        ts,
                        None,
                    )
                    .await;
                }
                if let Some(refusal) = self.handle_remaining_executions(path).await? {
                    return Ok(refusal);
                }
                return Ok(advancement_result(true));
            }
        }

        // Normal path: transform + assemble + dispatch.
        // `transformed` is the post-extract/select/transform_ops value —
        // the single value BOTH dispatch-mode params assembly and the
        // `*_extract` EXECUTE-field resolution operate on (§2.2, §3.6).
        let transformed = apply_transform(result_bytes, &cont.result_transform, included)?;
        // EXTENSION-CONTINUATION v1.16 §3.6 Step 2: Merge dispatch-mode.
        // When `result_merge` is true, shallow-union the post-transform map
        // value into static `params` (result keys win on collision). A
        // non-map value degrades to static-only params and binds a
        // `merge_value_not_map` lost-error marker (§3.4).
        let (dispatch_params, merge_degraded) = if cont.result_merge {
            assemble_params_merge(&cont.params, &transformed)?
        } else {
            (
                assemble_params(&cont.params, &cont.result_field, &transformed)?,
                false,
            )
        };
        if merge_degraded {
            // v1.19 Appendix A engine code; v1.20 §3.10.6 timestamp captured
            // at failure-origination (here — the merge degraded at assembly).
            let ts = capture_failure_timestamp_ms();
            self.write_lost_error_marker(
                chain_err,
                &cont.target,
                400,
                CODE_MERGE_VALUE_NOT_MAP,
                ts,
                None,
            )
            .await;
        }

        let params_entity = Entity::new("primitive/any", dispatch_params)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // §3.6 step 3: resolve dynamic EXECUTE fields from the transform,
        // falling back to the static values on the continuation entity.
        // The navigated value is the post-pipeline value (best-effort: a
        // non-map / decode failure leaves every field at its static
        // default via resolve_or_default).
        let post_value: ciborium::Value =
            ciborium::from_reader(transformed.as_slice()).unwrap_or(ciborium::Value::Null);
        let (target_x, operation_x, resource_x) = match &cont.result_transform {
            Some(t) => (
                t.target_extract.clone(),
                t.operation_extract.clone(),
                t.resource_extract.clone(),
            ),
            None => (None, None, None),
        };
        let dispatch_target = resolve_or_default(&post_value, &target_x, &cont.target);
        let dispatch_operation = resolve_or_default(&post_value, &operation_x, &cont.operation);
        let dispatch_resource =
            resolve_or_default_resource(&post_value, &resource_x, &cont.resource);

        // W9: dispatch_capability is required for dispatching continuations.
        // The continuation handler's own grant is only for managing continuation
        // entities — it MUST NOT be used as fallback dispatch authority.
        let dispatch_cap = match self
            .resolve_dispatch_capability(&cont.dispatch_capability)
            .await
        {
            Ok(Some(cap)) => Some(cap),
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:advance: the dispatch capability",
                ))
            }
            Ok(None) => {
                tracing::warn!(
                    path = %path,
                    target = %cont.target,
                    "continuation: missing dispatch_capability, cannot dispatch"
                );
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "missing_dispatch_capability",
                    "continuation must have dispatch_capability to dispatch",
                ));
            }
        };

        // §3.6 step 6 bounds — inherit chain identity + causal depth (§4/§5).
        // Computed once so the §3.9 depth brake can inspect it before dispatch.
        let child_bounds = dispatch_bounds(chain_err);

        // §3.9 depth brake: a causal advancement chain that would dispatch past
        // MAX_CHAIN_DEPTH is SUSPENDED, not dispatched — the runaway (§1) stops
        // globally, because `chain_depth` is inherited across the wire (§4), so
        // the value tested is the global count, not a per-peer counter. TTL/
        // budget refill never resets it (§6.2); an operator `resume` roots it
        // fresh (§3.7). This is the cross-peer termination guarantee the NETWORK
        // Amendment-12 ping-pong needs — the direct end-to-end proof of the fix.
        if let Some(depth) = child_bounds.as_ref().and_then(|b| b.chain_depth) {
            if depth > MAX_CHAIN_DEPTH {
                // §3.10.2 lost marker — the brake's own bind, gated on the
                // reactive-trigger path. Two ways an advance reaches this brake,
                // and only one has a caller that will surface the 429:
                //   • Synchronous forward dispatch (`reactive_trigger == false`):
                //     the *caller* advance forward-dispatched into this one and
                //     observes `suspend_for_chain_depth`'s `429 bounds_exceeded`
                //     as a non-2xx forward-dispatch result — it binds the marker
                //     via the §3.10.2 path below (line ~999). Self-binding here
                //     too would double-bind, so we must NOT.
                //   • Reactive delivery (`reactive_trigger == true`, the live cb2
                //     inbox-receive self-delivery loop): this advance was reached
                //     by delivery, its 429 return goes to the delivery layer, and
                //     the delivery layer binds no chain marker. The 429 outcome is
                //     LOST — so the brake MUST self-record the marker here, else
                //     cb2's observable (a `bounds_exceeded` marker under the lost
                //     sink) never surfaces. This is the inbox-path half the
                //     synchronous unit test could not exercise (core-go gate).
                if reactive_trigger {
                    let ts = capture_failure_timestamp_ms();
                    self.write_lost_error_marker(
                        chain_err,
                        &dispatch_target,
                        STATUS_RATE_LIMITED,
                        CODE_BOUNDS_EXCEEDED,
                        ts,
                        None,
                    )
                    .await;
                }
                return self
                    .suspend_for_chain_depth(
                        chain_err,
                        &dispatch_target,
                        &dispatch_operation,
                        dispatch_resource.as_ref(),
                        &params_entity,
                        depth,
                    )
                    .await;
            }
        }

        // The forward failure's `on_error` delivery runs on the same
        // `dispatch_capability` (CONTINUATION §3.4's error-path mechanics).
        let on_error_cap = dispatch_cap.clone();
        let opts = ExecuteOptions {
            resource: dispatch_resource,
            capability: dispatch_cap,
            deliver_to: cont.deliver_to.clone(),
            request_id: None,
            bounds: child_bounds,
            included: Vec::new(),
            // The continuation's own onward chain dispatch is never a reactive
            // delivery trigger — the marker tags only the deliverer's advance.
            reactive_trigger: false,
        };

        tracing::debug!(
            path = %path,
            target = %dispatch_target,
            operation = %dispatch_operation,
            static_target = %cont.target,
            result_field = ?cont.result_field,
            has_deliver_to = cont.deliver_to.is_some(),
            "continuation: dispatching to target"
        );

        match execute_fn(
            dispatch_target.clone(),
            dispatch_operation.clone(),
            params_entity,
            opts,
        )
        .await
        {
            Ok(result) => {
                tracing::debug!(
                    path = %path,
                    target = %dispatch_target,
                    status = result.status,
                    "continuation: dispatch completed"
                );
                // EXTENSION-CONTINUATION §3.10.2 v1.19 (lost variant,
                // response-derived failure): no-`on_error` forward dispatch
                // non-2xx records a lost-error marker. `{reason}` is
                // `result.data.code` verbatim (v1.19 §3.10.5 single rule —
                // replaces v1.18 invented `forward_dispatch_non2xx`).
                // Cap-rejection mirror (v1.20 §3.10.4): if the response
                // carries `ErrorData.rejected_marker`, body field
                // `rejected_marker_hash` mirrors the receiver-side marker.
                // ⛔ **v1.33: a forward step's own non-2xx reaches its
                // `on_error` `[MUST]`**, best-effort; a marker binds only when
                // nothing handles it (the forward-failure proposal, DRAFT 1).
                // This had `on_error` mean *handled* and told no one: neither a
                // delivery nor a marker.
                if result.status >= 400 {
                    if let Some(on_error) = &cont.on_error {
                        self.deliver_forward_failure(
                            execute_fn,
                            on_error,
                            on_error_cap.clone(),
                            chain_err,
                            result.status,
                            &result.result,
                        )
                        .await;
                    }
                }
                if result.status >= 400 && cont.on_error.is_none() {
                    let reason = read_result_code(&result.result.data)
                        .unwrap_or_else(|| CODE_PROTOCOL_ERROR.to_string());
                    let mirror = entity_protocol::extract_rejected_marker(&result.result);
                    let ts = capture_failure_timestamp_ms();
                    self.write_lost_error_marker(
                        chain_err,
                        &dispatch_target,
                        result.status,
                        &reason,
                        ts,
                        mirror,
                    )
                    .await;
                }
                if let Some(refusal) = self.handle_remaining_executions(path).await? {
                    return Ok(refusal);
                }
                Ok(advancement_result(true))
            }
            Err(e) => {
                // EXTENSION-CONTINUATION v1.10 §3.4 + v1.17 §2.2: forward
                // dispatch is fire-and-forget — a delivered EXECUTE that the
                // target handler rejects is a COMPLETED forward dispatch, not
                // a propagated Err. The handler's validation error reaches us
                // here as Err(HandlerError) (rather than Ok(error_result(...)))
                // because some receivers signal handler-level errors via the
                // typed-error channel; the two surfaces are semantically the
                // same: "delivered, handler signaled non-2xx". Convert to the
                // completed-dispatch shape so advance returns 200 and the
                // §2.2 best-effort totality is preserved (notably for
                // `deref_included` misses whose unresolved bytes downstream
                // handlers will reject — exactly the
                // `deref_included_miss_noop` cross-impl validator gate).
                //
                // True delivery/processing failures (network errors, transport
                // panics, etc.) are not currently distinguished from
                // handler-level Errs at this layer. If that becomes load-
                // bearing, factor the dispatch-failure classification through
                // a typed channel rather than reading magic into HandlerError
                // variants here.
                tracing::debug!(
                    path = %path,
                    target = %dispatch_target,
                    error = %e,
                    "continuation: dispatched handler returned Err; treating as completed forward dispatch (v1.10 §3.4)"
                );
                // §3.10.2 v1.19 transport-level failure: `{reason}` is from
                // V7 §6.12. HandlerError variants don't carry typed transport
                // info, so we classify Internal by string-match; InvalidParams
                // and NotSupported remain as handler-side codes (delivered
                // EXECUTE that the receiver rejected for shape reasons).
                //
                // Checked against 0.8.2.7's §3.3 code-slot sweep and NOT swept:
                // `reason` is V7 §6.12's transport-failure vocabulary written
                // into a §3.10.2 lost-error MARKER, not a `result.data.code` on
                // the wire. Different field, different closed set — §3.3's rows
                // do not reach it, and renaming this to `unsupported_operation`
                // would put a status-code vocabulary into a reason field.
                let reason: &str = match &e {
                    HandlerError::InvalidParams(_) => "invalid_params",
                    HandlerError::NotSupported(_) => "not_supported",
                    HandlerError::Internal(s) => classify_transport_failure(s),
                };
                match &cont.on_error {
                    // v1.33, on the typed-error surface of the same fact.
                    Some(on_error) => {
                        self.deliver_forward_failure(
                            execute_fn,
                            on_error,
                            on_error_cap,
                            chain_err,
                            400,
                            &entity_handler::error_entity(reason, &e.to_string()),
                        )
                        .await;
                    }
                    None => {
                        let ts = capture_failure_timestamp_ms();
                        self.write_lost_error_marker(
                            chain_err,
                            &dispatch_target,
                            400,
                            reason,
                            ts,
                            None,
                        )
                        .await;
                    }
                }
                if let Some(refusal) = self.handle_remaining_executions(path).await? {
                    return Ok(refusal);
                }
                Ok(advancement_result(true))
            }
        }
    }

    /// v1.33: deliver a forward step's own failure to its `on_error`, as a
    /// `system/inbox/delivery` `{original_request_id, status, result}` with
    /// the sink as the resource, on the continuation's `dispatch_capability`.
    /// Best-effort; a delivery that fails binds A.1's marker — so a forward
    /// failure is observed once, never by both and never by neither.
    async fn deliver_forward_failure(
        &self,
        execute_fn: &ExecuteFn,
        on_error: &DeliverySpec,
        capability: Option<Entity>,
        chain_err: &ChainErr,
        status: u32,
        result: &Entity,
    ) {
        let result_data: ciborium::Value =
            ciborium::from_reader(result.data.as_slice()).unwrap_or(ciborium::Value::Null);
        // `result` is typed `core/entity`, so it carries the wrapper.
        let delivery = Entity::new(
            entity_types::TYPE_INBOX_DELIVERY,
            entity_ecf::to_ecf(&ciborium::Value::Map(vec![
                (
                    entity_ecf::text("original_request_id"),
                    entity_ecf::text(&chain_err.request_id),
                ),
                (
                    entity_ecf::text("result"),
                    ciborium::Value::Map(vec![
                        (
                            entity_ecf::text("content_hash"),
                            ciborium::Value::Bytes(result.content_hash.to_bytes().to_vec()),
                        ),
                        (entity_ecf::text("data"), result_data),
                        (
                            entity_ecf::text("type"),
                            entity_ecf::text(&result.entity_type),
                        ),
                    ]),
                ),
                (
                    entity_ecf::text("status"),
                    entity_ecf::integer(status as i64),
                ),
            ])),
        );
        let delivered = match delivery {
            Ok(params) => {
                let opts = ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![on_error.uri.clone()],
                        exclude: Vec::new(),
                    }),
                    capability,
                    ..Default::default()
                };
                match execute_fn(
                    on_error.uri.clone(),
                    on_error.operation.clone(),
                    params,
                    opts,
                )
                .await
                {
                    Ok(r) => r.status < 400,
                    Err(_) => false,
                }
            }
            Err(_) => false,
        };
        if !delivered {
            let ts = capture_failure_timestamp_ms();
            self.write_lost_error_marker(
                chain_err,
                &on_error.uri,
                status,
                CODE_ON_ERROR_DISPATCH_FAILED,
                ts,
                None,
            )
            .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn advance_join_slot(
        &self,
        execute_fn: &ExecuteFn,
        parent_path: &str,
        slot_name: &str,
        _join_entity: &Entity,
        result_bytes: &[u8],
        status: u32,
        round_id: Option<u64>,
        chain_err: &ChainErr,
    ) -> Result<HandlerResult, HandlerError> {
        // Acquire per-path lock
        let lock = self.get_join_lock(parent_path).await;
        let _guard = lock.lock().await;

        // Re-read join entity under lock. A failed read is `500 storage_error`.
        let join_hash = match self.location_index.lookup(parent_path).await {
            Ok(h) => h.ok_or_else(|| HandlerError::Internal("join entity disappeared".into()))?,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:advance: the join",
                ))
            }
        };
        let join_entity = match self.content_store.load(&join_hash).await {
            Ok(e) => e.ok_or_else(|| HandlerError::Internal("join entity not in store".into()))?,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:advance: the join",
                ))
            }
        };
        let mut join = decode_join(&join_entity)?;
        self.note_join_path(parent_path, &join).await;

        // Validate slot is expected
        if !join.expected.contains(&slot_name.to_string()) {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "unexpected_slot",
                &format!("slot '{}' not in expected list", slot_name),
            ));
        }

        let now_ms = capture_failure_timestamp_ms();

        // STANDING-MODEL §4 mechanism 2, reap-on-touch: if the PREVIOUS round
        // blew its deadline while nothing was touching this join, fail it
        // here before accumulating. Without this, the arriving slot would be
        // counted into a dead round and the join would stay one slot short
        // forever — the wedge §4 exists to close. This is the narrowest,
        // cheapest reap (this join, this touch); O5's `maybe_sweep_joins`
        // (called from `handle_advance`) extends the same policy to every
        // OTHER tracked deadline-carrying join on any continuation advance,
        // so a standing join that goes silent still self-heals off somebody
        // else's traffic.
        if join_round_incomplete(&join, now_ms) {
            self.reap_join_round(execute_fn, parent_path, join.clone(), chain_err, now_ms)
                .await;
            // Re-read: the reap rebound (or deleted) the join.
            let join_hash2 = match self.location_index.lookup(parent_path).await {
                Ok(Some(h)) => h,
                Ok(None) => return Ok(advancement_not_found()),
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: the join",
                    ))
                }
            };
            let join_entity2 = match self.content_store.load(&join_hash2).await {
                Ok(e) => {
                    e.ok_or_else(|| HandlerError::Internal("join entity not in store".into()))?
                }
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: the join",
                    ))
                }
            };
            join = decode_join(&join_entity2)?;
        }

        // STANDING-MODEL §4.1 straggler guard (MUST): a slot advance
        // targeting a round that is no longer current — a straggler from an
        // abandoned (or already-fired) round — MUST NOT be admitted.
        // Admitting it stitches two generations into one boundary hash:
        // wrong, deterministic-looking, reproducible. Checked HERE, after
        // the reap re-read above, so `join.round_id` is the current
        // generation (the reap may have advanced it). Additive: only a
        // deadline-carrying join turns rounds over, and only a slot that
        // opted in by tagging `round_id` is checked — an untagged advance is
        // admitted exactly as before §4.1.
        if let Some(rid) = round_id {
            if join.completion_deadline_ms.is_some() && rid != join.round_id {
                self.write_lost_error_marker_ext(
                    chain_err,
                    &join.target,
                    rid as u32,
                    CODE_JOIN_LATE,
                    now_ms,
                    None,
                    Some(parent_path),
                    std::slice::from_ref(&slot_name.to_string()),
                )
                .await;
                return Ok(join_slot_dropped_stale(slot_name, rid, join.round_id));
            }
        }

        // Accumulate result. §4 mechanism 1: remember a slot that arrived
        // carrying an error — sparse, so an all-good round never grows
        // `received_status` and its entity bytes are unchanged from pre-§4.
        let mut received = join.received.clone();
        received.insert(slot_name.to_string(), result_bytes.to_vec());
        let mut received_status = join.received_status.clone();
        if !(200..300).contains(&status) {
            received_status.insert(slot_name.to_string(), status);
        } else {
            received_status.remove(slot_name);
        }
        // Arm the round clock on its first slot (only where a deadline could
        // ever consume it) — never on install/reset, so an idle standing
        // join with no traffic never emits a marker.
        let round_started_ms = join
            .round_started_ms
            .or(join.completion_deadline_ms.and(Some(now_ms)));

        // Check if all slots are filled
        let remaining: Vec<String> = join
            .expected
            .iter()
            .filter(|e| !received.contains_key(*e))
            .cloned()
            .collect();

        if remaining.is_empty() {
            // All slots received — aggregate and dispatch. §4 mechanism 1:
            // the barrier completes even with an error slot (a delivered
            // non-2xx FILLS its slot); record the round as observably failed
            // BEFORE dispatching, so the observation exists whether or not
            // the target rejects. The dispatch still carries the error
            // payload through untouched — it is the target (a determinism-
            // critical stitch) that MUST reject an error slot, not the join.
            let errored = join_error_slots(&join.expected, &received_status);
            if !errored.is_empty() {
                self.write_lost_error_marker_ext(
                    chain_err,
                    &join.target,
                    0,
                    CODE_JOIN_ERROR_SLOT,
                    now_ms,
                    None,
                    Some(parent_path),
                    &errored,
                )
                .await;
            }

            let aggregated = encode_received_map(&received);

            // Build continuation data from join's dispatch fields
            let cont = ContinuationData {
                target: join.target.clone(),
                operation: join.operation.clone(),
                resource: join.resource.clone(),
                params: join.params.clone(),
                result_field: join.result_field.clone(),
                result_merge: false,
                result_transform: None,
                on_error: join.on_error.clone(),
                deliver_to: join.deliver_to.clone(),
                remaining_executions: join.remaining_executions,
                dispatch_capability: join.dispatch_capability,
            };

            let params = assemble_params(&cont.params, &cont.result_field, &aggregated)?;
            let params_entity = Entity::new("primitive/any", params)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;

            // W9: dispatch_capability required for join dispatch
            let dispatch_cap = match self
                .resolve_dispatch_capability(&cont.dispatch_capability)
                .await
            {
                Ok(Some(cap)) => Some(cap),
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: the dispatch capability",
                    ))
                }
                Ok(None) => {
                    tracing::warn!(
                        parent_path = %parent_path,
                        target = %cont.target,
                        "continuation join: missing dispatch_capability, cannot dispatch"
                    );
                    return Ok(advancement_result(false));
                }
            };

            let opts = ExecuteOptions {
                resource: cont.resource.clone(),
                capability: dispatch_cap,
                deliver_to: cont.deliver_to.clone(),
                request_id: None,
                // Join-slot forward dispatch also inherits chain identity +
                // causal depth (§4). The barrier fires at most once per round
                // and a standing join resets, so the runaway shape lives on the
                // forward chain (braked in `advance_forward`); the join simply
                // propagates the depth so a chain that passes through it stays
                // globally counted.
                bounds: dispatch_bounds(chain_err),
                included: Vec::new(),
                reactive_trigger: false,
            };

            let join_before_reset = JoinData {
                received,
                received_status,
                round_started_ms,
                ..join
            };

            match execute_fn(
                cont.target.clone(),
                cont.operation.clone(),
                params_entity,
                opts,
            )
            .await
            {
                Ok(_) => {
                    self.finish_join_round(parent_path, join_before_reset)
                        .await?;
                    Ok(advancement_result(true))
                }
                Err(e) => {
                    // Check on_error before propagating. Per CONTINUATION
                    // §3.5: on_error is a delivery-spec; target = uri,
                    // operation = spec.operation. Pass the URI as resource
                    // so the sink handler (typically inbox) writes the
                    // error payload at the sink path — see the sibling
                    // forward-path fix for rationale.
                    if let Some(on_error) = &cont.on_error {
                        let error_params = Entity::new("primitive/any", aggregated.clone())
                            .map_err(|e| HandlerError::Internal(e.to_string()))?;
                        let dispatch_cap = match self
                            .resolve_dispatch_capability(&cont.dispatch_capability)
                            .await
                        {
                            Ok(cap) => cap,
                            Err(e) => {
                                return Ok(entity_handler::store_refusal_result(
                                    &e,
                                    "system/continuation:advance: the dispatch capability",
                                ))
                            }
                        };
                        let sink_resource = entity_capability::ResourceTarget {
                            targets: vec![on_error.uri.clone()],
                            exclude: Vec::new(),
                        };
                        let error_opts = ExecuteOptions {
                            resource: Some(sink_resource),
                            capability: dispatch_cap,
                            ..Default::default()
                        };
                        let oe_result = execute_fn(
                            on_error.uri.clone(),
                            on_error.operation.clone(),
                            error_params,
                            error_opts,
                        )
                        .await;
                        // §3.4 A.1: best-effort compensation. If the
                        // on_error delivery itself failed, record an
                        // observation marker — no control-flow change.
                        let oe_failed = match &oe_result {
                            Err(_) => true,
                            Ok(r) => r.status >= 400,
                        };
                        if oe_failed {
                            // v1.19 Appendix A engine code. v1.20 §3.10.6
                            // timestamp captured at failure-origination.
                            let ts = capture_failure_timestamp_ms();
                            self.write_lost_error_marker(
                                chain_err,
                                &on_error.uri,
                                500,
                                CODE_ON_ERROR_DISPATCH_FAILED,
                                ts,
                                None,
                            )
                            .await;
                        }
                        self.finish_join_round(parent_path, join_before_reset)
                            .await?;
                        Ok(advancement_result(true))
                    } else {
                        Err(e)
                    }
                }
            }
        } else {
            // Not all slots: update join with accumulated received
            let updated = JoinData {
                received,
                received_status,
                round_started_ms,
                ..join
            };
            self.store_join(parent_path, &updated).await?;

            // Return partial result
            let remaining_arr: Vec<entity_ecf::Value> =
                remaining.iter().map(entity_ecf::text).collect();
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("slot"), entity_ecf::text(slot_name)),
                (
                    entity_ecf::text("remaining"),
                    entity_ecf::Value::Array(remaining_arr),
                ),
            ]));
            let result = Entity::new("system/continuation/join-slot-result", data)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            Ok(HandlerResult {
                status: STATUS_OK,
                result,
                included: std::collections::HashMap::new(),
            })
        }
    }

    /// STANDING-MODEL §4 / EXTENSION-CONTINUATION §3.3: age a join after a
    /// round fires (or is abandoned / fire-partialed) — decrement a counted
    /// join (deleting it at zero) or reset a standing one for the next
    /// round. Shared across the slot-driven fire, the on_error fire, and the
    /// deadline-driven abandon/fire-partial paths so all four age the join
    /// identically (a fire-partial that skipped this would let a counted
    /// join fire more times than it was installed for).
    ///
    /// ⛔ A join this peer could not READ, or an unbind the pipeline refused,
    /// is `Err` and ends nothing: the body stays, the retention stays held.
    async fn finish_join_round(
        &self,
        parent_path: &str,
        join: JoinData,
    ) -> Result<(), HandlerError> {
        match join.remaining_executions {
            Some(n) if n <= 1 => {
                let bound = self
                    .location_index
                    .lookup(parent_path)
                    .await
                    .map_err(|e| join_storage_error(parent_path, &e))?;
                let (_, cascade) = self
                    .location_index
                    .remove_async(parent_path, entity_store::ExecutionContext::default())
                    .await;
                entity_handler::refused_as_store_error(&cascade, parent_path)
                    .map_err(|e| join_storage_error(parent_path, &e))?;
                if let Some(hash) = bound {
                    self.content_store.remove(&hash);
                }
                // The authority ends here: release its retention (companion item 20).
                self.retentions.release_bound_at(parent_path);
            }
            Some(n) => {
                let mut updated = reset_join_round(join);
                updated.remaining_executions = Some(n - 1);
                self.store_join(parent_path, &updated).await?;
            }
            None => {
                let updated = reset_join_round(join);
                self.store_join(parent_path, &updated).await?;
            }
        }
        Ok(())
    }

    /// STANDING-MODEL §4 mechanism 2: apply the completion policy to a join
    /// whose round has exceeded its deadline with slots still missing.
    /// Caller MUST hold the join lock (this reads-decides-rebinds).
    async fn reap_join_round(
        &self,
        execute_fn: &ExecuteFn,
        parent_path: &str,
        join: JoinData,
        chain_err: &ChainErr,
        now_ms: u64,
    ) {
        let missing = join_missing_slots(&join);
        if join.on_incomplete.as_deref() == Some("fire-partial") {
            self.fire_partial_round(execute_fn, parent_path, join, &missing, chain_err)
                .await;
            return;
        }
        // abandon (default): the round failed and says so.
        self.write_lost_error_marker_ext(
            chain_err,
            &join.target,
            0,
            CODE_JOIN_INCOMPLETE,
            now_ms,
            None,
            Some(parent_path),
            &missing,
        )
        .await;
        if let Err(e) = self.finish_join_round(parent_path, join).await {
            tracing::warn!(
                parent_path = %parent_path,
                error = %e,
                "STANDING-MODEL §4: join round reset FAILED after abandon — join may wedge",
            );
        }
    }

    /// STANDING-MODEL §4 mechanism 2 (opt-in): fire the target with the
    /// partial `received` plus an explicit `incomplete` marker naming the
    /// missing slots, riding IN the assembled params next to the slot values
    /// (not beside them) — a target that opted into fire-partial and then
    /// ignores the marker has chosen partial input by that choice. Best-
    /// effort: an assembly or dispatch failure logs and still ages the join,
    /// matching Go's `firePartialRound`.
    async fn fire_partial_round(
        &self,
        execute_fn: &ExecuteFn,
        parent_path: &str,
        join: JoinData,
        missing: &[String],
        chain_err: &ChainErr,
    ) {
        let aggregated =
            encode_received_map_with_incomplete(&join.received, missing, &join.expected);
        let cont = ContinuationData {
            target: join.target.clone(),
            operation: join.operation.clone(),
            resource: join.resource.clone(),
            params: join.params.clone(),
            result_field: join.result_field.clone(),
            result_merge: false,
            result_transform: None,
            on_error: join.on_error.clone(),
            deliver_to: join.deliver_to.clone(),
            remaining_executions: join.remaining_executions,
            dispatch_capability: join.dispatch_capability,
        };
        match assemble_params(&cont.params, &cont.result_field, &aggregated) {
            Ok(params) => match Entity::new("primitive/any", params) {
                Ok(params_entity) => 'fire: {
                    // Best-effort, as every failure here is: a capability that
                    // cannot be READ is logged and nothing is dispatched
                    // without it; the join still ages (K-41).
                    let dispatch_cap = match self
                        .resolve_dispatch_capability(&cont.dispatch_capability)
                        .await
                    {
                        Ok(cap) => cap,
                        Err(e) => {
                            tracing::warn!(parent_path = %parent_path, error = %e, "STANDING-MODEL §4: fire-partial dispatch capability unreadable, not dispatched");
                            break 'fire;
                        }
                    };
                    let opts = ExecuteOptions {
                        resource: cont.resource.clone(),
                        capability: dispatch_cap,
                        deliver_to: cont.deliver_to.clone(),
                        bounds: dispatch_bounds(chain_err),
                        reactive_trigger: false,
                        ..Default::default()
                    };
                    if let Err(e) = execute_fn(
                        cont.target.clone(),
                        cont.operation.clone(),
                        params_entity,
                        opts,
                    )
                    .await
                    {
                        tracing::warn!(parent_path = %parent_path, error = %e, "STANDING-MODEL §4: fire-partial dispatch FAILED");
                    }
                }
                Err(e) => {
                    tracing::warn!(parent_path = %parent_path, error = %e, "STANDING-MODEL §4: fire-partial params entity build FAILED");
                }
            },
            Err(e) => {
                tracing::warn!(parent_path = %parent_path, error = %e, "STANDING-MODEL §4: fire-partial params assembly FAILED");
            }
        }
        if let Err(e) = self.finish_join_round(parent_path, join).await {
            tracing::warn!(
                parent_path = %parent_path,
                error = %e,
                "STANDING-MODEL §4: join round reset FAILED after fire-partial — join may wedge",
            );
        }
    }

    /// Decrement `remaining_executions` (or delete if last) via a CAS retry
    /// loop. EXTENSION-CONTINUATION §3.3 requires CAS on this decrement so
    /// concurrent advancers cannot double-decrement or double-delete.
    ///
    /// ⛔ **`Ok(Some(refusal))` when the continuation cannot be READ**: the
    /// decrement did not happen, and answering the advance as done let a
    /// continuation fire past its `remaining_executions` (K-41). The caller
    /// returns the refusal (`500 storage_error`).
    async fn handle_remaining_executions(
        &self,
        path: &str,
    ) -> Result<Option<HandlerResult>, HandlerError> {
        // ⛔ Bounded: a race lost this many times is answered, never spun on.
        for _ in 0..MAX_DECREMENT_CAS_RETRIES {
            let current_hash = match self.location_index.lookup(path).await {
                Ok(Some(h)) => h,
                Ok(None) => return Ok(None), // Already deleted concurrently.
                Err(e) => {
                    return Ok(Some(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: remaining_executions",
                    )))
                }
            };
            let entity = match self.content_store.load(&current_hash).await {
                Ok(Some(e)) => e,
                Ok(None) => return Ok(None), // Stale pointer; nothing to update.
                Err(e) => {
                    return Ok(Some(entity_handler::store_refusal_result(
                        &e,
                        "system/continuation:advance: remaining_executions",
                    )))
                }
            };
            let cont = decode_continuation(&entity)?;

            match cont.remaining_executions {
                Some(n) if n <= 1 => {
                    match self
                        .location_index
                        .compare_and_remove_async(
                            path,
                            current_hash,
                            entity_store::ExecutionContext::default(),
                        )
                        .await
                    {
                        Ok(_) => {
                            self.content_store.remove(&current_hash);
                            // The authority ends here: release its retention (companion item 20).
                            self.retentions.release_bound_at(path);
                            return Ok(None);
                        }
                        Err(CasError::NotFound) => return Ok(None),
                        Err(CasError::Mismatch(_)) => continue,
                        // Refused before the write: a retry is refused again.
                        Err(CasError::Refused(cascade)) => {
                            return Ok(entity_handler::write_refusal_result(
                                &cascade,
                                "system/continuation:advance: remaining_executions",
                            ))
                        }
                    }
                }
                Some(n) => {
                    let updated = ContinuationData {
                        remaining_executions: Some(n - 1),
                        ..cont
                    };
                    let data = encode_continuation(&updated);
                    let new_entity = Entity::new("system/continuation", data)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    let new_hash = self
                        .content_store
                        .put(new_entity)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    match self
                        .location_index
                        .compare_and_swap_async(
                            path,
                            current_hash,
                            new_hash,
                            entity_store::ExecutionContext::default(),
                        )
                        .await
                    {
                        Ok(_) => return Ok(None),
                        Err(CasError::NotFound) => return Ok(None),
                        Err(CasError::Mismatch(_)) => continue,
                        // Refused before the write: a retry is refused again.
                        Err(CasError::Refused(cascade)) => {
                            return Ok(entity_handler::write_refusal_result(
                                &cascade,
                                "system/continuation:advance: remaining_executions",
                            ))
                        }
                    }
                }
                None => return Ok(None),
            }
        }
        Err(HandlerError::Internal(format!(
            "system/continuation:advance: remaining_executions at {path} lost \
             {MAX_DECREMENT_CAS_RETRIES} compare-and-swap races in a row"
        )))
    }

    /// Bind `join` at `path` through the awaited write. ⛔ A bind the
    /// pipeline refused is `Err`, never a join round recorded that is not.
    async fn store_join(&self, path: &str, join: &JoinData) -> Result<(), HandlerError> {
        let data = encode_join(join);
        let entity = Entity::new("system/continuation/join", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let cascade = self
            .location_index
            .set_async(path, hash, entity_store::ExecutionContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, path)
            .map_err(|e| join_storage_error(path, &e))
    }

    /// Unbind `path` through the awaited write: `Some(refusal)` when the
    /// pipeline refused it before it unbound.
    async fn unbind(&self, path: &str, what: &str) -> Option<HandlerResult> {
        let (_, cascade) = self
            .location_index
            .remove_async(path, entity_store::ExecutionContext::default())
            .await;
        entity_handler::write_refusal_result(&cascade, what)
    }

    /// End `generation` without its binding. A read that fails leaves it held
    /// (`abandon_loaded`), logged: the caller is already refusing.
    async fn abandon(&self, generation: entity_store::BoundRetention<'_>) {
        if let Err(e) = generation
            .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await
        {
            tracing::error!(error = %e, "continuation: an abandoned generation stays held");
        }
    }

    /// The continuation's `dispatch_capability`: `Ok(None)` when it names none
    /// or is not held, ⛔ `Err` when it is held and cannot be READ — never a
    /// dispatch without it (K-41).
    async fn resolve_dispatch_capability(
        &self,
        cap_hash: &Option<Hash>,
    ) -> Result<Option<Entity>, entity_store::StoreError> {
        let Some(hash) = *cap_hash else {
            return Ok(None);
        };
        self.content_store.load(&hash).await
    }
}

// ---------------------------------------------------------------------------
// Install operation
// (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY CT1-CT3, EXTENSION-CONTINUATION §3.2)
// ---------------------------------------------------------------------------

impl ContinuationHandler {
    /// Install a forward or join continuation entity at `path`.
    ///
    /// This is the proper create path for `system/continuation` and
    /// `system/continuation/join` entities (CT1). The handler:
    ///
    /// 1. Validates the install request fields (incl. fail-closed rejection
    ///    of an unrecognized `transform_ops` op, §2.2 / §8.1 G1).
    /// 2. Performs the §3.1a **in-chain** authorization check on
    ///    `dispatch_capability` via `check_creator_authority` (V7 §5.5) —
    ///    the EXECUTE author MUST appear as a granter *anywhere in* the
    ///    cap's authority chain (CT2). NOT a chain-*root* check: a root
    ///    check is correct only for the local case and breaks every
    ///    cross-peer continuation (§3.1a, §4.2 case 3). Closes the
    ///    "Finding 3" exploit where an actor with `tree:put` on the
    ///    continuation namespace embeds an arbitrary capability and
    ///    triggers advance to wield it.
    /// 3. Constructs the continuation entity (forward or join).
    /// 4. Persists it under the handler's own grant.
    async fn handle_install(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE §3.2,
        // P-CONTINUATION-1): `system/continuation/install-request` is
        // eliminated. Caller passes a continuation entity directly as params;
        // the install path is carried in resource. Forward-vs-join is
        // discriminated by `params.type`.
        // §3.3 + §5.2's subject rule (0.8.2.20): one function answers the arity
        // and returns the element. Replaces a block that required
        // `rt.exclude.is_empty()` — so it refused every request carrying an
        // exclusion — and had no `malformed_resource` arm.
        let qualified_path = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "install (the suspended continuation path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };

        // Discriminate by entity type. Both forward and join are accepted by
        // the same `install` op (proposal §3.2: definitive — one op, two types).
        let kind = match ctx.params.entity_type.as_str() {
            entity_types::TYPE_CONTINUATION => "forward",
            entity_types::TYPE_CONTINUATION_JOIN => "join",
            other => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    &format!(
                        "install expects system/continuation or system/continuation/join in params, got {}",
                        other
                    ),
                ));
            }
        };

        // Validate the continuation entity's required fields and extract the
        // embedded dispatch_capability hash for R1.
        let dispatch_cap = match kind {
            "forward" => {
                let data = decode_continuation(&ctx.params)?;
                if data.target.is_empty() || data.operation.is_empty() {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        "continuation target and operation are required",
                    ));
                }
                // §2.2 / §8.1 G1: an unrecognized transform_ops `op` MUST be
                // rejected at install — fail-closed, never silently skipped.
                // v1.15: `collect_keys` with both `field` and `fields` rejects
                // with `400 invalid_transform_args` (op recognized, args invalid).
                if let Err(e) = validate_transform_ops(&data.result_transform) {
                    return Ok(match e {
                        TransformOpsError::UnknownOp(bad_op) => error_result(
                            STATUS_BAD_REQUEST,
                            "unknown_transform_op",
                            &format!(
                                "transform_ops contains unrecognized op '{}' (fail-closed per EXTENSION-CONTINUATION §2.2)",
                                bad_op
                            ),
                        ),
                        TransformOpsError::InvalidArgs(msg) => error_result(
                            STATUS_BAD_REQUEST,
                            "invalid_transform_args",
                            &msg,
                        ),
                    });
                }
                // EXTENSION-CONTINUATION v1.16 §3.2: `result_merge` and
                // `result_field` are mutually exclusive — both express
                // "what to do with the transformed value" and combining is
                // ambiguous. Reject at install with 400 invalid_continuation.
                if data.result_merge && data.result_field.is_some() {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_continuation",
                        "result_merge and result_field are mutually exclusive (EXTENSION-CONTINUATION v1.16 §3.2)",
                    ));
                }
                match data.dispatch_capability {
                    Some(h) => h,
                    None => {
                        return Ok(error_result(
                            STATUS_BAD_REQUEST,
                            "missing_dispatch_capability",
                            "install requires dispatch_capability for the deferred dispatch",
                        ));
                    }
                }
            }
            _ /* join */ => {
                let data = decode_join(&ctx.params)?;
                if data.target.is_empty() || data.operation.is_empty() {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        "join continuation target and operation are required",
                    ));
                }
                if data.expected.is_empty() {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        "join continuation requires non-empty expected",
                    ));
                }
                // STANDING-MODEL §4, G1 fail-closed (same discipline as
                // unknown_transform_op): an unrecognized on_incomplete is
                // rejected at install rather than silently defaulting to
                // abandon at the deadline — a typo'd policy the installer
                // did not choose should not be discovered only once a round
                // is already short.
                if !matches!(data.on_incomplete.as_deref(), None | Some("abandon" | "fire-partial"))
                {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_continuation",
                        &format!(
                            "unrecognized on_incomplete '{}': expected 'abandon' or 'fire-partial'",
                            data.on_incomplete.as_deref().unwrap_or("")
                        ),
                    ));
                }
                // A policy with no deadline can never fire — the round
                // never ends. Reject rather than accept a join whose stated
                // policy is inert.
                if data.on_incomplete.is_some() && data.completion_deadline_ms.is_none() {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_continuation",
                        "on_incomplete requires completion_deadline_ms — without a deadline no round is ever incomplete",
                    ));
                }
                match data.dispatch_capability {
                    Some(h) => h,
                    None => {
                        return Ok(error_result(
                            STATUS_BAD_REQUEST,
                            "missing_dispatch_capability",
                            "install requires dispatch_capability for the deferred dispatch",
                        ));
                    }
                }
            }
        };

        // ⛔ Step 4's resolve: **the dispatch_capability is admitted only as
        // CARRIED** — an entry of this request's `included` whose hash the
        // peer computes is the named one. Never the content store (core §6.5
        // *"a capability that is not carried and is named only by hash is not
        // presented"*, restated by -L L5; A-67 DRAFT 2 §4 row "CONTINUATION
        // §1.1, §3.2 step 4", first pass by DRAFT 3 §12.1). The chain walk
        // resolved it from the store too, so a writer in the chain of a
        // capability held here for somebody else armed a continuation under
        // it, and one not in its chain was told `403` where an unheld hash was
        // `404`. Anything not carried is CONTINUATION §3.2 step 4's `404
        // dispatch_capability_not_found`, before the walk and identical for a
        // hash not held, and nothing is bound.
        if !ctx
            .included
            .get(&dispatch_cap)
            .is_some_and(|e| e.content_hash == dispatch_cap && e.validate().is_ok())
        {
            return Ok(error_result(
                STATUS_NOT_FOUND,
                "dispatch_capability_not_found",
                "the dispatch_capability is not carried in this request's included",
            ));
        }

        // Step 2: §3.1a IN-CHAIN authorization check (CT2) via the unified
        // chain-walk primitive (V7 §5.5 check_creator_authority,
        // PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE). `check_creator_authority`
        // collects the full chain leaf-to-root and reports `found` iff the
        // author appears as a granter ANYWHERE in it — this is the §3.1a
        // in-chain check, NOT a chain-root check (a root check is correct
        // only for local continuations and fails every cross-peer one;
        // §3.1a, §4.2 case 3). Chain reachability errors (404) take
        // structural precedence over identity-not-found (403) because the
        // walker always reaches root before the identity scan.
        let author = match ctx.author {
            Some(a) => a,
            None => {
                return Ok(error_result(
                    STATUS_FORBIDDEN,
                    "missing_author",
                    "install requires authenticated author",
                ));
            }
        };
        // ⛔ G7 / E2: the chain is read from this request's `included` only,
        // so the answer says nothing about what this peer's store holds.
        let walked =
            entity_protocol::check_creator_authority(&dispatch_cap, &author, &ctx.included);
        let auth_result = match walked {
            Ok(r) => r,
            Err(_) => {
                // Both Unreachable and TooDeep map to 404 chain_unreachable
                // at the protocol boundary — the chain is effectively
                // unwalkable in either case.
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "chain_unreachable",
                    "dispatch_capability authority chain has unreachable links",
                ));
            }
        };
        if !auth_result.found {
            // Per proposal §3.2: "Persistence only on found=true." The chain
            // collected for inspection MUST NOT land in the local store on
            // rejected requests.
            return Ok(error_result(
                STATUS_FORBIDDEN,
                "embedded_cap_unauthorized",
                "writer identity not in dispatch_capability authority chain",
            ));
        }

        // ⛔ **The result deliver_token is bounded by the installer `[MUST]`**
        // (§3.6a v1.27; `POST-0.8.3.31-A` §5.5a surface 4, X-12; go 11-06-b §3
        // row 4). It is minted because a caller asked, so what this peer will
        // mint for `deliver_to` — `deliver_token_grant`, the one shape the
        // dispatch mints — is read in this peer's frame and the installer's
        // presented capability in its granter's. This install checked nothing
        // about `deliver_to`: an installer holding `receive` on its own inbox
        // could name another inbox and have this peer mint a token for it.
        // No presented capability is the peer's own install (§6.8 row 3).
        let deliver_to = match kind {
            "forward" => decode_continuation(&ctx.params)?.deliver_to,
            _ => decode_join(&ctx.params)?.deliver_to,
        };
        // ⛔ §3.6a: the token names one path and one operation, so a
        // `deliver_to` carrying a `*` asks for a pattern no installer can be
        // bounded to — refused here as well as at the mint (G-09a-1). This
        // installed it, and an installer holding the pattern was minted a
        // standing grant over that inbox subtree.
        if let Some(dt) = deliver_to.as_ref() {
            if entity_capability::deliver_to_names_a_pattern(&dt.uri, &dt.operation) {
                return Ok(error_result(
                    STATUS_FORBIDDEN,
                    "scope_exceeds_authority",
                    "deliver_to names a pattern: its deliver_token must name one path and one \
                     operation (EXTENSION-CONTINUATION §3.6a)",
                ));
            }
        }
        if let (Some(dt), Some(presented)) =
            (deliver_to.as_ref(), ctx.principal_capability.as_ref())
        {
            let probe = entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![entity_capability::deliver_token_grant_for(
                    &dt.uri,
                    &dt.operation,
                )],
                granter: entity_capability::Granter::Single(Hash::zero()),
                grantee: Hash::zero(),
                parent: None,
                created_at: 0,
                // Scope only: the token's own expiry is the dispatch window's.
                expires_at: presented.expires_at,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            // The presented capability's granter, from the request or the
            // store — the local `system/peer` is there, so a capability this
            // peer granted frames locally; anything unresolvable refuses.
            //
            // ⛔ A granter this peer cannot READ is `500`, never
            // `scope_exceeds_authority` about a capability it could not frame.
            let granter_entity =
                match presented.granter.as_single() {
                    None => None,
                    Some(h) => match ctx.included.get(h) {
                        Some(e) => Some(e.clone()),
                        None => match self.content_store.load(h).await {
                            Ok(found) => found,
                            Err(e) => return Ok(entity_handler::store_refusal_result(
                                &e,
                                "system/continuation:install: the presented capability's granter",
                            )),
                        },
                    },
                };
            if !entity_capability::mint_within_presented(
                &probe,
                presented,
                &self.local_peer_id,
                &Hash::zero(),
                |_| granter_entity.as_ref(),
            ) {
                return Ok(error_result(
                    STATUS_FORBIDDEN,
                    "scope_exceeds_authority",
                    "deliver_to is beyond the installer's presented capability: the result \
                     deliver_token is minted at the installer's request, so it is bounded by \
                     it (EXTENSION-CONTINUATION §3.6a v1.27)",
                ));
            }
        }

        // The continuation entity is the params itself. Persist directly —
        // no separate construction step from a wrapper. Resource targets are
        // peer-qualified by dispatch, so the location-index key matches what
        // a subsequent advance/resume/abandon will look up.
        //
        // A join is the one exception: a fresh install starts a fresh round
        // and MUST NOT inherit a round clock, per-slot statuses, or a round
        // generation from the caller's params (STANDING-MODEL §4/§4.1) — a
        // join installed pre-set to round 500 would silently reject every
        // slot tagged for round 0 until the fan-out caught up. Re-encode
        // with those three fields forced to their fresh-install defaults
        // rather than persisting the caller's bytes verbatim.
        let mut installed_join = None;
        let install_entity = if kind == "join" {
            let mut join_data = decode_join(&ctx.params)?;
            join_data.round_started_ms = None;
            join_data.received_status = HashMap::new();
            join_data.round_id = 0;
            let entity = Entity::new(
                entity_types::TYPE_CONTINUATION_JOIN,
                encode_join(&join_data),
            )
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
            installed_join = Some(join_data);
            entity
        } else {
            ctx.params.clone()
        };
        // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6): the
        // generation is begun and the chain kept (step 5, below) BEFORE the
        // continuation binds; the binding's commit ends every other
        // generation at the path.
        let authority = dispatch_authority(&install_entity).ok_or_else(|| {
            HandlerError::Internal("continuation install: no dispatch_capability to retain".into())
        })?;
        let generation = self.retentions.begin_bound(&qualified_path, &authority);

        // Step 5: persist the embedded capability and its full authority chain
        // to the local content store so future advance() can resolve it
        // (coherent-cap §2 chain-entity persistence). The chain was already
        // collected by `check_creator_authority` — no third walk needed
        // (PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.2). Caps are content-
        // addressed and `put` is idempotent, so re-persisting is safe.
        //
        // ⛔ **The LINKS ALONE ARE NOT ENOUGH ANY MORE `[MUST]`** (S-7 rev 7
        // R-1; `entity-core-go`'s §4.1, which cost them a gate run).
        //
        // A continuation is a **deferred authority**: it is installed now and
        // its chain is verified on a dispatch that happens much later, outside
        // any request that carried it. Landed §6.5 bound every inbound
        // envelope's signatures and `system/peer` entities for any caller, so
        // CA-12's *"persist the links"* was sufficient by accident — the rest of
        // the chain was already in the store because **ingestion** put it
        // there. R-1 makes an inbound EXECUTE's `included` request-scoped, so
        // the links now persist into a store that holds neither the signatures
        // that prove them nor the identities that signed them, and the deferred
        // dispatch fails to verify a chain that was perfectly good at install.
        //
        // ⛔ **Install KEEPS the chain, through `keep`** (companion DRAFT 8 item
        // 20: CONTINUATION §3.2 step 5 is a site). Persisting links, their
        // signatures and the identities to the content store — what this did —
        // is not *held* (C item 3c) and reaches no pointer; and binding every
        // carried signature over a link, from whoever signed it, wrote in
        // signers' namespaces the caller does not reach. Now: each link is
        // retained under this continuation's effect, and each link's
        // signature by its ENTITLED signer is kept with that signer's identity.
        // The continuation's end releases the effect.
        if let Err(e) = entity_handler::keep_chain_async(
            &auth_result.chain,
            &ctx.included,
            generation.effect(),
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.retentions,
        )
        .await
        {
            self.abandon(generation).await;
            if let entity_handler::KeepRefusal::Storage { .. } = e {
                let (status, code) = e.status_code();
                return Ok(HandlerResult::error(
                    status,
                    entity_handler::error_entity(
                        code,
                        &format!(
                            "continuation install: keep the dispatch capability's chain: {}",
                            e.message()
                        ),
                    ),
                ));
            }
            return Err(HandlerError::Internal(format!(
                "continuation install: keep the dispatch capability's chain: {}",
                e.message()
            )));
        }
        let cont_hash = match self.content_store.put(install_entity) {
            Ok(h) => h,
            Err(e) => {
                self.abandon(generation).await;
                return Err(HandlerError::Internal(e.to_string()));
            }
        };
        // ⛔ A bind the pipeline refused is that refusal's answer, never an
        // installed continuation that is not there.
        let cascade = self
            .location_index
            .set_async(
                &qualified_path,
                cont_hash,
                entity_store::ExecutionContext::default(),
            )
            .await;
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, "system/continuation:install")
        {
            self.abandon(generation).await;
            return Ok(refused);
        }
        if let Err(e) = generation
            .settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await
        {
            // Bound, and its retention left held (the safe side).
            return Ok(entity_handler::store_refusal_result(
                &e,
                "system/continuation:install: the installed continuation",
            ));
        }

        // STANDING-MODEL §4 O5: register a fresh deadline-carrying join for
        // the completion sweep immediately, so an installed-but-never-touched
        // join is still reapable (mirrors Go's `noteJoinPath` call at
        // install).
        if let Some(join_data) = &installed_join {
            self.note_join_path(&qualified_path, join_data).await;
        }

        // Echo back the bare install path in the result for caller convenience;
        // resource targets arrive peer-qualified from dispatch.
        let bare_path = EntityUri::strip_peer_prefix(&qualified_path).to_string();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("path"),
            entity_ecf::text(&bare_path),
        )]));
        let result = Entity::new(entity_types::TYPE_CONTINUATION_INSTALL_RESULT, data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        tracing::debug!(
            path = %bare_path,
            kind = %kind,
            "continuation install: completed"
        );

        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Resume operation
// ---------------------------------------------------------------------------

impl ContinuationHandler {
    async fn handle_resume(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // §3.3 + §5.2's subject rule (0.8.2.20) — see `handle_advance`.
        let path = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/continuation:resume (the continuation path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };

        let execute_fn = ctx
            .execute_fn
            .as_ref()
            .ok_or_else(|| HandlerError::Internal("execute_fn not available".into()))?;

        // Read suspended entity at path. A failed read is `500 storage_error`.
        let hash = match self.location_index.lookup(&path).await {
            Ok(h) => h.ok_or_else(|| HandlerError::Internal("not found".into()))?,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:resume: the suspended continuation",
                ))
            }
        };
        let entity = match self.content_store.load(&hash).await {
            Ok(e) => e.ok_or_else(|| HandlerError::Internal("entity not in store".into()))?,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:resume: the suspended continuation",
                ))
            }
        };

        if entity.entity_type != "system/continuation/suspended" {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "not_suspended",
                "entity at path is not a suspended continuation",
            ));
        }

        let suspended = decode_suspended(&entity)?;

        // Decode resolution from request
        let resolution = decode_resume_request(&ctx.params.data)?;

        // Merge resolution into params
        let merged_params = merge_resolution(&suspended.params, &resolution)?;

        let params_entity = Entity::new("primitive/any", merged_params)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // Delete the suspended entity. ⛔ An unbind the pipeline refused is
        // that refusal's answer: nothing is dispatched, the body stays.
        if let Some(refused) = self.unbind(&path, "system/continuation:resume").await {
            return Ok(refused);
        }
        self.content_store.remove(&hash);
        // The authority ends here: release its retention (companion item 20).
        self.retentions.release_bound_at(&path);

        // Dispatch to the suspended target. §3.7: resume is an operator-
        // authorized *fresh* dispatch — it MUST root `chain_depth` at 0, else a
        // chain resumed after a `chain_depth_exceeded` suspension re-suspends
        // immediately. Fresh operator intent = fresh root, exactly as a fresh
        // external trigger roots (§5). Explicit rather than relying on the
        // resume EXECUTE carrying empty bounds — defends the seam if resume is
        // itself reached from within a chain.
        let opts = ExecuteOptions {
            resource: suspended.resource.clone(),
            bounds: Some(Bounds {
                chain_depth: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        };

        let result = execute_fn(
            suspended.target.clone(),
            suspended.operation.clone(),
            params_entity,
            opts,
        )
        .await?;

        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// Abandon operation
// ---------------------------------------------------------------------------

impl ContinuationHandler {
    async fn handle_abandon(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // §3.3 + §5.2's subject rule (0.8.2.20) — see `handle_advance`.
        let path = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/continuation:abandon (the continuation path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };

        // Read suspended entity at path. ⛔ A failed read is `500
        // storage_error`, never `404 not_found` about something held (K-41).
        let hash = match self.location_index.lookup(&path).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "not_found",
                    "nothing at path",
                ));
            }
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:abandon: the suspended continuation",
                ))
            }
        };
        let entity = match self.content_store.load(&hash).await {
            Ok(Some(e)) => e,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/continuation:abandon: the suspended continuation",
                ))
            }
            Ok(None) => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "not_found",
                    "entity not in store",
                ));
            }
        };

        if entity.entity_type != "system/continuation/suspended" {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "not_suspended",
                "entity at path is not a suspended continuation",
            ));
        }

        // Delete from tree and store. ⛔ An unbind the pipeline refused is
        // that refusal's answer, never `abandoned`; the body stays.
        if let Some(refused) = self.unbind(&path, "system/continuation:abandon").await {
            return Ok(refused);
        }
        self.content_store.remove(&hash);
        // The authority ends here: release its retention (companion item 20).
        self.retentions.release_bound_at(&path);

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("abandoned"), entity_ecf::bool_val(true)),
            (entity_ecf::text("path"), entity_ecf::text(&path)),
        ]));
        let result = Entity::new("primitive/any", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ContinuationData {
    target: String,
    operation: String,
    resource: Option<entity_capability::ResourceTarget>,
    params: Option<Vec<u8>>,
    result_field: Option<String>,
    /// EXTENSION-CONTINUATION v1.16 §2.1: when true, the post-transform map
    /// value is shallow-merged into static `params` at top level (Merge
    /// dispatch-mode, §3.6 Step 2). Mutually exclusive with `result_field`
    /// (install rejects with `400 invalid_continuation`, §3.2).
    result_merge: bool,
    result_transform: Option<TransformData>,
    /// Per CONTINUATION §3.5: `on_error` is a `system/delivery-spec` —
    /// `{uri, operation}` (NOT a custom `{target, operation, deliver_to}`
    /// shape). Cross-impl fix: pre-fix
    /// Rust expected the wrong shape, decoded an empty target, and
    /// dispatched nowhere on the error path.
    on_error: Option<DeliverySpec>,
    deliver_to: Option<DeliverySpec>,
    remaining_executions: Option<u64>,
    dispatch_capability: Option<Hash>,
}

#[derive(Debug, Clone)]
struct TransformData {
    extract: Option<String>,
    select: Option<HashMap<String, String>>,
    /// EXTENSION-CONTINUATION v1.9 G1 §2.2: ordered bounded field ops,
    /// applied after extract/select, before the *_extract fields.
    transform_ops: Vec<TransformOp>,
    /// EXTENSION-CONTINUATION v1.7 §2.2 / §3.6: dotted paths into the
    /// post-extract/post-select/post-transform_ops value that override the
    /// static EXECUTE fields when present and resolvable.
    resource_extract: Option<String>,
    target_extract: Option<String>,
    operation_extract: Option<String>,
}

/// EXTENSION-CONTINUATION v1.9 §2.2 `system/continuation/transform-op`.
/// One bounded field op. All operand fields are optional and interpreted
/// per `op` (table in §2.2). The op set is total/pure/bounded — a missing
/// operand field is a documented no-op, never an error.
#[derive(Debug, Clone)]
struct TransformOp {
    op: String,
    field: Option<String>,
    into: Option<String>,
    fields: Option<Vec<String>>,
    prefix: Option<String>,
    literal: Option<String>,
    from: Option<String>,
    to: Option<String>,
    sep: Option<String>,
    range: Option<String>,
}

/// The recognized `transform_ops` op names (EXTENSION-CONTINUATION §2.2
/// table). An op not in this set MUST be rejected at install (fail-closed,
/// §8.1) — never silently skipped.
const KNOWN_TRANSFORM_OPS: &[&str] = &[
    "strip_prefix",
    "prepend",
    "append",
    "join",
    "replace_literal",
    "split",
    "slice",
    // EXTENSION-CONTINUATION v1.15 §2.2: map → keys projection. Singular
    // `{field, into}` or plural `{fields:[...], into}`; mutual exclusivity
    // enforced at install with 400 invalid_transform_args.
    "collect_keys",
    // EXTENSION-CONTINUATION v1.17 §2.2: read `field` as a system/hash and
    // replace it with the entity bound to that hash in the envelope's
    // `included` map. Pure envelope navigation (not a tree/store read);
    // total — miss/non-hash/absent ⇒ no-op. Lets a chain consume an entity
    // delivered in `envelope.included` (e.g. `include_payload` from
    // EXTENSION-SUBSCRIPTION §2.2) without a handler step.
    "deref_included",
];

#[derive(Debug, Clone)]
struct JoinData {
    expected: Vec<String>,
    received: HashMap<String, Vec<u8>>,
    target: String,
    operation: String,
    resource: Option<entity_capability::ResourceTarget>,
    params: Option<Vec<u8>>,
    result_field: Option<String>,
    on_error: Option<DeliverySpec>,
    deliver_to: Option<DeliverySpec>,
    remaining_executions: Option<u64>,
    dispatch_capability: Option<Hash>,
    /// STANDING-MODEL §4 mechanism 2: per-round wall budget. Absent = wait
    /// forever (pre-§4 behavior, no silent change) — the policy is opt-in
    /// per join set by the substrate that installs it.
    completion_deadline_ms: Option<u64>,
    /// STANDING-MODEL §4 mechanism 2: `"abandon"` (default, also the meaning
    /// of absent) or `"fire-partial"`. Only consulted when
    /// `completion_deadline_ms` is set — without a deadline no round is ever
    /// incomplete, because it never ends.
    on_incomplete: Option<String>,
    /// When the current round began accumulating (armed on the round's FIRST
    /// slot, cleared with `received` on reset) — the deadline's reference
    /// point. Not a proposal §4 field name; forced by the fact that a
    /// deadline is unenforceable without a start (mirrors Go's
    /// `RoundStartedMs`).
    round_started_ms: Option<u64>,
    /// STANDING-MODEL §4 mechanism 1: the advance status of any slot that
    /// arrived carrying a non-2xx result. Sparse — an all-good round never
    /// grows this map, so its entity bytes are unchanged from pre-§4.
    received_status: HashMap<String, u32>,
    /// STANDING-MODEL §4.1: the join's current round generation, incremented
    /// on every round turnover (abandon-reset, fire-reset, fire-partial-reset)
    /// — but ONLY for a deadline-carrying join (a wait-forever join never
    /// turns a round over via abandon and stays at 0, so `encode_join` omits
    /// it — no silent change to a pre-§4 join's wire bytes).
    round_id: u64,
}

#[derive(Debug, Clone)]
struct SuspendedData {
    target: String,
    operation: String,
    resource: Option<entity_capability::ResourceTarget>,
    params: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Install request decode + entity builders
// ---------------------------------------------------------------------------

// `system/continuation/install-request` was eliminated by
// PROPOSAL-PATH-AS-RESOURCE-HYGIENE (P-CONTINUATION-1). Callers now pass a
// `system/continuation` or `system/continuation/join` entity directly as
// params; install path is the resource. See `handle_install`.

// ---------------------------------------------------------------------------
// CBOR decode helpers
// ---------------------------------------------------------------------------

/// `(result_bytes, status, round_id)` — `round_id` is STANDING-MODEL §4.1's
/// join-slot-only, optional field.
type AdvanceRequestFields = (Vec<u8>, Option<u32>, Option<u64>);

fn decode_advance_request(params_data: &[u8]) -> Result<AdvanceRequestFields, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(params_data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode params: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut result_bytes = Vec::new();
    let mut status = None;
    let mut round_id = None;

    for (pk, pv) in map {
        match pk.as_text() {
            Some("result") => {
                result_bytes = match pv {
                    ciborium::Value::Bytes(b) => b.clone(),
                    _ => {
                        let mut buf = Vec::new();
                        ciborium::into_writer(pv, &mut buf).unwrap_or(());
                        buf
                    }
                };
            }
            Some("status") => {
                status = pv.as_integer().map(|i| i128::from(i) as u32);
            }
            // STANDING-MODEL §4.1: the round this slot advance targets.
            // Absent = untracked, admitted as before (§4.1's additive
            // contract — only a fan-out that opts in by tagging is checked).
            Some("round_id") => {
                round_id = pv.as_integer().map(|i| i128::from(i) as u64);
            }
            _ => {}
        }
    }

    Ok((result_bytes, status, round_id))
}

fn decode_continuation(entity: &Entity) -> Result<ContinuationData, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
        .map_err(|e| HandlerError::InvalidParams(format!("decode continuation: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("continuation not a map".into()))?;

    let mut target = String::new();
    let mut operation = String::new();
    let mut resource = None;
    let mut params = None;
    let mut result_field = None;
    let mut result_merge = false;
    let mut result_transform = None;
    let mut on_error = None;
    let mut deliver_to = None;
    let mut remaining_executions = None;
    let mut dispatch_capability = None;

    for (k, v) in map {
        match k.as_text() {
            Some("target") => target = v.as_text().unwrap_or("").to_string(),
            Some("operation") => operation = v.as_text().unwrap_or("").to_string(),
            Some("resource") => resource = decode_resource_target(v),
            Some("params") => {
                params = Some(match v {
                    ciborium::Value::Bytes(b) => b.clone(),
                    _ => {
                        let mut buf = Vec::new();
                        ciborium::into_writer(v, &mut buf).unwrap_or(());
                        buf
                    }
                });
            }
            Some("result_field") => result_field = v.as_text().map(|s| s.to_string()),
            Some("result_merge") => {
                if let ciborium::Value::Bool(b) = v {
                    result_merge = *b;
                }
            }
            Some("result_transform") => result_transform = decode_transform(v),
            Some("on_error") => on_error = decode_on_error(v),
            Some("deliver_to") => deliver_to = decode_deliver_to(v),
            Some("remaining_executions") => {
                remaining_executions = v.as_integer().map(|i| i128::from(i) as u64);
            }
            Some("dispatch_capability") => {
                if let ciborium::Value::Bytes(b) = v {
                    dispatch_capability = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    Ok(ContinuationData {
        target,
        operation,
        resource,
        params,
        result_field,
        result_merge,
        result_transform,
        on_error,
        deliver_to,
        remaining_executions,
        dispatch_capability,
    })
}

fn decode_join(entity: &Entity) -> Result<JoinData, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
        .map_err(|e| HandlerError::InvalidParams(format!("decode join: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("join not a map".into()))?;

    let mut expected = Vec::new();
    let mut received = HashMap::new();
    let mut target = String::new();
    let mut operation = String::new();
    let mut resource = None;
    let mut params = None;
    let mut result_field = None;
    let mut on_error = None;
    let mut deliver_to = None;
    let mut remaining_executions = None;
    let mut dispatch_capability = None;
    let mut completion_deadline_ms = None;
    let mut on_incomplete = None;
    let mut round_started_ms = None;
    let mut received_status = HashMap::new();
    let mut round_id = 0u64;

    for (k, v) in map {
        match k.as_text() {
            Some("expected") => {
                if let Some(arr) = v.as_array() {
                    expected = arr
                        .iter()
                        .filter_map(|e| e.as_text().map(|s| s.to_string()))
                        .collect();
                }
            }
            Some("received") => {
                if let Some(recv_map) = v.as_map() {
                    for (rk, rv) in recv_map {
                        if let Some(name) = rk.as_text() {
                            let bytes = match rv {
                                ciborium::Value::Bytes(b) => b.clone(),
                                _ => {
                                    let mut buf = Vec::new();
                                    ciborium::into_writer(rv, &mut buf).unwrap_or(());
                                    buf
                                }
                            };
                            received.insert(name.to_string(), bytes);
                        }
                    }
                }
            }
            Some("target") => target = v.as_text().unwrap_or("").to_string(),
            Some("operation") => operation = v.as_text().unwrap_or("").to_string(),
            Some("resource") => resource = decode_resource_target(v),
            Some("params") => {
                params = Some(match v {
                    ciborium::Value::Bytes(b) => b.clone(),
                    _ => {
                        let mut buf = Vec::new();
                        ciborium::into_writer(v, &mut buf).unwrap_or(());
                        buf
                    }
                });
            }
            Some("result_field") => result_field = v.as_text().map(|s| s.to_string()),
            Some("on_error") => on_error = decode_on_error(v),
            Some("deliver_to") => deliver_to = decode_deliver_to(v),
            Some("remaining_executions") => {
                remaining_executions = v.as_integer().map(|i| i128::from(i) as u64);
            }
            Some("dispatch_capability") => {
                if let ciborium::Value::Bytes(b) = v {
                    dispatch_capability = Hash::from_bytes(b).ok();
                }
            }
            Some("completion_deadline_ms") => {
                completion_deadline_ms = v.as_integer().map(|i| i128::from(i) as u64);
            }
            Some("on_incomplete") => on_incomplete = v.as_text().map(|s| s.to_string()),
            Some("round_started_ms") => {
                round_started_ms = v.as_integer().map(|i| i128::from(i) as u64);
            }
            Some("received_status") => {
                if let Some(status_map) = v.as_map() {
                    for (sk, sv) in status_map {
                        if let Some(name) = sk.as_text() {
                            if let Some(status) = sv.as_integer().map(|i| i128::from(i) as u32) {
                                received_status.insert(name.to_string(), status);
                            }
                        }
                    }
                }
            }
            Some("round_id") => {
                round_id = v.as_integer().map(|i| i128::from(i) as u64).unwrap_or(0);
            }
            _ => {}
        }
    }

    Ok(JoinData {
        expected,
        received,
        target,
        operation,
        resource,
        params,
        result_field,
        on_error,
        deliver_to,
        remaining_executions,
        dispatch_capability,
        completion_deadline_ms,
        on_incomplete,
        round_started_ms,
        received_status,
        round_id,
    })
}

fn decode_suspended(entity: &Entity) -> Result<SuspendedData, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
        .map_err(|e| HandlerError::InvalidParams(format!("decode suspended: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("suspended not a map".into()))?;

    let mut target = String::new();
    let mut operation = String::new();
    let mut resource = None;
    let mut params = None;

    for (k, v) in map {
        match k.as_text() {
            Some("target") => target = v.as_text().unwrap_or("").to_string(),
            Some("operation") => operation = v.as_text().unwrap_or("").to_string(),
            Some("resource") => resource = decode_resource_target(v),
            Some("params") => {
                params = Some(match v {
                    ciborium::Value::Bytes(b) => b.clone(),
                    _ => {
                        let mut buf = Vec::new();
                        ciborium::into_writer(v, &mut buf).unwrap_or(());
                        buf
                    }
                });
            }
            _ => {}
        }
    }

    Ok(SuspendedData {
        target,
        operation,
        resource,
        params,
    })
}

fn decode_resume_request(params_data: &[u8]) -> Result<Option<Vec<u8>>, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(params_data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode params: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    for (pk, pv) in map {
        if pk.as_text() == Some("resolution") {
            let bytes = match pv {
                ciborium::Value::Bytes(b) => b.clone(),
                _ => {
                    let mut buf = Vec::new();
                    ciborium::into_writer(pv, &mut buf).unwrap_or(());
                    buf
                }
            };
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

fn decode_resource_target(v: &ciborium::Value) -> Option<entity_capability::ResourceTarget> {
    let map = v.as_map()?;
    let mut targets = Vec::new();
    let mut exclude = Vec::new();
    for (k, v) in map {
        match k.as_text() {
            Some("targets") => {
                if let Some(arr) = v.as_array() {
                    targets = arr
                        .iter()
                        .filter_map(|e| e.as_text().map(|s| s.to_string()))
                        .collect();
                }
            }
            Some("exclude") => {
                if let Some(arr) = v.as_array() {
                    exclude = arr
                        .iter()
                        .filter_map(|e| e.as_text().map(|s| s.to_string()))
                        .collect();
                }
            }
            _ => {}
        }
    }
    if targets.is_empty() {
        None
    } else {
        Some(entity_capability::ResourceTarget { targets, exclude })
    }
}

fn decode_transform(v: &ciborium::Value) -> Option<TransformData> {
    let map = v.as_map()?;
    let mut extract = None;
    let mut select = None;
    let mut transform_ops = Vec::new();
    let mut resource_extract = None;
    let mut target_extract = None;
    let mut operation_extract = None;

    for (k, v) in map {
        match k.as_text() {
            Some("extract") => extract = v.as_text().map(|s| s.to_string()),
            Some("select") => {
                if let Some(sel_map) = v.as_map() {
                    let mut m = HashMap::new();
                    for (sk, sv) in sel_map {
                        if let (Some(key), Some(val)) = (sk.as_text(), sv.as_text()) {
                            m.insert(key.to_string(), val.to_string());
                        }
                    }
                    select = Some(m);
                }
            }
            // G1 §2.2: ordered list — preserve array order.
            Some("transform_ops") => {
                if let Some(arr) = v.as_array() {
                    transform_ops = arr.iter().filter_map(decode_transform_op).collect();
                }
            }
            Some("resource_extract") => resource_extract = v.as_text().map(|s| s.to_string()),
            Some("target_extract") => target_extract = v.as_text().map(|s| s.to_string()),
            Some("operation_extract") => operation_extract = v.as_text().map(|s| s.to_string()),
            _ => {}
        }
    }
    Some(TransformData {
        extract,
        select,
        transform_ops,
        resource_extract,
        target_extract,
        operation_extract,
    })
}

fn decode_transform_op(v: &ciborium::Value) -> Option<TransformOp> {
    let map = v.as_map()?;
    let mut op = String::new();
    let mut field = None;
    let mut into = None;
    let mut fields = None;
    let mut prefix = None;
    let mut literal = None;
    let mut from = None;
    let mut to = None;
    let mut sep = None;
    let mut range = None;
    for (k, val) in map {
        match k.as_text() {
            Some("op") => op = val.as_text().unwrap_or("").to_string(),
            Some("field") => field = val.as_text().map(|s| s.to_string()),
            Some("into") => into = val.as_text().map(|s| s.to_string()),
            Some("fields") => {
                if let Some(arr) = val.as_array() {
                    fields = Some(
                        arr.iter()
                            .filter_map(|e| e.as_text().map(|s| s.to_string()))
                            .collect(),
                    );
                }
            }
            Some("prefix") => prefix = val.as_text().map(|s| s.to_string()),
            Some("literal") => literal = val.as_text().map(|s| s.to_string()),
            Some("from") => from = val.as_text().map(|s| s.to_string()),
            Some("to") => to = val.as_text().map(|s| s.to_string()),
            Some("sep") => sep = val.as_text().map(|s| s.to_string()),
            Some("range") => range = val.as_text().map(|s| s.to_string()),
            _ => {}
        }
    }
    if op.is_empty() {
        return None;
    }
    Some(TransformOp {
        op,
        field,
        into,
        fields,
        prefix,
        literal,
        from,
        to,
        sep,
        range,
    })
}

/// Per CONTINUATION §3.5: `on_error` is a `system/delivery-spec`
/// (`{uri, operation}`). Same wire shape as `deliver_to`; reuses the
/// delivery-spec decoder. Cross-impl fix.
fn decode_on_error(v: &ciborium::Value) -> Option<DeliverySpec> {
    decode_deliver_to(v)
}

/// ⛔ An absent `operation` is `receive` (core §3.11, NATIVE §10.7; go
/// `-27-b` §2), decided HERE, once, for `deliver_to` and `on_error` alike, so
/// no dispatch, check or re-encode downstream ever sees `""`.
fn decode_deliver_to(v: &ciborium::Value) -> Option<DeliverySpec> {
    let map = v.as_map()?;
    let mut uri = String::new();
    let mut operation = "receive".to_string();
    for (k, v) in map {
        match k.as_text() {
            Some("uri") => uri = v.as_text().unwrap_or("").to_string(),
            Some("operation") => {
                if let Some(op) = v.as_text() {
                    operation = op.to_string();
                }
            }
            _ => {}
        }
    }
    if uri.is_empty() {
        None
    } else {
        Some(DeliverySpec { uri, operation })
    }
}

// ---------------------------------------------------------------------------
// CBOR encode helpers
// ---------------------------------------------------------------------------

fn encode_continuation(cont: &ContinuationData) -> Vec<u8> {
    let mut fields = vec![
        (
            entity_ecf::text("operation"),
            entity_ecf::text(&cont.operation),
        ),
        (entity_ecf::text("target"), entity_ecf::text(&cont.target)),
    ];

    if let Some(ref dt) = cont.deliver_to {
        fields.push((
            entity_ecf::text("deliver_to"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("operation"),
                    entity_ecf::text(&dt.operation),
                ),
                (entity_ecf::text("uri"), entity_ecf::text(&dt.uri)),
            ]),
        ));
    }
    if let Some(cap) = cont.dispatch_capability {
        fields.push((
            entity_ecf::text("dispatch_capability"),
            entity_ecf::Value::Bytes(cap.to_bytes().to_vec()),
        ));
    }
    if let Some(ref oe) = cont.on_error {
        // Per CONTINUATION §3.5: `on_error` is a `system/delivery-spec`
        // (`{operation, uri}`). Cross-impl fix.
        fields.push((
            entity_ecf::text("on_error"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("operation"),
                    entity_ecf::text(&oe.operation),
                ),
                (entity_ecf::text("uri"), entity_ecf::text(&oe.uri)),
            ]),
        ));
    }
    if let Some(ref p) = cont.params {
        // `params` is `primitive/any` per EXTENSION-CONTINUATION §2.1 and is
        // encoded as the CBOR data item inline per ENTITY-CBOR-ENCODING §7.6.1
        // (`primitive/any` = `any` CBOR data item). Splice raw CBOR by
        // round-tripping through `from_reader` so `to_ecf` re-canonicalizes.
        // Earlier versions wrote `Value::Bytes(p.clone())` here, which
        // mis-encoded params as `primitive/bytes` and broke cross-impl interop
        // with Go's `cbor.RawMessage` shape. Decoders already accept both.
        let v: ciborium::Value =
            ciborium::from_reader(p.as_slice()).unwrap_or(ciborium::Value::Null);
        fields.push((entity_ecf::text("params"), v));
    }
    if let Some(n) = cont.remaining_executions {
        fields.push((
            entity_ecf::text("remaining_executions"),
            entity_ecf::integer(n as i64),
        ));
    }
    if let Some(ref res) = cont.resource {
        fields.push((entity_ecf::text("resource"), encode_resource_target(res)));
    }
    if let Some(ref rf) = cont.result_field {
        fields.push((entity_ecf::text("result_field"), entity_ecf::text(rf)));
    }
    // EXTENSION-CONTINUATION v1.16 §2.1: emit `result_merge` only when true
    // (omitempty per the spec). Decoders default to false on absence.
    if cont.result_merge {
        fields.push((entity_ecf::text("result_merge"), entity_ecf::bool_val(true)));
    }
    if let Some(ref rt) = cont.result_transform {
        fields.push((entity_ecf::text("result_transform"), encode_transform(rt)));
    }

    entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))
}

fn encode_join(join: &JoinData) -> Vec<u8> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();

    if let Some(ref dt) = join.deliver_to {
        fields.push((
            entity_ecf::text("deliver_to"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("operation"),
                    entity_ecf::text(&dt.operation),
                ),
                (entity_ecf::text("uri"), entity_ecf::text(&dt.uri)),
            ]),
        ));
    }
    if let Some(cap) = join.dispatch_capability {
        fields.push((
            entity_ecf::text("dispatch_capability"),
            entity_ecf::Value::Bytes(cap.to_bytes().to_vec()),
        ));
    }
    let expected_arr: Vec<entity_ecf::Value> = join.expected.iter().map(entity_ecf::text).collect();
    fields.push((
        entity_ecf::text("expected"),
        entity_ecf::Value::Array(expected_arr),
    ));
    if let Some(ref oe) = join.on_error {
        // Per CONTINUATION §3.5: `on_error` is a `system/delivery-spec`.
        fields.push((
            entity_ecf::text("on_error"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("operation"),
                    entity_ecf::text(&oe.operation),
                ),
                (entity_ecf::text("uri"), entity_ecf::text(&oe.uri)),
            ]),
        ));
    }
    fields.push((
        entity_ecf::text("operation"),
        entity_ecf::text(&join.operation),
    ));
    if let Some(ref p) = join.params {
        // `params` is `primitive/any` — splice inline per ENTITY-CBOR-ENCODING
        // §7.6.1. See note in encode_continuation.
        let v: ciborium::Value =
            ciborium::from_reader(p.as_slice()).unwrap_or(ciborium::Value::Null);
        fields.push((entity_ecf::text("params"), v));
    }
    // received map: each slot value is `primitive/any` per
    // EXTENSION-CONTINUATION §2.3 (`received: map_of: primitive/any`) — splice
    // inline, don't wrap as `bytes()`.
    let received_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = join
        .received
        .iter()
        .map(|(k, v)| {
            let val: ciborium::Value =
                ciborium::from_reader(v.as_slice()).unwrap_or(ciborium::Value::Null);
            (entity_ecf::text(k), val)
        })
        .collect();
    fields.push((
        entity_ecf::text("received"),
        entity_ecf::Value::Map(received_pairs),
    ));
    if let Some(n) = join.remaining_executions {
        fields.push((
            entity_ecf::text("remaining_executions"),
            entity_ecf::integer(n as i64),
        ));
    }
    if let Some(ref res) = join.resource {
        fields.push((entity_ecf::text("resource"), encode_resource_target(res)));
    }
    if let Some(ref rf) = join.result_field {
        fields.push((entity_ecf::text("result_field"), entity_ecf::text(rf)));
    }
    fields.push((entity_ecf::text("target"), entity_ecf::text(&join.target)));
    if let Some(ms) = join.completion_deadline_ms {
        fields.push((
            entity_ecf::text("completion_deadline_ms"),
            entity_ecf::integer(ms as i64),
        ));
    }
    if let Some(ref oi) = join.on_incomplete {
        fields.push((entity_ecf::text("on_incomplete"), entity_ecf::text(oi)));
    }
    if let Some(ms) = join.round_started_ms {
        fields.push((
            entity_ecf::text("round_started_ms"),
            entity_ecf::integer(ms as i64),
        ));
    }
    if !join.received_status.is_empty() {
        let status_pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = join
            .received_status
            .iter()
            .map(|(k, v)| (entity_ecf::text(k), entity_ecf::integer(*v as i64)))
            .collect();
        fields.push((
            entity_ecf::text("received_status"),
            entity_ecf::Value::Map(status_pairs),
        ));
    }
    // §4.1 additive contract: omit when zero so a pre-§4 / deadline-less
    // join's entity bytes stay identical to before this proposal.
    if join.round_id != 0 {
        fields.push((
            entity_ecf::text("round_id"),
            entity_ecf::integer(join.round_id as i64),
        ));
    }

    entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))
}

fn encode_resource_target(rt: &entity_capability::ResourceTarget) -> entity_ecf::Value {
    let mut fields = vec![];
    if !rt.exclude.is_empty() {
        let arr: Vec<entity_ecf::Value> = rt.exclude.iter().map(entity_ecf::text).collect();
        fields.push((entity_ecf::text("exclude"), entity_ecf::Value::Array(arr)));
    }
    let targets: Vec<entity_ecf::Value> = rt.targets.iter().map(entity_ecf::text).collect();
    fields.push((
        entity_ecf::text("targets"),
        entity_ecf::Value::Array(targets),
    ));
    entity_ecf::Value::Map(fields)
}

fn encode_transform(t: &TransformData) -> entity_ecf::Value {
    let mut fields = vec![];
    if let Some(ref e) = t.extract {
        fields.push((entity_ecf::text("extract"), entity_ecf::text(e)));
    }
    if let Some(ref op) = t.operation_extract {
        fields.push((entity_ecf::text("operation_extract"), entity_ecf::text(op)));
    }
    if let Some(ref re) = t.resource_extract {
        fields.push((entity_ecf::text("resource_extract"), entity_ecf::text(re)));
    }
    if let Some(ref s) = t.select {
        let pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = s
            .iter()
            .map(|(k, v)| (entity_ecf::text(k), entity_ecf::text(v)))
            .collect();
        fields.push((entity_ecf::text("select"), entity_ecf::Value::Map(pairs)));
    }
    if let Some(ref te) = t.target_extract {
        fields.push((entity_ecf::text("target_extract"), entity_ecf::text(te)));
    }
    // G1 §2.2: ordered list — Array preserves op order through to_ecf.
    if !t.transform_ops.is_empty() {
        let ops: Vec<entity_ecf::Value> = t.transform_ops.iter().map(encode_transform_op).collect();
        fields.push((
            entity_ecf::text("transform_ops"),
            entity_ecf::Value::Array(ops),
        ));
    }
    entity_ecf::Value::Map(fields)
}

fn encode_transform_op(o: &TransformOp) -> entity_ecf::Value {
    let mut fields = vec![(entity_ecf::text("op"), entity_ecf::text(&o.op))];
    if let Some(ref f) = o.field {
        fields.push((entity_ecf::text("field"), entity_ecf::text(f)));
    }
    if let Some(ref i) = o.into {
        fields.push((entity_ecf::text("into"), entity_ecf::text(i)));
    }
    if let Some(ref fs) = o.fields {
        let arr: Vec<entity_ecf::Value> = fs.iter().map(entity_ecf::text).collect();
        fields.push((entity_ecf::text("fields"), entity_ecf::Value::Array(arr)));
    }
    if let Some(ref p) = o.prefix {
        fields.push((entity_ecf::text("prefix"), entity_ecf::text(p)));
    }
    if let Some(ref l) = o.literal {
        fields.push((entity_ecf::text("literal"), entity_ecf::text(l)));
    }
    if let Some(ref f) = o.from {
        fields.push((entity_ecf::text("from"), entity_ecf::text(f)));
    }
    if let Some(ref tt) = o.to {
        fields.push((entity_ecf::text("to"), entity_ecf::text(tt)));
    }
    if let Some(ref s) = o.sep {
        fields.push((entity_ecf::text("sep"), entity_ecf::text(s)));
    }
    if let Some(ref r) = o.range {
        fields.push((entity_ecf::text("range"), entity_ecf::text(r)));
    }
    entity_ecf::Value::Map(fields)
}

fn encode_received_map(received: &HashMap<String, Vec<u8>>) -> Vec<u8> {
    // Each slot value is `primitive/any` per EXTENSION-CONTINUATION §2.3 —
    // splice inline, not wrap. See note in encode_continuation.
    let pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = received
        .iter()
        .map(|(k, v)| {
            let val: ciborium::Value =
                ciborium::from_reader(v.as_slice()).unwrap_or(ciborium::Value::Null);
            (entity_ecf::text(k), val)
        })
        .collect();
    entity_ecf::to_ecf(&entity_ecf::Value::Map(pairs))
}

/// The key under which a fire-partial dispatch carries its explicit
/// incomplete marker into the assembled params, alongside the partial
/// `received` (STANDING-MODEL §4 mechanism 2). Only ever present on a
/// fire-partial round — a complete round assembles exactly the bytes it did
/// before this proposal (Go: `JoinIncompleteField`, `"incomplete"`).
const JOIN_INCOMPLETE_FIELD: &str = "incomplete";

/// Same as [`encode_received_map`], with an `incomplete: {missing, expected}`
/// field spliced in alongside the slot values — the fire-partial payload.
fn encode_received_map_with_incomplete(
    received: &HashMap<String, Vec<u8>>,
    missing: &[String],
    expected: &[String],
) -> Vec<u8> {
    let mut pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = received
        .iter()
        .map(|(k, v)| {
            let val: ciborium::Value =
                ciborium::from_reader(v.as_slice()).unwrap_or(ciborium::Value::Null);
            (entity_ecf::text(k), val)
        })
        .collect();
    let missing_arr: Vec<entity_ecf::Value> = missing.iter().map(entity_ecf::text).collect();
    let expected_arr: Vec<entity_ecf::Value> = expected.iter().map(entity_ecf::text).collect();
    pairs.push((
        entity_ecf::text(JOIN_INCOMPLETE_FIELD),
        entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("missing"),
                entity_ecf::Value::Array(missing_arr),
            ),
            (
                entity_ecf::text("expected"),
                entity_ecf::Value::Array(expected_arr),
            ),
        ]),
    ));
    entity_ecf::to_ecf(&entity_ecf::Value::Map(pairs))
}

/// STANDING-MODEL §4 mechanism 2: whether `join`'s current round has begun
/// and exceeded its completion deadline at `now_ms` without filling every
/// slot. False whenever no deadline is set (wait-forever), no round has
/// started (an idle standing join has nothing to abandon), or the round is
/// already complete.
fn join_round_incomplete(join: &JoinData, now_ms: u64) -> bool {
    let (Some(deadline), Some(started)) = (join.completion_deadline_ms, join.round_started_ms)
    else {
        return false;
    };
    if join.received.len() >= join.expected.len() {
        return false;
    }
    now_ms > started + deadline
}

/// The expected slots absent from `received`, in `expected` order — the
/// order every join read uses, so a marker naming them is stable.
fn join_missing_slots(join: &JoinData) -> Vec<String> {
    join.expected
        .iter()
        .filter(|s| !join.received.contains_key(*s))
        .cloned()
        .collect()
}

/// STANDING-MODEL §4 mechanism 1: the slots that arrived carrying a non-2xx
/// status, in `expected` order.
fn join_error_slots(expected: &[String], received_status: &HashMap<String, u32>) -> Vec<String> {
    expected
        .iter()
        .filter(|s| received_status.contains_key(*s))
        .cloned()
        .collect()
}

/// STANDING-MODEL §4/§4.1: clear the round clock, per-slot statuses, and
/// `received` together (never separately — a stale `round_started_ms` would
/// let the NEXT round inherit this round's deadline and abandon itself
/// early, and a non-advanced `round_id` would let a straggler from the round
/// just closed pass the §4.1 guard into the next one), and advance the round
/// generation — but only for a deadline-carrying join (the joins §4.1's
/// abandon path applies to; a wait-forever join never turns a round over and
/// stays byte-identical to pre-§4, `round_id` omitted on the wire).
fn reset_join_round(join: JoinData) -> JoinData {
    let bump = join.completion_deadline_ms.is_some();
    JoinData {
        received: HashMap::new(),
        received_status: HashMap::new(),
        round_started_ms: None,
        round_id: if bump {
            join.round_id + 1
        } else {
            join.round_id
        },
        ..join
    }
}

/// STANDING-MODEL §4.1: the 200 response to a slot advance dropped as a
/// stale-round straggler — 200, not a non-2xx, so the advancer does not
/// retry-storm the same stale slot forever (the request was well-formed;
/// the slot was just late).
fn join_slot_dropped_stale(
    slot_name: &str,
    targeted_round: u64,
    current_round: u64,
) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("advanced"), entity_ecf::bool_val(false)),
        (entity_ecf::text("dropped"), entity_ecf::text("stale_round")),
        (entity_ecf::text("slot"), entity_ecf::text(slot_name)),
        (
            entity_ecf::text("targeted_round"),
            entity_ecf::integer(targeted_round as i64),
        ),
        (
            entity_ecf::text("current_round"),
            entity_ecf::integer(current_round as i64),
        ),
    ]));
    let result = Entity::new("system/continuation/advancement-result", data).unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    }
}

// ---------------------------------------------------------------------------
// Transform + assemble logic
// ---------------------------------------------------------------------------

/// Run the result transform pipeline (EXTENSION-CONTINUATION §2.2 / §3.6):
/// `extract -> select -> transform_ops`, in that order, on the same value.
/// Returns the post-pipeline value encoded as bytes — the SINGLE value that
/// both dispatch-mode params assembly and the `*_extract` EXECUTE-field
/// resolution operate on (§2.2: "both operate on the post-extract/post-select
/// value").
///
/// Best-effort and total: transforms MUST NOT produce errors (§2.2). On
/// result CBOR-decode failure, or an `extract` path that misses, the
/// original unmodified result bytes pass through. A `select` source that
/// misses yields a null entry (not a fallback to the original).
fn apply_transform(
    result_bytes: &[u8],
    transform: &Option<TransformData>,
    included: &HashMap<Hash, Entity>,
) -> Result<Vec<u8>, HandlerError> {
    let transform = match transform {
        Some(t) => t,
        None => return Ok(result_bytes.to_vec()),
    };

    // §2.2: CBOR decode failure ⇒ pass original unmodified result through.
    let mut value: ciborium::Value = match ciborium::from_reader(result_bytes) {
        Ok(v) => v,
        Err(_) => return Ok(result_bytes.to_vec()),
    };

    // 1. extract — miss ⇒ keep prior value (pass-through), never error.
    if let Some(ref extract_path) = transform.extract {
        if let Some(extracted) = navigate_opt(&value, extract_path) {
            value = extracted;
        }
    }

    // 2. select — operates on the (post-extract) value; missing source ⇒
    //    null entry. An all-null map is passed through as-is (§2.2).
    if let Some(ref select_map) = transform.select {
        let mut pairs = Vec::new();
        for (dest_key, source_path) in select_map {
            let v = navigate_opt(&value, source_path).unwrap_or(ciborium::Value::Null);
            pairs.push((ciborium::Value::Text(dest_key.clone()), v));
        }
        value = ciborium::Value::Map(pairs);
    }

    // 3. transform_ops — applied after extract/select, before *_extract.
    for op in &transform.transform_ops {
        value = apply_transform_op(value, op, included);
    }

    let mut buf = Vec::new();
    ciborium::into_writer(&value, &mut buf)
        .map_err(|e| HandlerError::Internal(format!("encode transformed: {}", e)))?;
    Ok(buf)
}

// `error_code_from_result` removed in v1.19 migration — replaced by
// `read_result_code` (returns Option<String>) which the new v1.19 §3.10.5
// `{reason}` = `result.data.code` single-rule flow uses directly.

/// Best-effort dotted-path navigation: `None` if any segment is missing or
/// the value is not a map at that point. Unlike [`navigate_path`], never
/// errors — the §2.2 "transforms do not produce errors" contract.
fn navigate_opt(val: &ciborium::Value, path: &str) -> Option<ciborium::Value> {
    let mut current = val.clone();
    for segment in path.split('.') {
        let map = current.as_map()?;
        let found = map
            .iter()
            .find(|(k, _)| k.as_text() == Some(segment))
            .map(|(_, v)| v.clone())?;
        current = found;
    }
    Some(current)
}

/// Apply one `transform_ops` op to the pipeline value (EXTENSION-CONTINUATION
/// §2.2). Total/pure/bounded: ops address named fields of a map value; a
/// missing field, wrong value type, or non-map input is a documented no-op
/// (returns the value unchanged). Unknown `op` is rejected at install
/// (`validate_transform_ops`), so by the time this runs every op is known.
fn apply_transform_op(
    value: ciborium::Value,
    op: &TransformOp,
    included: &HashMap<Hash, Entity>,
) -> ciborium::Value {
    let mut pairs = match value {
        ciborium::Value::Map(m) => m,
        // Ops are field plumbing on a map; anything else ⇒ no-op (total).
        other => return other,
    };

    // Read a string field by name from the current map.
    let get_str = |pairs: &[(ciborium::Value, ciborium::Value)], name: &str| -> Option<String> {
        pairs
            .iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
    };
    // Set (replace-or-insert) a field to a value.
    fn set_field(
        pairs: &mut Vec<(ciborium::Value, ciborium::Value)>,
        name: &str,
        v: ciborium::Value,
    ) {
        pairs.retain(|(k, _)| k.as_text() != Some(name));
        pairs.push((ciborium::Value::Text(name.to_string()), v));
    }

    match op.op.as_str() {
        "strip_prefix" => {
            if let (Some(field), Some(prefix)) = (&op.field, &op.prefix) {
                if let Some(s) = get_str(&pairs, field) {
                    let out = s.strip_prefix(prefix.as_str()).unwrap_or(&s).to_string();
                    set_field(&mut pairs, field, ciborium::Value::Text(out));
                }
            }
        }
        "prepend" => {
            if let (Some(field), Some(lit)) = (&op.field, &op.literal) {
                if let Some(s) = get_str(&pairs, field) {
                    set_field(
                        &mut pairs,
                        field,
                        ciborium::Value::Text(format!("{lit}{s}")),
                    );
                }
            }
        }
        "append" => {
            if let (Some(field), Some(lit)) = (&op.field, &op.literal) {
                if let Some(s) = get_str(&pairs, field) {
                    set_field(
                        &mut pairs,
                        field,
                        ciborium::Value::Text(format!("{s}{lit}")),
                    );
                }
            }
        }
        "join" => {
            if let (Some(fields), Some(into)) = (&op.fields, &op.into) {
                let sep = op.sep.as_deref().unwrap_or("");
                let parts: Vec<String> = fields
                    .iter()
                    .map(|f| get_str(&pairs, f).unwrap_or_default())
                    .collect();
                set_field(&mut pairs, into, ciborium::Value::Text(parts.join(sep)));
            }
        }
        "replace_literal" => {
            if let (Some(field), Some(from), Some(to)) = (&op.field, &op.from, &op.to) {
                if let Some(s) = get_str(&pairs, field) {
                    set_field(
                        &mut pairs,
                        field,
                        ciborium::Value::Text(s.replace(from.as_str(), to)),
                    );
                }
            }
        }
        "split" => {
            if let (Some(field), Some(sep), Some(into)) = (&op.field, &op.sep, &op.into) {
                if let Some(s) = get_str(&pairs, field) {
                    let parts: Vec<ciborium::Value> = s
                        .split(sep.as_str())
                        .map(|p| ciborium::Value::Text(p.to_string()))
                        .collect();
                    set_field(&mut pairs, into, ciborium::Value::Array(parts));
                }
            }
        }
        "slice" => {
            if let (Some(field), Some(range), Some(into)) = (&op.field, &op.range, &op.into) {
                if let Some(s) = get_str(&pairs, field) {
                    let sliced = slice_by_range(&s, range);
                    set_field(&mut pairs, into, ciborium::Value::Text(sliced));
                }
            }
        }
        // EXTENSION-CONTINUATION v1.15 §2.2: project map keys into an array
        // at `into`. Singular `field` projects one map's keys; plural
        // `fields:[...]` concatenates each listed map's keys in list order.
        // Field navigation follows the dotted-path rules from `extract`.
        //
        // Best-effort rules per §2.2:
        // - Empty `into` (absent or empty string) → silent no-op (no write).
        // - Empty map source → write empty array.
        // - Singular form, missing or non-map source → no-op (no write).
        // - Plural form: missing/non-map entries are individually skipped;
        //   surviving maps' keys are concatenated; if every entry is missing
        //   the result is still an empty-array write (concatenation of zero
        //   maps is the empty array).
        //
        // Mutual exclusivity (both `field` and `fields`) is rejected at
        // install (`validate_transform_ops` → `InvalidArgs`); apply never
        // sees both set.
        "collect_keys" => {
            let into = match op.into.as_deref() {
                Some(s) if !s.is_empty() => s,
                _ => return ciborium::Value::Map(pairs),
            };
            let cur = ciborium::Value::Map(pairs.clone());
            let mut keys: Vec<ciborium::Value> = Vec::new();
            let write = match (&op.field, &op.fields) {
                (Some(f), None) => {
                    // Singular: missing or non-map source is no-op.
                    match navigate_opt(&cur, f).as_ref().and_then(|v| v.as_map()) {
                        Some(m) => {
                            for (k, _) in m {
                                if let Some(s) = k.as_text() {
                                    keys.push(ciborium::Value::Text(s.to_string()));
                                }
                            }
                            true
                        }
                        None => false,
                    }
                }
                (None, Some(fs)) => {
                    // Plural: skip missing/non-map individually; still write
                    // the (possibly empty) concatenation.
                    for src in fs {
                        let Some(v) = navigate_opt(&cur, src) else {
                            continue;
                        };
                        let Some(m) = v.as_map() else { continue };
                        for (k, _) in m {
                            if let Some(s) = k.as_text() {
                                keys.push(ciborium::Value::Text(s.to_string()));
                            }
                        }
                    }
                    true
                }
                // Neither `field` nor `fields` set: no-op.
                _ => false,
            };
            if write {
                set_field(&mut pairs, into, ciborium::Value::Array(keys));
            }
        }
        // EXTENSION-CONTINUATION v1.17 §2.2: read `field` as a system/hash and
        // replace it with the entity bound to that hash in the envelope's
        // `included` map. Pure envelope navigation (§3.1 receiver already
        // resolves EXECUTE.data hash-refs from `included`; this exposes the
        // same navigation to transforms — NOT a tree/store read). Total:
        //   - field missing from the map → no-op
        //   - field present but not bytes (not a hash) → no-op
        //   - field is bytes but Hash::from_bytes fails → no-op
        //   - hash absent from `included` → no-op
        // On hit, the entity is written back as a map {type, data, content_hash}
        // — the same inline-entity shape that EXECUTE.params uses (§3.4), so
        // downstream `extract`/`select`/`apply` see a familiar structure and
        // assemble_params can splice it directly.
        "deref_included" => {
            if let Some(field) = &op.field {
                if let Some(ciborium::Value::Bytes(bytes)) = pairs
                    .iter()
                    .find(|(k, _)| k.as_text() == Some(field.as_str()))
                    .map(|(_, v)| v.clone())
                {
                    if let Ok(h) = Hash::from_bytes(&bytes) {
                        if let Some(entity) = included.get(&h) {
                            let data_val: ciborium::Value =
                                ciborium::from_reader(entity.data.as_slice())
                                    .unwrap_or(ciborium::Value::Bytes(entity.data.clone()));
                            let inline = ciborium::Value::Map(vec![
                                (
                                    ciborium::Value::Text("content_hash".to_string()),
                                    ciborium::Value::Bytes(h.to_bytes().to_vec()),
                                ),
                                (ciborium::Value::Text("data".to_string()), data_val),
                                (
                                    ciborium::Value::Text("type".to_string()),
                                    ciborium::Value::Text(entity.entity_type.clone()),
                                ),
                            ]);
                            set_field(&mut pairs, field, inline);
                        }
                    }
                }
            }
        }
        // Unreachable: validate_transform_ops rejects unknown ops at install
        // (§8.1 fail-closed). Defensive no-op if it ever slips through.
        _ => {}
    }

    ciborium::Value::Map(pairs)
}

/// Bounded char-slice by a `"start:end"` range (either side may be empty for
/// open-ended). Out-of-range / unparseable ⇒ the original string (total).
fn slice_by_range(s: &str, range: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let (lo, hi) = match range.split_once(':') {
        Some((a, b)) => {
            let lo = if a.is_empty() {
                0
            } else {
                match a.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => return s.to_string(),
                }
            };
            let hi = if b.is_empty() {
                n
            } else {
                match b.parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => return s.to_string(),
                }
            };
            (lo, hi)
        }
        None => return s.to_string(),
    };
    if lo > hi || lo > n {
        return s.to_string();
    }
    chars[lo..hi.min(n)].iter().collect()
}

/// Install-time validation outcome for `transform_ops`.
/// Distinguishes the two install-time rejection contracts:
/// - `UnknownOp(name)` → fail-closed unknown `op` (§2.2 / §8.1 G1),
///   status `400 unknown_transform_op`.
/// - `InvalidArgs(message)` → recognized op with invalid args (§2.2,
///   v1.15: `collect_keys` mutual exclusivity), status
///   `400 invalid_transform_args`.
enum TransformOpsError {
    UnknownOp(String),
    InvalidArgs(String),
}

/// Validate `transform_ops` at install (EXTENSION-CONTINUATION §8.1, G1 +
/// v1.15 collect_keys mutual exclusivity). Returns the first failure.
fn validate_transform_ops(transform: &Option<TransformData>) -> Result<(), TransformOpsError> {
    if let Some(t) = transform {
        for op in &t.transform_ops {
            if !KNOWN_TRANSFORM_OPS.contains(&op.op.as_str()) {
                return Err(TransformOpsError::UnknownOp(op.op.clone()));
            }
            // v1.15 §2.2: collect_keys MUST NOT carry both `field` and
            // `fields`. The op IS recognized; the args are invalid.
            if op.op == "collect_keys" && op.field.is_some() && op.fields.is_some() {
                return Err(TransformOpsError::InvalidArgs(
                    "collect_keys: field and fields are mutually exclusive".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// EXTENSION-CONTINUATION §3.6 `resolve_or_default`: a `*_extract` dotted
/// path into the post-pipeline value overrides the static EXECUTE field
/// when present AND it resolves to a non-null string; otherwise the static
/// default is used.
fn resolve_or_default(
    value: &ciborium::Value,
    extract_path: &Option<String>,
    default: &str,
) -> String {
    let path = match extract_path {
        Some(p) => p,
        None => return default.to_string(),
    };
    match navigate_opt(value, path) {
        Some(ciborium::Value::Text(s)) => s,
        _ => default.to_string(),
    }
}

/// EXTENSION-CONTINUATION §3.6 `resolve_or_default_resource`: like
/// [`resolve_or_default`] but wraps the extracted value into a
/// `system/protocol/resource-target` — string ⇒ `{targets:[s]}`, array of
/// strings ⇒ `{targets: arr}`, an object already shaped as a resource
/// target ⇒ as-is. Navigation miss / unusable shape ⇒ static default.
fn resolve_or_default_resource(
    value: &ciborium::Value,
    extract_path: &Option<String>,
    default: &Option<entity_capability::ResourceTarget>,
) -> Option<entity_capability::ResourceTarget> {
    let path = match extract_path {
        Some(p) => p,
        None => return default.clone(),
    };
    let extracted = match navigate_opt(value, path) {
        Some(v) => v,
        None => return default.clone(),
    };
    match extracted {
        ciborium::Value::Text(s) => Some(entity_capability::ResourceTarget {
            targets: vec![s],
            exclude: Vec::new(),
        }),
        ciborium::Value::Array(arr) => {
            let targets: Vec<String> = arr
                .iter()
                .filter_map(|e| e.as_text().map(|s| s.to_string()))
                .collect();
            if targets.is_empty() {
                default.clone()
            } else {
                Some(entity_capability::ResourceTarget {
                    targets,
                    exclude: Vec::new(),
                })
            }
        }
        ciborium::Value::Map(_) => {
            // Already a well-formed resource target object? (has `targets`)
            decode_resource_target(&extracted).or_else(|| default.clone())
        }
        _ => default.clone(),
    }
}

// `navigate_path` (erroring on a missing segment) was removed in v1.9:
// EXTENSION-CONTINUATION §2.2 mandates transforms are best-effort and MUST
// NOT produce errors, so all navigation now goes through `navigate_opt`
// (miss ⇒ None, never Err). Keeping the erroring variant invited
// reintroducing the §2.2 violation.

/// EXTENSION-CONTINUATION v1.16 §3.6 Step 2 — Merge dispatch-mode.
///
/// Shallow-union the post-transform map value into static `cont_params` at
/// top level. Result keys win on collision. A non-map value degrades to
/// static-only params (caller is expected to bind a `merge_value_not_map`
/// lost-error marker per §3.4). Returns `(assembled_params, degraded)`
/// where `degraded` is true iff the transformed value was not a map.
fn assemble_params_merge(
    cont_params: &Option<Vec<u8>>,
    transformed: &[u8],
) -> Result<(Vec<u8>, bool), HandlerError> {
    let result_val: ciborium::Value = ciborium::from_reader(transformed)
        .map_err(|e| HandlerError::InvalidParams(format!("decode result: {}", e)))?;
    let static_val: ciborium::Value = match cont_params {
        Some(bytes) => ciborium::from_reader(bytes.as_slice())
            .map_err(|e| HandlerError::InvalidParams(format!("decode params: {}", e)))?,
        None => ciborium::Value::Map(Vec::new()),
    };

    let static_map = match static_val {
        ciborium::Value::Map(m) => m,
        ciborium::Value::Null => Vec::new(),
        _ => {
            return Err(HandlerError::InvalidParams(
                "result_merge requires static params to be a map (or absent)".into(),
            ));
        }
    };

    let result_map = match result_val {
        ciborium::Value::Map(m) => m,
        _ => {
            // Degrade: static-only params, caller emits lost-error marker.
            let mut buf = Vec::new();
            ciborium::into_writer(&ciborium::Value::Map(static_map), &mut buf)
                .map_err(|e| HandlerError::Internal(format!("encode static: {}", e)))?;
            return Ok((buf, true));
        }
    };

    // Shallow union: start with static, replace any key the result also
    // sets. Result keys win on collision.
    let mut merged: Vec<(ciborium::Value, ciborium::Value)> = static_map;
    for (rk, rv) in result_map {
        merged.retain(|(k, _)| {
            // Compare by text-key when both are text, else fall back to
            // value equality on the key.
            match (k.as_text(), rk.as_text()) {
                (Some(a), Some(b)) => a != b,
                _ => k != &rk,
            }
        });
        merged.push((rk, rv));
    }

    let mut buf = Vec::new();
    ciborium::into_writer(&ciborium::Value::Map(merged), &mut buf)
        .map_err(|e| HandlerError::Internal(format!("encode merged: {}", e)))?;
    Ok((buf, false))
}

/// Assemble dispatch params from continuation params, result_field, and result value.
fn assemble_params(
    cont_params: &Option<Vec<u8>>,
    result_field: &Option<String>,
    result_bytes: &[u8],
) -> Result<Vec<u8>, HandlerError> {
    match (cont_params, result_field) {
        // Neither params nor result_field: pass-through
        (None, None) => Ok(result_bytes.to_vec()),

        // Params + result_field: inject.
        //
        // ⛔ **The previous step's result is spliced as RAW BYTES.** It used to
        // be decoded into a `ciborium::Value` and written back with
        // `into_writer`, which normalizes non-minimal integer and length
        // encodings and folds indefinite-length items to definite. A result
        // entity's `data` is a CBOR item and §5.4 byte fidelity binds it, so
        // that round trip re-addressed anything our own codec would not have
        // authored — and this function is the **third** hop on `follow`'s
        // `extract → merge` leg (after the extract envelope and the SDK's
        // params builder), so a fix at either of those alone would not have
        // survived here. `cbor_map_set_raw` copies every other field's value
        // slice verbatim too, so the params this closure did not touch are
        // equally untouched.
        (Some(params_bytes), Some(field)) => {
            entity_wire::cbor_map_set_raw(params_bytes, field, result_bytes).map_err(|e| {
                HandlerError::InvalidParams(format!("params not a map for injection: {e}"))
            })
        }

        // Params but no result_field: trigger mode
        (Some(params_bytes), None) => Ok(params_bytes.clone()),

        // result_field without params: error
        (None, Some(_)) => Err(HandlerError::InvalidParams(
            "result_field without params is invalid".into(),
        )),
    }
}

/// Merge resolution into suspended params.
fn merge_resolution(
    params: &Option<Vec<u8>>,
    resolution: &Option<Vec<u8>>,
) -> Result<Vec<u8>, HandlerError> {
    match (params, resolution) {
        (Some(p), Some(r)) => {
            let mut params_val: ciborium::Value = ciborium::from_reader(p.as_slice())
                .map_err(|e| HandlerError::InvalidParams(format!("decode params: {}", e)))?;
            let res_val: ciborium::Value = ciborium::from_reader(r.as_slice())
                .map_err(|e| HandlerError::InvalidParams(format!("decode resolution: {}", e)))?;

            if let (ciborium::Value::Map(ref mut pm), ciborium::Value::Map(rm)) =
                (&mut params_val, res_val)
            {
                for (k, v) in rm {
                    // Resolution keys overwrite params
                    pm.retain(|(pk, _)| pk != &k);
                    pm.push((k, v));
                }
            }

            let mut buf = Vec::new();
            ciborium::into_writer(&params_val, &mut buf)
                .map_err(|e| HandlerError::Internal(format!("encode merged: {}", e)))?;
            Ok(buf)
        }
        (Some(p), None) => Ok(p.clone()),
        (None, Some(r)) => Ok(r.clone()),
        (None, None) => Ok(entity_ecf::to_ecf(&entity_ecf::Value::Null)),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn advancement_result(advanced: bool) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("advanced"),
        entity_ecf::bool_val(advanced),
    )]));
    let result = Entity::new("system/continuation/advancement-result", data).unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    }
}

fn advancement_not_found() -> HandlerResult {
    advancement_result(false)
}

/// §3.9 result for a chain-depth suspension. Per ENTITY-CORE-PROTOCOL §3.9 the
/// dispatch layer returns `{status: 429, result: {code: "bounds_exceeded",
/// suspended_at: <path>}}`: **429**, not 200 — the causal chain hit its ceiling.
///
/// Two consumers depend on the 429 + `code`:
/// - **The suspending advance's own caller** (a synchronous self-referential
///   chain, CONTINUATION §3.9 cb2): the triggering advancement forward-dispatched
///   *into* this one, so it observes this 429 as a non-2xx forward-dispatch
///   result and — per §3.10.2 — binds a lost-error marker whose `{reason}` is
///   this `code` (`bounds_exceeded`). That marker is the observable depth brake.
/// - **An operator** reading `suspended_at`/`suspended_path` to `resume` the
///   persisted `system/continuation/suspended` entity (the resume affordance).
///
/// `advanced`/`suspended`/`suspended_path` are retained for the resume
/// affordance and backward compatibility; `code`/`suspended_at` are the §3.9
/// wire shape.
/// A join write or read the store could not do, as the handler's error.
fn join_storage_error(path: &str, e: &entity_store::StoreError) -> HandlerError {
    HandlerError::Internal(format!("storage_error: the join at {path}: {e}"))
}

fn suspended_result(reason: &str, suspended_path: &str) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("advanced"), entity_ecf::bool_val(false)),
        (entity_ecf::text("code"), entity_ecf::text(reason)),
        (entity_ecf::text("reason"), entity_ecf::text(reason)),
        (entity_ecf::text("suspended"), entity_ecf::bool_val(true)),
        (
            entity_ecf::text("suspended_at"),
            entity_ecf::text(suspended_path),
        ),
        (
            entity_ecf::text("suspended_path"),
            entity_ecf::text(suspended_path),
        ),
    ]));
    let result = Entity::new("system/continuation/advancement-result", data).unwrap();
    HandlerResult {
        status: STATUS_RATE_LIMITED,
        result,
        included: std::collections::HashMap::new(),
    }
}

fn error_result(status: u32, code: &str, message: &str) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    // Canonical error entity type per `entity_types::TYPE_ERROR`. The
    // cross-impl validator keys on this type to extract `code` from
    // `data`; a non-canonical type leaves consumers (SDKs, conformance
    // probes) defaulting to a generic `bad_request` and surfacing as a
    // false-negative finding (R-1, Go cross-impl validation).
    let result = Entity::new(entity_types::TYPE_ERROR, data).unwrap();
    HandlerResult {
        status,
        result,
        included: std::collections::HashMap::new(),
    }
}

#[cfg(test)]
mod tests {
    // Rows plant and read fixtures through the index's synchronous primitives
    // (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;

    /// ⛔ **An absent delivery-spec `operation` is `receive`** at the one decode
    /// both `deliver_to` and `on_error` go through (go `-27-b` §2): it was `""`,
    /// and a continuation dispatched its delivery with an empty operation.
    ///
    /// Mutation run: the `"receive"` default back to `String::new()` → RED.
    #[test]
    fn an_absent_delivery_operation_decodes_as_receive() {
        let spec = |with_op: bool| {
            let mut m = vec![(entity_ecf::text("uri"), entity_ecf::text("/p/inbox"))];
            if with_op {
                m.push((entity_ecf::text("operation"), entity_ecf::text("notify")));
            }
            entity_ecf::Value::Map(m)
        };
        let cont = Entity::new(
            "system/continuation",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("target"),
                    entity_ecf::text("/p/system/tree"),
                ),
                (entity_ecf::text("operation"), entity_ecf::text("get")),
                (entity_ecf::text("deliver_to"), spec(false)),
                (entity_ecf::text("on_error"), spec(false)),
            ])),
        )
        .unwrap();
        let decoded = decode_continuation(&cont).expect("decodes");
        assert_eq!(
            decoded.deliver_to.map(|d| d.operation).as_deref(),
            Some("receive")
        );
        assert_eq!(
            decoded.on_error.map(|d| d.operation).as_deref(),
            Some("receive")
        );
        assert_eq!(
            decode_deliver_to(&spec(true))
                .map(|d| d.operation)
                .as_deref(),
            Some("notify"),
            "a present operation is kept"
        );
    }
    use entity_store::LocationIndex;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn test_peer_id() -> String {
        entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_id()
            .to_string()
    }

    fn make_handler() -> ContinuationHandler {
        ContinuationHandler::new(
            Arc::new(MemoryContentStore::new()),
            entity_store::Unhooked::over(Arc::new(MemoryLocationIndex::new())),
            test_peer_id(),
        )
    }

    /// A write pipeline whose **compare-and-swap forms all answer one fixed
    /// [`entity_store::CasError`]**, every other read and write delegated to an [`Unhooked`]
    /// pipeline over `inner`: for a row about what a caller does with a refused or
    /// a lost compare-and-swap (`Refused` must end a retry loop; `Mismatch`
    /// forever must not spin it).
    ///
    /// [`Unhooked`]: entity_store::Unhooked
    struct CasAnswers {
        inner: entity_store::Unhooked,
        answer: entity_store::CasError,
        tries: std::sync::atomic::AtomicUsize,
    }

    impl CasAnswers {
        fn new(
            inner: std::sync::Arc<dyn entity_store::LocationIndex>,
            answer: entity_store::CasError,
        ) -> Self {
            Self {
                inner: entity_store::Unhooked::new(inner),
                answer,
                tries: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        /// Compare-and-swaps asked, of every form.
        fn tries(&self) -> usize {
            self.tries.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn refuse<T>(&self) -> Result<T, entity_store::CasError> {
            self.tries
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(self.answer.clone())
        }
    }

    impl entity_store::LocationIndex for CasAnswers {
        fn set(&self, path: &str, hash: Hash) {
            self.inner.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            self.inner.get(path)
        }
        fn has(&self, path: &str) -> bool {
            self.inner.has(path)
        }
        fn remove(&self, path: &str) -> Option<Hash> {
            self.inner.remove(path)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            self.inner.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.inner.len_prefix(prefix)
        }
        fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
            self.inner.lookup(path)
        }
        fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
            self.inner.probe(path)
        }
        fn scan<'a>(
            &'a self,
            prefix: &'a str,
            after: Option<&'a str>,
            limit: usize,
        ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
            self.inner.scan(prefix, after, limit)
        }
        fn compare_and_swap(
            &self,
            _: &str,
            _: Hash,
            _: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.refuse()
        }
        fn compare_and_remove(&self, _: &str, _: Hash) -> Result<Hash, entity_store::CasError> {
            self.refuse()
        }
        fn compare_and_create(&self, _: &str, _: Hash) -> Result<(), entity_store::CasError> {
            self.refuse()
        }
    }

    impl entity_store::WritePipeline for CasAnswers {
        fn set_async<'a>(
            &'a self,
            path: &'a str,
            hash: Hash,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<'a, entity_store::CascadeResult> {
            self.inner.set_async(path, hash, ctx)
        }
        fn set_carrying_async<'a>(
            &'a self,
            path: &'a str,
            hash: Hash,
            ctx: entity_store::EmitContext,
            carried: &'a std::collections::HashMap<Hash, Entity>,
            binds: &'a std::collections::HashSet<Hash>,
        ) -> entity_store::PipelineFuture<'a, entity_store::CascadeResult> {
            self.inner
                .set_carrying_async(path, hash, ctx, carried, binds)
        }
        fn keep_before_bind_async<'a>(
            &'a self,
            path: &'a str,
            hash: Hash,
            carried: &'a std::collections::HashMap<Hash, Entity>,
            binds: &'a std::collections::HashSet<Hash>,
        ) -> entity_store::PipelineFuture<'a, Vec<entity_store::PreBindRelease>> {
            self.inner
                .keep_before_bind_async(path, hash, carried, binds)
        }
        fn merge_committed_async<'a>(
            &'a self,
            applied: &'a [(String, Hash)],
        ) -> entity_store::PipelineFuture<'a, ()> {
            self.inner.merge_committed_async(applied)
        }
        fn remove_async<'a>(
            &'a self,
            path: &'a str,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<'a, (Option<Hash>, entity_store::CascadeResult)> {
            self.inner.remove_async(path, ctx)
        }
        fn compare_and_swap_async<'a>(
            &'a self,
            _: &'a str,
            _: Hash,
            _: Hash,
            _: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<
            'a,
            Result<entity_store::CascadeResult, entity_store::CasError>,
        > {
            let answer = self.refuse();
            Box::pin(std::future::ready(answer))
        }
        fn compare_and_remove_async<'a>(
            &'a self,
            _: &'a str,
            _: Hash,
            _: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<
            'a,
            Result<(Hash, entity_store::CascadeResult), entity_store::CasError>,
        > {
            let answer = self.refuse();
            Box::pin(std::future::ready(answer))
        }
        fn compare_and_create_async<'a>(
            &'a self,
            _: &'a str,
            _: Hash,
            _: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<
            'a,
            Result<entity_store::CascadeResult, entity_store::CasError>,
        > {
            let answer = self.refuse();
            Box::pin(std::future::ready(answer))
        }
    }

    /// A continuation with `remaining_executions: Some(3)`, bound at `path`
    /// under a pipeline whose every compare-and-swap answers `answer`.
    fn handler_whose_cas_answers(
        answer: entity_store::CasError,
    ) -> (ContinuationHandler, Arc<CasAnswers>, String) {
        let cs = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(CasAnswers::new(inner.clone(), answer));
        let cont = ContinuationData {
            target: "/x/app/target".into(),
            operation: "run".into(),
            resource: None,
            params: None,
            result_field: None,
            result_merge: false,
            result_transform: None,
            on_error: None,
            deliver_to: None,
            remaining_executions: Some(3),
            dispatch_capability: None,
        };
        let e = Entity::new("system/continuation", encode_continuation(&cont)).unwrap();
        let path = format!("/{}/system/continuation/c1", test_peer_id());
        inner.set(&path, cs.put(e).unwrap());
        let h = ContinuationHandler::new(cs, pipeline.clone(), test_peer_id());
        (h, pipeline, path)
    }

    /// ⛔ **A decrement refused before the write answers the refusal, once**:
    /// it was a `Mismatch` to this loop, retried with no bound and no yield,
    /// so a continuation advanced at the cascade depth bound spun forever.
    #[tokio::test]
    async fn a_refused_decrement_answers_the_refusal_and_does_not_retry() {
        let halt = entity_store::CascadeHalt {
            consumer_name: "system".into(),
            error_code: 409,
            wire_code: entity_store::CODE_CASCADE_DEPTH_EXCEEDED.into(),
            error_message: "cascade depth limit 32 reached".into(),
            is_error: false,
        };
        let (h, pipeline, path) = handler_whose_cas_answers(entity_store::CasError::Refused(
            Box::new(entity_store::CascadeResult::rejected(halt, 32)),
        ));
        let refusal = h
            .handle_remaining_executions(&path)
            .await
            .unwrap()
            .expect("a refused decrement was answered as done");
        assert_eq!(
            (
                refusal.status,
                entity_handler::decode_error_entity(&refusal.result).and_then(|(c, _)| c)
            ),
            (
                409,
                Some(entity_store::CODE_CASCADE_DEPTH_EXCEEDED.to_string())
            )
        );
        assert_eq!(pipeline.tries(), 1, "a refusal was retried");
    }

    /// ⛔ **A decrement that loses every race is answered, not spun on**.
    #[tokio::test]
    async fn a_decrement_that_loses_every_race_is_bounded() {
        let (h, pipeline, path) =
            handler_whose_cas_answers(entity_store::CasError::Mismatch(Hash::zero()));
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            h.handle_remaining_executions(&path),
        )
        .await
        .expect("the decrement loop did not end");
        assert!(
            out.is_err(),
            "a decrement that never landed was answered as done"
        );
        assert_eq!(pipeline.tries(), MAX_DECREMENT_CAS_RETRIES);
    }

    #[test]
    fn test_pattern() {
        let h = make_handler();
        let expected = format!("/{}/system/continuation", test_peer_id());
        assert_eq!(h.pattern(), expected);
        assert_eq!(h.name(), "continuations");
        assert_eq!(h.operations(), &["install", "advance", "resume", "abandon"]);
    }

    fn make_params(data: entity_ecf::Value) -> Entity {
        Entity::new("primitive/null", entity_ecf::to_ecf(&data)).unwrap()
    }

    /// `result_field` injection is hop **three** of `follow`'s
    /// `extract → merge` leg, and every hop that decodes an entity's `data`
    /// into a `Value` and writes it back silently re-addresses it (§5.4).
    ///
    /// The fixture carries a non-minimal uint (`0x18 0x01` for `1`) because
    /// that is a byte sequence our own encoder cannot author — a result built
    /// with `to_ecf` is byte-identical under both the broken and the fixed
    /// implementation, so it would measure nothing. Untouched static params are
    /// asserted too: `cbor_map_set_raw` copies their value slices verbatim, and
    /// the old implementation re-encoded those as well.
    ///
    /// **Mutation RUN** — restore the `from_reader` + `into_writer` injection
    /// (M3): this row reddens; the three `test_v116_assemble_params_merge_*`
    /// rows beside it stay **green**, because `assemble_params_merge` is a
    /// different function and was not part of this change. It carries the same
    /// defect for `result_merge` mode and is **not** fixed here — noted rather
    /// than left silent: that mode does a shallow key union, which cannot be
    /// done on raw slices without a key-level walk, and no shipping path in
    /// this tree threads an entity through it.
    #[test]
    fn assemble_params_splices_the_previous_results_bytes_verbatim() {
        let noncanonical = vec![0xa1u8, 0x61, 0x76, 0x18, 0x01]; // {"v": 1}, 1 written long
        let mut reencoded = Vec::new();
        let v: ciborium::Value = ciborium::from_reader(noncanonical.as_slice()).unwrap();
        ciborium::into_writer(&v, &mut reencoded).unwrap();
        assert_ne!(
            reencoded, noncanonical,
            "fixture must be a value the codec cannot author, or this test is a tautology"
        );

        let static_params = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("source_prefix"), entity_ecf::text("a/")),
            (entity_ecf::text("target_prefix"), entity_ecf::text("b/")),
        ]));
        let out = assemble_params(
            &Some(static_params.clone()),
            &Some("source_envelope".to_string()),
            &noncanonical,
        )
        .unwrap();

        assert_eq!(
            entity_wire::cbor_map_field_raw(&out, "source_envelope"),
            Some(&noncanonical[..]),
        );
        assert_eq!(
            entity_wire::cbor_map_field_raw(&out, "source_prefix"),
            entity_wire::cbor_map_field_raw(&static_params, "source_prefix"),
        );
    }

    fn make_execute() -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("request_id"),
            entity_ecf::text("r1"),
        )]));
        Entity::new(entity_types::TYPE_EXECUTE, data).unwrap()
    }

    #[tokio::test]
    async fn test_unknown_operation() {
        let h = make_handler();
        let ctx = HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params: make_params(entity_ecf::Value::Null),
            pattern: format!("/{}/system/continuation", test_peer_id()),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "unknown".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_SUPPORTED);
        // §3.3's 501 row (0.8.2.7): the unit of conformance is the code SLOT,
        // so the pair is pinned, not just the status. Asserting the status
        // alone is what let five synonyms share this slot.
        assert!(
            result
                .result
                .data
                .windows(21)
                .any(|w| w == b"unsupported_operation"),
            "the 501 slot carries exactly one spelling"
        );
    }

    #[tokio::test]
    async fn test_abandon_not_found() {
        let h = make_handler();
        let ctx = HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params: make_params(entity_ecf::Value::Null),
            pattern: format!("/{}/system/continuation", test_peer_id()),
            suffix: String::new(),
            resource_target: Some(entity_capability::ResourceTarget {
                targets: vec![format!("/{}/cont/missing", test_peer_id())],
                exclude: vec![],
            }),
            author: None,
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "abandon".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    #[tokio::test]
    async fn test_abandon_suspended() {
        let h = make_handler();

        // Store a suspended entity
        let suspended_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("target"), entity_ecf::text("app/handler")),
            (entity_ecf::text("operation"), entity_ecf::text("process")),
        ]));
        let suspended = Entity::new("system/continuation/suspended", suspended_data).unwrap();
        let hash = h.content_store.put(suspended).unwrap();
        // Qualified: the handler's subject is `effective_targets[0]`, which
        // canonicalizes (§5.2), and that is the only shape the wire produces.
        let cont_path = format!("/{}/cont/test", test_peer_id());
        h.location_index.set(&cont_path, hash);

        let ctx = HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params: make_params(entity_ecf::Value::Null),
            pattern: format!("/{}/system/continuation", test_peer_id()),
            suffix: String::new(),
            resource_target: Some(entity_capability::ResourceTarget {
                targets: vec!["cont/test".to_string()],
                exclude: vec![],
            }),
            author: None,
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "abandon".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let abandoned = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("abandoned"))
            .unwrap();
        assert_eq!(abandoned.1.as_bool(), Some(true));

        // Entity should be removed
        assert!(h.location_index.get("cont/test").is_none());
    }

    #[test]
    fn test_assemble_passthrough() {
        let result = vec![1, 2, 3];
        let assembled = assemble_params(&None, &None, &result).unwrap();
        assert_eq!(assembled, result);
    }

    #[test]
    fn test_assemble_trigger() {
        let params = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("key"),
            entity_ecf::text("val"),
        )]));
        let result = vec![1, 2, 3];
        let assembled = assemble_params(&Some(params.clone()), &None, &result).unwrap();
        assert_eq!(assembled, params);
    }

    #[test]
    fn test_assemble_inject() {
        let params = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("x"),
            entity_ecf::text("y"),
        )]));
        let result_bytes = {
            let mut buf = Vec::new();
            ciborium::into_writer(&ciborium::Value::Text("injected".into()), &mut buf).unwrap();
            buf
        };
        let assembled =
            assemble_params(&Some(params), &Some("data".into()), &result_bytes).unwrap();
        let val: ciborium::Value = ciborium::from_reader(assembled.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        assert_eq!(map.len(), 2); // x + data
    }

    #[test]
    fn test_assemble_result_field_without_params_is_error() {
        let result = vec![1, 2, 3];
        let err = assemble_params(&None, &Some("field".into()), &result);
        assert!(err.is_err());
    }

    #[test]
    fn test_navigate_opt() {
        let val = ciborium::Value::Map(vec![(
            ciborium::Value::Text("a".into()),
            ciborium::Value::Map(vec![(
                ciborium::Value::Text("b".into()),
                ciborium::Value::Text("found".into()),
            )]),
        )]);
        // Hit.
        assert_eq!(
            navigate_opt(&val, "a.b").and_then(|v| v.as_text().map(String::from)),
            Some("found".to_string())
        );
        // §2.2 best-effort: miss ⇒ None, never an error.
        assert_eq!(navigate_opt(&val, "a.missing"), None);
        assert_eq!(navigate_opt(&val, "x"), None);
        // Not a map at a segment ⇒ None.
        assert_eq!(navigate_opt(&val, "a.b.c"), None);
    }

    // -------------------------------------------------------------------
    // v1.9: transform pipeline (§2.2/§3.6), transform_ops (G1),
    // *_extract resolution (v1.7), install fail-closed (§8.1).
    // -------------------------------------------------------------------

    fn cbor(v: ciborium::Value) -> Vec<u8> {
        let mut b = Vec::new();
        ciborium::into_writer(&v, &mut b).unwrap();
        b
    }
    fn decode(b: &[u8]) -> ciborium::Value {
        ciborium::from_reader(b).unwrap()
    }
    fn txt(s: &str) -> ciborium::Value {
        ciborium::Value::Text(s.into())
    }
    fn op(name: &str) -> TransformOp {
        TransformOp {
            op: name.into(),
            field: None,
            into: None,
            fields: None,
            prefix: None,
            literal: None,
            from: None,
            to: None,
            sep: None,
            range: None,
        }
    }
    fn td() -> TransformData {
        TransformData {
            extract: None,
            select: None,
            transform_ops: Vec::new(),
            resource_extract: None,
            target_extract: None,
            operation_extract: None,
        }
    }

    #[test]
    fn test_pipeline_extract_then_select_sequential() {
        // Pre-v1.9 bug: extract early-returned so select never ran when
        // both were present. §2.2: extract first, select on the result.
        let input = cbor(ciborium::Value::Map(vec![(
            txt("outer"),
            ciborium::Value::Map(vec![(txt("a"), txt("v")), (txt("b"), txt("w"))]),
        )]));
        let mut t = td();
        t.extract = Some("outer".into());
        let mut sel = HashMap::new();
        sel.insert("x".to_string(), "a".to_string());
        t.select = Some(sel);
        let out = decode(&apply_transform(&input, &Some(t), &HashMap::new()).unwrap());
        let m = out.as_map().unwrap();
        assert_eq!(
            m.iter()
                .find(|(k, _)| k.as_text() == Some("x"))
                .unwrap()
                .1
                .as_text(),
            Some("v")
        );
    }

    #[test]
    fn test_pipeline_best_effort_passthrough() {
        // §2.2: extract miss ⇒ original unmodified result passes through.
        let input = cbor(ciborium::Value::Map(vec![(txt("k"), txt("orig"))]));
        let mut t = td();
        t.extract = Some("does.not.exist".into());
        let out = decode(&apply_transform(&input, &Some(t), &HashMap::new()).unwrap());
        assert_eq!(
            out.as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("k"))
                .unwrap()
                .1
                .as_text(),
            Some("orig")
        );
        // §2.2: undecodable result ⇒ original bytes through, no error.
        let bad = vec![0xff, 0xff, 0xff];
        let mut t2 = td();
        t2.extract = Some("a".into());
        assert_eq!(
            apply_transform(&bad, &Some(t2), &HashMap::new()).unwrap(),
            bad
        );
    }

    #[test]
    fn test_transform_ops_all_seven() {
        let base = || {
            ciborium::Value::Map(vec![
                (txt("p"), txt("/peer/system/tree/notes/x")),
                (txt("a"), txt("foo")),
                (txt("b"), txt("bar")),
            ])
        };
        let inc: HashMap<Hash, Entity> = HashMap::new();
        let run = |o: TransformOp| apply_transform_op(base(), &o, &inc);
        let get = |v: &ciborium::Value, k: &str| {
            v.as_map()
                .unwrap()
                .iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, vv)| vv.clone())
        };

        // strip_prefix
        let o = TransformOp {
            field: Some("p".into()),
            prefix: Some("/peer/system/tree".into()),
            ..op("strip_prefix")
        };
        assert_eq!(get(&run(o), "p").unwrap().as_text(), Some("/notes/x"));
        // prepend / append
        let o = TransformOp {
            field: Some("a".into()),
            literal: Some("X-".into()),
            ..op("prepend")
        };
        assert_eq!(get(&run(o), "a").unwrap().as_text(), Some("X-foo"));
        let o = TransformOp {
            field: Some("a".into()),
            literal: Some("-Y".into()),
            ..op("append")
        };
        assert_eq!(get(&run(o), "a").unwrap().as_text(), Some("foo-Y"));
        // join
        let o = TransformOp {
            fields: Some(vec!["a".into(), "b".into()]),
            sep: Some("/".into()),
            into: Some("c".into()),
            ..op("join")
        };
        assert_eq!(get(&run(o), "c").unwrap().as_text(), Some("foo/bar"));
        // replace_literal
        let o = TransformOp {
            field: Some("a".into()),
            from: Some("o".into()),
            to: Some("0".into()),
            ..op("replace_literal")
        };
        assert_eq!(get(&run(o), "a").unwrap().as_text(), Some("f00"));
        // split
        let o = TransformOp {
            field: Some("p".into()),
            sep: Some("/".into()),
            into: Some("parts".into()),
            ..op("split")
        };
        let parts = get(&run(o), "parts").unwrap();
        assert_eq!(parts.as_array().unwrap().len(), 6); // leading "" + 5 segs
                                                        // slice (chars 1..5 of "foo" → clamp)
        let o = TransformOp {
            field: Some("a".into()),
            range: Some("1:2".into()),
            into: Some("s".into()),
            ..op("slice")
        };
        assert_eq!(get(&run(o), "s").unwrap().as_text(), Some("o"));

        // Totality: missing field ⇒ no-op (value unchanged, no panic).
        let o = TransformOp {
            field: Some("absent".into()),
            prefix: Some("z".into()),
            ..op("strip_prefix")
        };
        assert_eq!(get(&run(o), "a").unwrap().as_text(), Some("foo"));
        // Totality: non-map value ⇒ returned unchanged.
        let nm = apply_transform_op(txt("scalar"), &op("prepend"), &HashMap::new());
        assert_eq!(nm.as_text(), Some("scalar"));
    }

    #[test]
    fn test_pipeline_ops_after_extract_select() {
        // §2.2 order: extract → select → transform_ops.
        let input = cbor(ciborium::Value::Map(vec![(
            txt("r"),
            ciborium::Value::Map(vec![(txt("path"), txt("/a/b/c"))]),
        )]));
        let mut t = td();
        t.extract = Some("r".into());
        t.transform_ops = vec![TransformOp {
            field: Some("path".into()),
            prefix: Some("/a/b".into()),
            ..op("strip_prefix")
        }];
        let out = decode(&apply_transform(&input, &Some(t), &HashMap::new()).unwrap());
        assert_eq!(
            out.as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("path"))
                .unwrap()
                .1
                .as_text(),
            Some("/c")
        );
    }

    #[test]
    fn test_deref_included_replaces_hash_with_entity() {
        // EXTENSION-CONTINUATION v1.17 §2.2: field carrying a system/hash that
        // resolves in envelope.included is replaced with the inline entity
        // {type, data, content_hash} so downstream extract / assemble_params
        // can splice it without a handler step.
        let entity = Entity::new("app/payload", b"v17-bytes".to_vec()).unwrap();
        let h = entity.content_hash;
        let mut inc: HashMap<Hash, Entity> = HashMap::new();
        inc.insert(h, entity.clone());

        let v = ciborium::Value::Map(vec![(
            txt("ref"),
            ciborium::Value::Bytes(h.to_bytes().to_vec()),
        )]);
        let out = apply_transform_op(
            v,
            &TransformOp {
                field: Some("ref".into()),
                ..op("deref_included")
            },
            &inc,
        );
        let m = out.as_map().unwrap();
        let inline = m
            .iter()
            .find(|(k, _)| k.as_text() == Some("ref"))
            .map(|(_, v)| v.clone())
            .unwrap();
        let inline_m = inline.as_map().unwrap();
        let ty = inline_m
            .iter()
            .find(|(k, _)| k.as_text() == Some("type"))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(ty.as_text(), Some("app/payload"));
        let inline_hash = inline_m
            .iter()
            .find(|(k, _)| k.as_text() == Some("content_hash"))
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(
            inline_hash.as_bytes().unwrap().as_slice(),
            h.to_bytes().as_slice()
        );
    }

    #[test]
    fn test_deref_included_total_no_ops() {
        // §2.2 totality: each best-effort condition is a no-op (value
        // unchanged), not an error.
        let inc: HashMap<Hash, Entity> = HashMap::new();
        let bytes = vec![0xff, 0xff];
        let cases = vec![
            // 1. field missing from the map
            (
                ciborium::Value::Map(vec![(txt("other"), txt("x"))]),
                TransformOp {
                    field: Some("missing".into()),
                    ..op("deref_included")
                },
            ),
            // 2. field present but not bytes
            (
                ciborium::Value::Map(vec![(txt("ref"), txt("not bytes"))]),
                TransformOp {
                    field: Some("ref".into()),
                    ..op("deref_included")
                },
            ),
            // 3. field is bytes but Hash::from_bytes fails (too short)
            (
                ciborium::Value::Map(vec![(txt("ref"), ciborium::Value::Bytes(bytes.clone()))]),
                TransformOp {
                    field: Some("ref".into()),
                    ..op("deref_included")
                },
            ),
        ];
        for (input, op) in cases {
            let original = input.clone();
            let out = apply_transform_op(input, &op, &inc);
            assert_eq!(
                out, original,
                "deref_included must be a no-op for {:?}",
                op.field
            );
        }

        // 4. valid hash, but absent from included → no-op (value unchanged).
        let absent_hash = Hash::compute("test", b"absent");
        let v = ciborium::Value::Map(vec![(
            txt("ref"),
            ciborium::Value::Bytes(absent_hash.to_bytes().to_vec()),
        )]);
        let original = v.clone();
        let out = apply_transform_op(
            v,
            &TransformOp {
                field: Some("ref".into()),
                ..op("deref_included")
            },
            &inc,
        );
        assert_eq!(out, original);
    }

    /// Cross-impl conformance regression (validator): full
    /// install + advance round where `deref_included` is configured but the
    /// hash resolves to no entity (empty `ctx.included` at advance). The
    /// §2.2 best-effort rule pins this as a NO-OP — advance MUST still
    /// return 200 ({advanced:true}), not 400.
    #[tokio::test]
    async fn test_deref_included_miss_advance_returns_200() {
        let h = make_handler();
        let author = Hash::compute("test", b"deref-miss-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let install_included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        // Build install params with a result_transform that derefs `ref`.
        let path = format!(
            "/{}/system/continuation/suspended/deref-miss",
            test_peer_id()
        );
        let install_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("result_transform"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("transform_ops"),
                    entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                        (entity_ecf::text("op"), entity_ecf::text("deref_included")),
                        (entity_ecf::text("field"), entity_ecf::text("ref")),
                    ])]),
                )]),
            ),
        ]));
        let install_params =
            Entity::new(entity_types::TYPE_CONTINUATION, install_params_data).unwrap();
        let install_ctx = make_install_ctx(author, &path, install_params, install_included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        // Mock sink — 200 OK regardless of params.
        let mock: ExecuteFn = Arc::new(|_uri, _op, _params, _opts| {
            Box::pin(async {
                Ok(HandlerResult {
                    status: 200,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        // Advance with a hash-shaped bytes field that is NOT in included.
        let phantom = Hash::compute("test", b"phantom-not-in-included");
        let result_inner = entity_ecf::Value::Map(vec![(
            entity_ecf::text("ref"),
            entity_ecf::Value::Bytes(phantom.to_bytes().to_vec()),
        )]);
        let mut buf = Vec::new();
        ciborium::into_writer(&result_inner, &mut buf).unwrap();
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Bytes(buf),
        )]));
        // Empty included at advance → deref_included must no-op.
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);

        let r = h.handle(&adv_ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_OK,
            "deref_included miss MUST be a no-op (§2.2); advance must NOT return 400"
        );
    }

    /// Variant: result has no `ref` field at all (field missing from the map).
    /// Still a §2.2 no-op.
    #[tokio::test]
    async fn test_deref_included_miss_field_missing_returns_200() {
        let h = make_handler();
        let author = Hash::compute("test", b"deref-miss-field-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let install_included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!(
            "/{}/system/continuation/suspended/deref-miss-field",
            test_peer_id()
        );
        let install_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("result_transform"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("transform_ops"),
                    entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                        (entity_ecf::text("op"), entity_ecf::text("deref_included")),
                        (entity_ecf::text("field"), entity_ecf::text("ref")),
                    ])]),
                )]),
            ),
        ]));
        let install_params =
            Entity::new(entity_types::TYPE_CONTINUATION, install_params_data).unwrap();
        let install_ctx = make_install_ctx(author, &path, install_params, install_included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        let mock: ExecuteFn = Arc::new(|_uri, _op, _params, _opts| {
            Box::pin(async {
                Ok(HandlerResult {
                    status: 200,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        // Result is a map but doesn't have `ref` at all.
        let result_inner =
            entity_ecf::Value::Map(vec![(entity_ecf::text("other"), entity_ecf::text("data"))]);
        let mut buf = Vec::new();
        ciborium::into_writer(&result_inner, &mut buf).unwrap();
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Bytes(buf),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);

        let r = h.handle(&adv_ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "missing field MUST be no-op");
    }

    /// Variant: validator likely passes the advance `result` as a raw map
    /// (not bytes-wrapped). Replicates the wire shape Go/Python use.
    #[tokio::test]
    async fn test_deref_included_miss_result_as_map_returns_200() {
        let h = make_handler();
        let author = Hash::compute("test", b"deref-miss-map-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let install_included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!(
            "/{}/system/continuation/suspended/deref-miss-map",
            test_peer_id()
        );
        let install_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("result_transform"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("transform_ops"),
                    entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                        (entity_ecf::text("op"), entity_ecf::text("deref_included")),
                        (entity_ecf::text("field"), entity_ecf::text("ref")),
                    ])]),
                )]),
            ),
        ]));
        let install_params =
            Entity::new(entity_types::TYPE_CONTINUATION, install_params_data).unwrap();
        let install_ctx = make_install_ctx(author, &path, install_params, install_included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        let mock: ExecuteFn = Arc::new(|_uri, _op, _params, _opts| {
            Box::pin(async {
                Ok(HandlerResult {
                    status: 200,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        // result is a raw CBOR map (not bytes-encoded). decode_advance_request
        // handles this branch.
        let phantom = Hash::compute("test", b"phantom-2");
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("ref"),
                entity_ecf::Value::Bytes(phantom.to_bytes().to_vec()),
            )]),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);

        let r = h.handle(&adv_ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_OK,
            "deref_included miss with raw-map result MUST be no-op"
        );
    }

    /// Cross-impl validator's exact shape (continuations.go
    /// `deref_included_miss_noop` 1603-1654): continuation with
    /// `select{"entity":"hash"}` + `transform_ops{deref_included, field:"entity"}`,
    /// target=tree:put, advance result is `{"hash": <some_hash>}`, included
    /// empty. Advance MUST return wire status 200 — the deref miss is a
    /// §2.2 no-op and even though the downstream tree:put trips on the
    /// unresolved bytes, that's a handler-level non-2xx, not a propagated
    /// Err (v1.10 §3.4).
    #[tokio::test]
    async fn test_deref_included_miss_validator_recipe_returns_200() {
        let h = make_handler();
        let author = Hash::compute("test", b"validator-recipe-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let install_included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!(
            "/{}/system/continuation/suspended/validator-recipe",
            test_peer_id()
        );
        let install_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("put")),
            (entity_ecf::text("target"), entity_ecf::text("system/tree")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("resource"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("targets"),
                    entity_ecf::Value::Array(vec![entity_ecf::text(
                        "system/validate/deref/miss/target",
                    )]),
                )]),
            ),
            (
                entity_ecf::text("result_transform"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("select"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("entity"),
                            entity_ecf::text("hash"),
                        )]),
                    ),
                    (
                        entity_ecf::text("transform_ops"),
                        entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                            (entity_ecf::text("op"), entity_ecf::text("deref_included")),
                            (entity_ecf::text("field"), entity_ecf::text("entity")),
                        ])]),
                    ),
                ]),
            ),
        ]));
        let install_params =
            Entity::new(entity_types::TYPE_CONTINUATION, install_params_data).unwrap();
        let install_ctx = make_install_ctx(author, &path, install_params, install_included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        // Mock tree:put returning a propagated Err. The advance MUST still
        // return 200 — the spec pins handler-level errors as completed
        // dispatch, not propagated Err, and this is the arm that proves the
        // advance survives a callee that ignores that.
        //
        // It no longer mirrors production for the decode failure it names:
        // EXTENSION-TREE v4.4 gave `put` its Appendix A rows, so the real
        // handler answers a bytes-not-map entity with a *completed* dispatch
        // carrying `400 invalid_request` (`core/tree`, `handle_put`). Kept as
        // a generic Err source, which is what this row is actually testing.
        let mock: ExecuteFn = Arc::new(|_uri, _op, _params, _opts| {
            Box::pin(async { Err(HandlerError::InvalidParams("bytes not a map".into())) })
        });

        let phantom = Hash::compute("test", b"validator-phantom");
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("hash"),
                entity_ecf::Value::Bytes(phantom.to_bytes().to_vec()),
            )]),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);

        let r = h.handle(&adv_ctx).await;
        match r {
            Ok(res) => assert_eq!(
                res.status, STATUS_OK,
                "deref_included miss MUST yield advance status 200, even when downstream handler fails (v1.10 §3.4 + v1.17 §2.2)"
            ),
            Err(e) => panic!(
                "advance returned Err({e:?}) — handler-level non-2xx must NOT propagate as Err (v1.10 §3.4)"
            ),
        }
    }

    #[test]
    fn test_deref_included_registered_in_known_ops() {
        // §8.1 fail-closed: deref_included MUST be in KNOWN_TRANSFORM_OPS so
        // install accepts it. Unknown ops are rejected at install time.
        assert!(KNOWN_TRANSFORM_OPS.contains(&"deref_included"));
        let mut t = td();
        t.transform_ops = vec![TransformOp {
            field: Some("ref".into()),
            ..op("deref_included")
        }];
        assert!(validate_transform_ops(&Some(t)).is_ok());
    }

    #[test]
    fn test_validate_transform_ops_fail_closed() {
        let mut t = td();
        t.transform_ops = vec![op("strip_prefix"), op("join")];
        assert!(validate_transform_ops(&Some(t)).is_ok());
        let mut bad = td();
        bad.transform_ops = vec![op("strip_prefix"), op("eval_arbitrary")];
        match validate_transform_ops(&Some(bad)).unwrap_err() {
            TransformOpsError::UnknownOp(name) => assert_eq!(name, "eval_arbitrary"),
            _ => panic!("expected UnknownOp"),
        }
        assert!(validate_transform_ops(&None).is_ok());
    }

    #[test]
    fn test_collect_keys_singular_and_plural() {
        // EXTENSION-CONTINUATION v1.15 §2.2: collect_keys{field} singular
        // projects one map's keys; collect_keys{fields:[...]} plural
        // concatenates in list order. Field navigation follows the dotted-path
        // rules from `extract`.
        let base = || {
            ciborium::Value::Map(vec![
                (
                    txt("added"),
                    ciborium::Value::Map(vec![
                        (txt("notes/a"), txt("h1")),
                        (txt("notes/b"), txt("h2")),
                    ]),
                ),
                (
                    txt("changed"),
                    ciborium::Value::Map(vec![(txt("notes/c"), txt("h3"))]),
                ),
            ])
        };
        let get = |v: &ciborium::Value, k: &str| {
            v.as_map()
                .unwrap()
                .iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, vv)| vv.clone())
        };

        // Singular: projects `added` keys.
        let o = TransformOp {
            field: Some("added".into()),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        let paths = get(&out, "paths").unwrap();
        let arr = paths.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        let texts: Vec<&str> = arr.iter().filter_map(|v| v.as_text()).collect();
        assert!(texts.contains(&"notes/a"));
        assert!(texts.contains(&"notes/b"));

        // Plural: concatenates added ∪ changed keys (in list order).
        let o = TransformOp {
            fields: Some(vec!["added".into(), "changed".into()]),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        let paths = get(&out, "paths").unwrap();
        let arr = paths.as_array().unwrap();
        assert_eq!(arr.len(), 3);
        let texts: Vec<&str> = arr.iter().filter_map(|v| v.as_text()).collect();
        assert!(texts.contains(&"notes/a"));
        assert!(texts.contains(&"notes/b"));
        assert!(texts.contains(&"notes/c"));
    }

    #[test]
    fn test_collect_keys_totality() {
        // §2.2 best-effort rules:
        // - Empty source map → write empty array.
        // - Singular form, missing or non-map source → no-op (no write).
        // - Plural form, all sources missing → write empty array (the
        //   concatenation of zero maps is the empty array).
        // - Empty/absent `into` → silent no-op (no write).
        let base = || {
            ciborium::Value::Map(vec![
                (txt("empty"), ciborium::Value::Map(vec![])),
                (txt("scalar"), txt("not-a-map")),
            ])
        };
        let get = |v: &ciborium::Value, k: &str| {
            v.as_map()
                .unwrap()
                .iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, vv)| vv.clone())
        };

        // Empty map source → empty array written.
        let o = TransformOp {
            field: Some("empty".into()),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        assert_eq!(get(&out, "paths").unwrap().as_array().unwrap().len(), 0);

        // Singular, non-map source → no-op (no write of `paths`).
        let o = TransformOp {
            field: Some("scalar".into()),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        assert!(get(&out, "paths").is_none());

        // Singular, missing field → no-op.
        let o = TransformOp {
            field: Some("does-not-exist".into()),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        assert!(get(&out, "paths").is_none());

        // Plural, all entries missing → empty array written (concatenation
        // of zero contributing maps).
        let o = TransformOp {
            fields: Some(vec!["nope-a".into(), "nope-b".into()]),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        assert_eq!(get(&out, "paths").unwrap().as_array().unwrap().len(), 0);

        // Empty `into` → silent no-op (no write).
        let o = TransformOp {
            field: Some("empty".into()),
            into: Some(String::new()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        assert!(get(&out, "paths").is_none());

        // `into` absent → silent no-op.
        let o = TransformOp {
            field: Some("empty".into()),
            into: None,
            ..op("collect_keys")
        };
        let out = apply_transform_op(base(), &o, &HashMap::new());
        assert!(get(&out, "paths").is_none());
    }

    #[test]
    fn test_collect_keys_dotted_path_navigation() {
        // §2.2: `field` and entries in `fields` follow the dotted-path rules
        // from `extract`. Navigate into a nested map.
        let v = ciborium::Value::Map(vec![(
            txt("data"),
            ciborium::Value::Map(vec![(
                txt("added"),
                ciborium::Value::Map(vec![(txt("x"), txt("h1")), (txt("y"), txt("h2"))]),
            )]),
        )]);
        let o = TransformOp {
            field: Some("data.added".into()),
            into: Some("paths".into()),
            ..op("collect_keys")
        };
        let out = apply_transform_op(v, &o, &HashMap::new());
        let paths = out
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("paths"))
            .unwrap()
            .1
            .clone();
        let arr = paths.as_array().unwrap();
        assert_eq!(arr.len(), 2);
    }

    #[test]
    fn test_collect_keys_mutual_exclusivity_rejects_at_install() {
        // §2.2 v1.15: a single `collect_keys` op MUST NOT carry both `field`
        // and `fields`. Install MUST reject with `400 invalid_transform_args`.
        let mut t = td();
        t.transform_ops = vec![TransformOp {
            op: "collect_keys".into(),
            field: Some("added".into()),
            fields: Some(vec!["changed".into()]),
            into: Some("paths".into()),
            ..op("collect_keys")
        }];
        match validate_transform_ops(&Some(t)).unwrap_err() {
            TransformOpsError::InvalidArgs(msg) => {
                assert!(msg.contains("mutually exclusive"), "msg: {msg}");
            }
            _ => panic!("expected InvalidArgs"),
        }
    }

    #[test]
    fn test_collect_keys_is_known_op() {
        // §2.2 v1.15: `collect_keys` must be in the recognized op set so it
        // is not rejected with `400 unknown_transform_op`.
        assert!(KNOWN_TRANSFORM_OPS.contains(&"collect_keys"));
        let mut t = td();
        t.transform_ops = vec![TransformOp {
            op: "collect_keys".into(),
            field: Some("added".into()),
            into: Some("paths".into()),
            ..op("collect_keys")
        }];
        assert!(validate_transform_ops(&Some(t)).is_ok());
    }

    #[test]
    fn test_resolve_or_default() {
        let v = ciborium::Value::Map(vec![(txt("t"), txt("/peer/handler"))]);
        // None path ⇒ static default.
        assert_eq!(resolve_or_default(&v, &None, "STATIC"), "STATIC");
        // Resolves ⇒ extracted.
        assert_eq!(
            resolve_or_default(&v, &Some("t".into()), "STATIC"),
            "/peer/handler"
        );
        // Miss ⇒ static default.
        assert_eq!(
            resolve_or_default(&v, &Some("nope".into()), "STATIC"),
            "STATIC"
        );
    }

    #[test]
    fn test_resolve_or_default_resource() {
        let dflt = Some(entity_capability::ResourceTarget {
            targets: vec!["/static".into()],
            exclude: Vec::new(),
        });
        // string ⇒ {targets:[s]}
        let v = ciborium::Value::Map(vec![(txt("u"), txt("/dyn/path"))]);
        let r = resolve_or_default_resource(&v, &Some("u".into()), &dflt).unwrap();
        assert_eq!(r.targets, vec!["/dyn/path".to_string()]);
        // array ⇒ {targets: arr}
        let v = ciborium::Value::Map(vec![(
            txt("u"),
            ciborium::Value::Array(vec![txt("/a"), txt("/b")]),
        )]);
        let r = resolve_or_default_resource(&v, &Some("u".into()), &dflt).unwrap();
        assert_eq!(r.targets, vec!["/a".to_string(), "/b".to_string()]);
        // None path / miss ⇒ default.
        assert_eq!(
            resolve_or_default_resource(&v, &None, &dflt)
                .unwrap()
                .targets,
            vec!["/static".to_string()]
        );
        assert_eq!(
            resolve_or_default_resource(&v, &Some("miss".into()), &dflt)
                .unwrap()
                .targets,
            vec!["/static".to_string()]
        );
    }

    #[tokio::test]
    async fn test_v1_10_forward_dispatch_non_2xx_is_completed_not_promoted() {
        // EXTENSION-CONTINUATION v1.10 §3.4 (forward-dispatch outcome
        // classification, normative): a *delivered* EXECUTE returning a
        // handler-level non-2xx is a COMPLETED forward dispatch (forward is
        // fire-and-forget — closure invocation, not RPC). It MUST advance
        // ({advanced:true}) and MUST NOT be promoted to transient/permanent
        // (no suspend, no error status). `dispatch_result.error` is a
        // dispatch *delivery/processing* failure only (the execute_fn `Err`
        // arm). Regression guard: the spec pinned to the reference impl's
        // existing behavior precisely so impls don't drift — this fails if
        // anyone later adds status-promotion logic to advance_forward.
        let h = make_handler();
        let author = Hash::compute("test", b"v110-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        // Install a forward continuation through the real install op so the
        // cap + chain land in the content store (matches production path).
        let path = format!("/{}/system/continuation/suspended/v110", test_peer_id());
        let install_params = make_install_params("app/target", "process", cap_hash, None, None);
        let install_ctx = make_install_ctx(author, &path, install_params, included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        // The dispatched EXECUTE is delivered; the target handler returns a
        // handler-level 403 as `Ok` (NOT an execute_fn `Err`).
        let mock: ExecuteFn = Arc::new(|_uri, _op, _params, _opts| {
            Box::pin(async {
                Ok(HandlerResult {
                    status: 403,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        // Inbound advance is a success (no `status` ⇒ 200 ⇒ not the
        // inbound-error on_error path; this isolates the §3.4 dispatch
        // outcome).
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Map(vec![(entity_ecf::text("k"), entity_ecf::text("v"))]),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);

        let r = h.handle(&adv_ctx).await.unwrap();

        // Completed forward dispatch: 200 + {advanced:true}; NOT promoted.
        assert_eq!(
            r.status, STATUS_OK,
            "delivered non-2xx MUST NOT become an error status (v1.10 §3.4)"
        );
        let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let m = v.as_map().unwrap();
        let get = |k: &str| {
            m.iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, vv)| vv.clone())
        };
        assert_eq!(
            get("advanced").and_then(|x| x.as_bool()),
            Some(true),
            "delivered non-2xx is a completed forward dispatch — MUST advance"
        );
        assert!(
            get("suspended").and_then(|x| x.as_bool()) != Some(true),
            "delivered non-2xx MUST NOT be promoted to suspended (v1.10 §3.4)"
        );
    }

    /// The forward-failure proposal's rig: a forward continuation, `on_error`
    /// optional, whose target answers `403 capability_denied`. `on_error_ok`
    /// is what the sink answers. Returns `(handler, advance status, every
    /// dispatch as (uri, params))`.
    async fn forward_403_with(
        on_error: bool,
        on_error_ok: bool,
    ) -> (ContinuationHandler, u32, Vec<(String, Entity)>) {
        let h = make_handler();
        let author = Hash::compute("test", b"v133-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap)].into();
        let path = format!("/{}/system/continuation/suspended/v133", test_peer_id());
        let mut fields = vec![
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/target")),
        ];
        if on_error {
            fields.push((
                entity_ecf::text("on_error"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (
                        entity_ecf::text("uri"),
                        entity_ecf::text("system/inbox/sink"),
                    ),
                ]),
            ));
        }
        let install = Entity::new(
            entity_types::TYPE_CONTINUATION,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap();
        let install_ctx = make_install_ctx(author, &path, install, included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        let seen: Arc<std::sync::Mutex<Vec<(String, Entity)>>> = Default::default();
        let seen_in_mock = seen.clone();
        let mock: ExecuteFn = Arc::new(move |uri, _op, params, _opts| {
            seen_in_mock.lock().unwrap().push((uri.clone(), params));
            Box::pin(async move {
                let status = if uri == "system/inbox/sink" {
                    if on_error_ok {
                        200
                    } else {
                        403
                    }
                } else {
                    403
                };
                Ok(HandlerResult {
                    status,
                    result: entity_handler::error_entity("capability_denied", "refused"),
                    included: HashMap::new(),
                })
            })
        });
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Map(vec![(entity_ecf::text("k"), entity_ecf::text("v"))]),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.request_id = "req-v133".to_string();
        adv_ctx.execute_fn = Some(mock);
        let status = h.handle(&adv_ctx).await.unwrap().status;
        let seen = seen.lock().unwrap().clone();
        (h, status, seen)
    }

    /// ⛔ **v1.33 row 1: a forward step's own `403` reaches its `on_error`**,
    /// as one `system/inbox/delivery` carrying the status and the target's
    /// result, and no marker binds. **Mutation:** delete the
    /// `deliver_forward_failure` call in the `Ok` arm — no second dispatch,
    /// and this goes red (what the text said before v1.33).
    #[tokio::test]
    async fn v1_33_a_forward_non2xx_reaches_its_on_error_and_binds_no_marker() {
        let (h, status, seen) = forward_403_with(true, true).await;
        assert_eq!(status, STATUS_OK, "v1.10: decremented and advanced");
        assert_eq!(
            seen.len(),
            2,
            "the forward dispatch, then on_error: {seen:?}"
        );
        let (uri, delivery) = &seen[1];
        assert_eq!(uri, "system/inbox/sink");
        assert_eq!(delivery.entity_type, entity_types::TYPE_INBOX_DELIVERY);
        let v: ciborium::Value = ciborium::from_reader(delivery.data.as_slice()).unwrap();
        let get = |k: &str| {
            v.as_map()
                .unwrap()
                .iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, vv)| vv.clone())
        };
        assert_eq!(get("status"), Some(ciborium::Value::Integer(403u32.into())));
        assert_eq!(
            get("original_request_id").and_then(|x| x.as_text().map(String::from)),
            Some("req-v133".to_string())
        );
        let result = get("result").expect("the target's result rides the delivery");
        let code = result
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("data")))
            .and_then(|(_, d)| d.as_map())
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, c)| c.as_text().map(String::from));
        assert_eq!(code.as_deref(), Some("capability_denied"));
        let prefix = format!("/{}/system/runtime/chain-errors/lost/", test_peer_id());
        assert!(
            h.location_index.list(&prefix).is_empty(),
            "observed once: the delivery, and no marker"
        );
    }

    /// v1.33 row 2: the `on_error` delivery itself fails — one A.1 marker,
    /// and no `capability_denied` marker for the forward failure.
    #[tokio::test]
    async fn v1_33_a_failed_on_error_delivery_binds_the_a1_marker_only() {
        let (h, status, seen) = forward_403_with(true, false).await;
        assert_eq!(status, STATUS_OK);
        assert_eq!(seen.len(), 2);
        assert_eq!(
            lost_markers_with_reason(&h, CODE_ON_ERROR_DISPATCH_FAILED)
                .await
                .len(),
            1
        );
        assert!(lost_markers_with_reason(&h, CODE_CAPABILITY_DENIED)
            .await
            .is_empty());
    }

    /// v1.33 row 4 (control): with no `on_error`, the v1.13 marker binds
    /// under `result.data.code`, and nothing else is dispatched.
    #[tokio::test]
    async fn v1_33_control_no_on_error_binds_the_v1_13_marker() {
        let (h, status, seen) = forward_403_with(false, true).await;
        assert_eq!(status, STATUS_OK);
        assert_eq!(seen.len(), 1);
        assert_eq!(
            lost_markers_with_reason(&h, CODE_CAPABILITY_DENIED)
                .await
                .len(),
            1
        );
    }

    #[test]
    fn test_advancement_result() {
        let result = advancement_result(true);
        assert_eq!(result.status, STATUS_OK);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let advanced = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("advanced"))
            .unwrap();
        assert_eq!(advanced.1.as_bool(), Some(true));
    }

    // -------------------------------------------------------------------
    // CT1-CT2 — install operation + R1 chain-root check
    // (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY, EXTENSION-CONTINUATION §3.2)
    // -------------------------------------------------------------------

    fn make_cap_entity_for_install(granter: Hash, grantee: Hash, parent: Option<Hash>) -> Entity {
        let mut fields = vec![
            (entity_ecf::text("created_at"), entity_ecf::integer(0)),
            (
                entity_ecf::text("grantee"),
                entity_ecf::Value::Bytes(grantee.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("granter"),
                entity_ecf::Value::Bytes(granter.to_bytes().to_vec()),
            ),
            (entity_ecf::text("grants"), entity_ecf::Value::Array(vec![])),
        ];
        if let Some(p) = parent {
            fields.push((
                entity_ecf::text("parent"),
                entity_ecf::Value::Bytes(p.to_bytes().to_vec()),
            ));
        }
        Entity::new(
            entity_types::TYPE_CAP_TOKEN,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    /// Build a `system/continuation` (kind=None) or `system/continuation/join`
    /// (kind=Some("join")) entity directly. Path moved to resource per
    /// PROPOSAL-PATH-AS-RESOURCE-HYGIENE — no longer carried in params.
    fn make_install_params(
        target: &str,
        operation: &str,
        dispatch_capability: Hash,
        kind: Option<&str>,
        join_inputs: Option<&[&str]>,
    ) -> Entity {
        let is_join = matches!(kind, Some("join"));
        let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("operation"), entity_ecf::text(operation)),
            (entity_ecf::text("target"), entity_ecf::text(target)),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(dispatch_capability.to_bytes().to_vec()),
            ),
        ];
        let entity_type = if is_join {
            // Join carries `expected` (the slot list).
            let slots = join_inputs.unwrap_or(&[]);
            let arr: Vec<entity_ecf::Value> = slots.iter().map(|s| entity_ecf::text(*s)).collect();
            fields.push((entity_ecf::text("expected"), entity_ecf::Value::Array(arr)));
            entity_types::TYPE_CONTINUATION_JOIN
        } else {
            entity_types::TYPE_CONTINUATION
        };
        Entity::new(
            entity_type,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    /// **ENTITY-CORE-PROTOCOL §3.3 (0.8.2.18), swept into
    /// `EXTENSION-CONTINUATION` v1.24.** `install` derives the suspended path
    /// from `EXECUTE.resource.targets[0]`, so it requires a resource: ABSENT
    /// answers `path_required`, MORE THAN ONE answers `ambiguous_resource`. It
    /// collapsed both into `ambiguous_resource`, which §3.3 calls
    /// *"non-conformant on the absent case."*
    ///
    /// The ambiguous row is the control: without it, splitting the codes and
    /// deleting one of them look identical from the test suite.
    ///
    /// **Mutation RUN, not predicted**: deleting the two new `path_required`
    /// arms reddens the `absent` row; relabelling the catch-all `path_required`
    /// reddens the `two targets` row. Neither reddens the other, and neither
    /// touches any other test in this file.
    #[tokio::test]
    async fn absent_resource_is_path_required_and_two_targets_is_ambiguous() {
        let h = make_handler();
        let author = Hash::compute("test", b"author");
        let cases: Vec<(&str, Option<entity_capability::ResourceTarget>, &str)> = vec![
            ("absent", None, "path_required"),
            (
                "empty targets",
                Some(entity_capability::ResourceTarget {
                    targets: vec![],
                    exclude: vec![],
                }),
                "path_required",
            ),
            (
                "two targets",
                Some(entity_capability::ResourceTarget {
                    targets: vec!["app/a".to_string(), "app/b".to_string()],
                    exclude: vec![],
                }),
                "ambiguous_resource",
            ),
        ];
        for (label, rt, want) in cases {
            let mut ctx = make_install_ctx(
                author,
                "app/suspended",
                make_params(entity_ecf::Value::Null),
                HashMap::new(),
            );
            ctx.resource_target = rt;
            let r = h.handle(&ctx).await.unwrap();
            assert_eq!(r.status, 400, "install / {label}");
            let got = entity_handler::decode_error_entity(&r.result)
                .and_then(|(c, _)| c)
                .unwrap_or_default();
            assert_eq!(got, want, "install / {label}");
        }
    }

    fn make_install_ctx(
        author: Hash,
        install_path: &str,
        params: Entity,
        included: HashMap<Hash, Entity>,
    ) -> HandlerContext {
        HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params,
            pattern: format!("/{}/system/continuation", test_peer_id()),
            suffix: String::new(),
            resource_target: Some(entity_capability::ResourceTarget {
                targets: vec![install_path.to_string()],
                exclude: vec![],
            }),
            author: Some(author),
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "install".to_string(),
            execute_fn: None,
            included,
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        }
    }

    #[tokio::test]
    async fn test_ct_install_self_issued_succeeds() {
        // Author issues their own dispatch_capability → InChain → 200.
        let h = make_handler();
        let author = Hash::compute("test", b"author-self");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        let ctx = make_install_ctx(author, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "install should succeed for self-issued cap"
        );

        // Verify entity persisted at path with correct type.
        let stored_hash = h.location_index.get(&path).expect("path bound");
        let stored = h
            .content_store
            .load(&stored_hash)
            .await
            .unwrap()
            .expect("entity stored");
        assert_eq!(stored.entity_type, entity_types::TYPE_CONTINUATION);
    }

    /// ⛔ **A continuation's retention ends when its authority is no longer
    /// bound — and a rebinding with a decremented `remaining_executions` is
    /// not that** (companion DRAFT 9/10 item 6). Driven through `install` on a
    /// NOTIFYING tree with the peer's commit observer, so the two later
    /// writes are plain writes this handler did not make.
    #[tokio::test]
    async fn a_continuation_retention_survives_a_state_rebinding_and_ends_at_removal() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        ));
        let retentions = Arc::new(entity_store::Retentions::new());
        notifying.register_hook(Arc::new(entity_store::RetentionEndHook::new(
            retentions.clone(),
            cs.clone(),
            &test_peer_id(),
        )));
        let li: Arc<dyn entity_store::WritePipeline> = notifying;
        let h = ContinuationHandler::new(cs.clone(), li.clone(), test_peer_id())
            .with_retentions(retentions.clone());

        let kp = entity_crypto::Keypair::from_seed([0x41; 32]);
        let author_entity = kp.peer_entity().unwrap();
        let author = author_entity.content_hash;
        let cap = make_cap_entity_for_install(author, author, None);
        let sig = entity_types::SignatureData {
            target: cap.content_hash,
            signer: author,
            signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let included: HashMap<Hash, Entity> = [
            (cap.content_hash, cap.clone()),
            (sig.content_hash, sig.clone()),
            (author, author_entity.clone()),
        ]
        .into();
        let path = format!("/{}/app/continuations/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap.content_hash, None, None);
        let r = h
            .handle(&make_install_ctx(author, &path, params, included))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "the install answers 200");
        let keep = || {
            entity_handler::keep_with_identity_async(
                &sig,
                &author_entity,
                cs.as_ref(),
                li.as_ref(),
                &retentions,
            )
        };
        assert!(
            keep().await.is_ok(),
            "the installed continuation retains its capability"
        );

        // A state-only rebinding: the same dispatch_capability, a decremented
        // remaining_executions.
        let bound = cs.load(&li.get(&path).unwrap()).await.unwrap().unwrap();
        let ciborium::Value::Map(mut fields) =
            ciborium::from_reader::<ciborium::Value, _>(bound.data.as_slice()).unwrap()
        else {
            panic!("the continuation decodes")
        };
        fields.retain(|(k, _)| k.as_text() != Some("remaining_executions"));
        fields.push((
            entity_ecf::text("remaining_executions"),
            entity_ecf::integer(4),
        ));
        let rebound = Entity::new(
            &bound.entity_type,
            entity_ecf::to_ecf(&ciborium::Value::Map(fields)),
        )
        .unwrap();
        assert_ne!(rebound.content_hash, bound.content_hash);
        li.set(&path, cs.put(rebound).unwrap());
        assert!(
            keep().await.is_ok(),
            "a rebinding that keeps its chain released it"
        );

        // A plain removal of the binding.
        li.remove(&path);
        assert_eq!(
            keep().await.unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "the retention outlived the binding of the authority it serves"
        );
    }

    /// ⛔ **Class 4 (go 11-06-b §3 row 4): `deliver_to` is bounded by the
    /// installer** (§3.6a v1.27; §5.5a surface 4). An installer whose
    /// presented capability covers `receive` on its OWN inbox names another
    /// inbox → `403 scope_exceeds_authority`, nothing installed. Control: its
    /// own inbox → 200. And the frame arm: X's relative `system/inbox/*` is
    /// X's inbox, not this peer's — local-both admitted it.
    /// One install with a `deliver_to`, presented a capability X granted over
    /// `presented_resources`: `(status, code, installed)`.
    async fn class4_install(
        x_entity: Entity,
        pid: String,
        presented_resources: String,
        deliver_uri: String,
        deliver_op: &str,
    ) -> (u32, String, bool) {
        let h = make_handler();
        let author = Hash::compute("test", b"author-self");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let mut included: HashMap<Hash, Entity> = [(cap_hash, cap)].into();
        included.insert(x_entity.content_hash, x_entity.clone());
        let base = make_install_params("app/handler", "process", cap_hash, None, None);
        let ciborium::Value::Map(mut fields) =
            ciborium::from_reader::<ciborium::Value, _>(base.data.as_slice()).unwrap()
        else {
            panic!("params decode")
        };
        fields.push((
            entity_ecf::text("deliver_to"),
            entity_ecf::Value::Map(vec![
                (entity_ecf::text("operation"), entity_ecf::text(deliver_op)),
                (entity_ecf::text("uri"), entity_ecf::text(&deliver_uri)),
            ]),
        ));
        let params = Entity::new(
            entity_types::TYPE_CONTINUATION,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap();
        let path = format!("/{pid}/system/continuation/suspended/c1");
        let mut ctx = make_install_ctx(author, &path, params, included);
        ctx.principal_capability = Some(entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["*".into()]),
                resources: entity_capability::PathScope::new(vec![presented_resources]),
                operations: entity_capability::IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(x_entity.content_hash),
            grantee: author,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        });
        let r = h.handle(&ctx).await.unwrap();
        let code = entity_handler::decode_error_entity(&r.result)
            .and_then(|(c, _)| c)
            .unwrap_or_default();
        (r.status, code, h.location_index.get(&path).is_some())
    }

    #[tokio::test]
    async fn class4_deliver_to_beyond_the_installers_capability_is_refused() {
        let x = entity_crypto::Keypair::from_seed([0x71; 32]);
        let x_entity = x.peer_entity().unwrap();
        let pid = test_peer_id();
        let run = |presented_resources: String, deliver_uri: String| {
            class4_install(
                x_entity.clone(),
                pid.clone(),
                presented_resources,
                deliver_uri,
                "receive",
            )
        };
        let mine = format!("/{pid}/system/inbox/mine");
        assert_eq!(
            run(format!("{mine}/*"), format!("/{pid}/system/inbox/theirs/a")).await,
            (403, "scope_exceeds_authority".to_string(), false),
            "another inbox: refused, nothing installed"
        );
        let (status, _, installed) = run(format!("{mine}/*"), format!("{mine}/a")).await;
        assert_eq!((status, installed), (200, true), "control: its own inbox");
        assert_eq!(
            run("system/inbox/*".into(), format!("{mine}/a")).await.0,
            403,
            "frame: X's relative pattern is X's inbox"
        );
    }

    /// ⛔ **A `deliver_to` naming a pattern is refused at install, and its
    /// token is never minted** (CONTINUATION §3.6a, one path and one
    /// operation; go `-11-09-a` §4, G-09a-1). The installer HOLDS the pattern,
    /// so the bound above admits it: this installed `{mine}/*` and operation
    /// `*`, and the result mint then granted the servicing peer a standing
    /// grant across the inbox subtree.
    #[tokio::test]
    async fn class4_a_deliver_to_naming_a_pattern_is_refused_at_install_and_never_minted() {
        let x = entity_crypto::Keypair::from_seed([0x71; 32]);
        let x_entity = x.peer_entity().unwrap();
        let pid = test_peer_id();
        let mine = format!("/{pid}/system/inbox/mine");
        let held = format!("{mine}/*");
        for (uri, op) in [
            (format!("{mine}/*"), "receive"),
            (format!("{mine}/a"), "*"),
            (format!("/{pid}/system/inbox/*/a"), "receive"),
        ] {
            assert_eq!(
                class4_install(
                    x_entity.clone(),
                    pid.clone(),
                    "/*/*".into(),
                    uri.clone(),
                    op
                )
                .await,
                (403, "scope_exceeds_authority".to_string(), false),
                "{uri} {op}: a pattern, refused and nothing installed"
            );
            assert!(entity_capability::deliver_to_names_a_pattern(&uri, op));
        }
        let (status, _, installed) =
            class4_install(x_entity, pid, held, format!("{mine}/a"), "receive").await;
        assert_eq!(
            (status, installed),
            (200, true),
            "control: one literal path"
        );
    }

    #[tokio::test]
    async fn test_ct_install_foreign_cap_rejected_403() {
        // Adversary embeds admin-issued cap → NotInChain → 403.
        let h = make_handler();
        let admin = Hash::compute("test", b"admin");
        let adversary = Hash::compute("test", b"adversary");
        let admin_cap = make_cap_entity_for_install(admin, admin, None);
        let cap_hash = admin_cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, admin_cap.clone())].into();

        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        let ctx = make_install_ctx(adversary, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_FORBIDDEN);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("embedded_cap_unauthorized"));

        // Entity must NOT be persisted on rejection.
        assert!(h.location_index.get(&path).is_none());
    }

    #[tokio::test]
    async fn test_ct_install_chain_unreachable_404() {
        // dispatch_capability references a parent not in included or store → 404.
        let h = make_handler();
        let granter = Hash::compute("test", b"granter");
        let grantee = Hash::compute("test", b"grantee");
        let phantom = Hash::compute("test", b"phantom");
        let cap = make_cap_entity_for_install(granter, grantee, Some(phantom));
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        // Probe with grantee — walk descends past granter to missing parent.
        let ctx = make_install_ctx(grantee, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    #[tokio::test]
    async fn test_ct_install_missing_dispatch_capability() {
        // Required field not provided → 400 missing_dispatch_capability.
        let h = make_handler();
        let author = Hash::compute("test", b"author");
        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        // system/continuation entity without dispatch_capability set.
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/handler")),
        ]));
        let params = Entity::new(entity_types::TYPE_CONTINUATION, params_data).unwrap();
        let ctx = make_install_ctx(author, &path, params, HashMap::new());
        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_ct_install_join_kind_succeeds() {
        // Join continuation: kind="join" + non-empty join_inputs → join entity persisted.
        let h = make_handler();
        let author = Hash::compute("test", b"author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!("/{}/system/continuation/suspended/j1", test_peer_id());
        let params = make_install_params(
            "app/aggregator",
            "merge",
            cap_hash,
            Some("join"),
            Some(&["a", "b", "c"]),
        );
        let ctx = make_install_ctx(author, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let stored_hash = h.location_index.get(&path).expect("join path bound");
        let stored = h
            .content_store
            .load(&stored_hash)
            .await
            .unwrap()
            .expect("join entity stored");
        assert_eq!(stored.entity_type, entity_types::TYPE_CONTINUATION_JOIN);
    }

    #[tokio::test]
    async fn test_ct_install_leaf_self_issued_with_phantom_parent_404() {
        // Mirror of Go validator vector r1_install_chain_unreachable:
        // adversary submits a leaf cap they signed themselves
        // (granter == author) but with `parent` pointing at a fabricated hash
        // that is absent from envelope and store. R1 must NOT pass — the
        // missing parent makes the chain unwalkable, so the create op MUST
        // return 404 chain_unreachable per PROPOSAL §2 / §8.1.
        let h = make_handler();
        let writer = Hash::compute("test", b"writer-identity");
        let phantom_parent = Hash::compute("test", b"fabricated-admin-cap");
        let leaf = make_cap_entity_for_install(writer, writer, Some(phantom_parent));
        let cap_hash = leaf.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, leaf.clone())].into();

        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        let ctx = make_install_ctx(writer, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_NOT_FOUND,
            "leaf-granter-match with phantom parent must yield 404, not 200 — closes Go vector r1_install_chain_unreachable"
        );
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("chain_unreachable"));

        // Entity must NOT be persisted.
        assert!(h.location_index.get(&path).is_none());
    }

    #[tokio::test]
    async fn test_ct_install_uses_resource_target_as_install_key() {
        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE P-CONTINUATION-1):
        // dispatch peer-qualifies resource targets before invoking the handler.
        // The handler must persist the continuation at the qualified resource
        // key — same key advance/resume/abandon will look up.
        let h = make_handler();
        let author = Hash::compute("test", b"author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let qualified = format!("/{}/system/inbox/validate-resource-path", test_peer_id());
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        let ctx = make_install_ctx(author, &qualified, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        assert!(
            h.location_index.get(&qualified).is_some(),
            "continuation must be persisted at qualified resource key"
        );
    }

    #[tokio::test]
    async fn test_ct_install_intermediate_grant_succeeds() {
        // Chain: root(granter=A,grantee=B), child(granter=B,grantee=C,parent=root).
        // Author = B → matches at child level → InChain → 200.
        let h = make_handler();
        let a = Hash::compute("test", b"identity-A");
        let b = Hash::compute("test", b"identity-B");
        let c = Hash::compute("test", b"identity-C");
        let root = make_cap_entity_for_install(a, b, None);
        let child = make_cap_entity_for_install(b, c, Some(root.content_hash));
        let cap_hash = child.content_hash;
        let included: HashMap<Hash, Entity> =
            [(root.content_hash, root.clone()), (cap_hash, child.clone())].into();

        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        let ctx = make_install_ctx(b, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // Phase: verify cap chain was persisted to content store (root + child).
        assert!(
            h.content_store
                .load(&root.content_hash)
                .await
                .unwrap()
                .is_some(),
            "root cap should be persisted"
        );
        assert!(
            h.content_store.load(&cap_hash).await.unwrap().is_some(),
            "leaf cap should be persisted"
        );
    }

    // -------------------------------------------------------------------
    // core -L L5 / §6.5 and A-67 DRAFT 2 §4 row "CONTINUATION §1.1, §3.2
    // step 4" (first pass, DRAFT 3 §12.1): install admits the
    // dispatch_capability only as CARRIED, never as held.
    // -------------------------------------------------------------------

    /// One install naming `cap` as its dispatch_capability, written by
    /// `writer`. `held` puts `cap` in the content store first (held for
    /// somebody else); `carried` puts `included_as` in the request's
    /// `included` under `cap`'s hash. Returns `(status, result type, result
    /// bytes, bound)`.
    async fn install_naming(
        cap: &Entity,
        writer: Hash,
        held: bool,
        carried: Option<Entity>,
    ) -> (u32, String, Vec<u8>, bool) {
        let h = make_handler();
        if held {
            h.content_store.put(cap.clone()).unwrap();
        }
        let included: HashMap<Hash, Entity> = carried
            .map(|e| [(cap.content_hash, e)].into())
            .unwrap_or_default();
        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());
        let params = make_install_params("app/handler", "process", cap.content_hash, None, None);
        let r = h
            .handle(&make_install_ctx(writer, &path, params, included))
            .await
            .unwrap();
        (
            r.status,
            r.result.entity_type.clone(),
            r.result.data.clone(),
            h.location_index.get(&path).is_some(),
        )
    }

    fn code_of(data: &[u8]) -> Option<String> {
        let v: ciborium::Value = ciborium::from_reader(data).ok()?;
        v.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    }

    /// ⛔ **The hole row.** A writer that appears in the chain of a capability
    /// this peer HOLDS (stored by some other install) names it by hash and
    /// carries nothing: the install was armed (`200`), so the writer got a
    /// continuation dispatching under authority it never presented.
    #[tokio::test]
    async fn install_refuses_a_dispatch_capability_held_but_not_carried() {
        let writer = Hash::compute("test", b"writer-in-chain");
        let cap = make_cap_entity_for_install(writer, writer, None);
        let (status, _, data, bound) = install_naming(&cap, writer, true, None).await;
        assert_eq!(
            (status, code_of(&data).as_deref(), bound),
            (404, Some("dispatch_capability_not_found"), false),
            "a capability named only by hash is not presented (core §6.5, -L L5)"
        );
        // The positive half: the same capability CARRIED installs.
        let (status, _, _, bound) = install_naming(&cap, writer, true, Some(cap.clone())).await;
        assert_eq!((status, bound), (200, true), "control: carried installs");
    }

    /// ⛔ **L2: held-but-not-carried answers exactly as not-held**, at the
    /// same step (before the chain walk), for a writer in the chain AND one
    /// that is not. The second answered `403 embedded_cap_unauthorized`
    /// where an unheld hash answered `404 chain_unreachable`: the refusal
    /// said the peer holds it.
    #[tokio::test]
    async fn a_dispatch_capability_held_but_not_carried_answers_as_not_held() {
        let admin = Hash::compute("test", b"admin");
        let stranger = Hash::compute("test", b"stranger");
        let admin_cap = make_cap_entity_for_install(admin, admin, None);
        let unheld = install_naming(&admin_cap, stranger, false, None).await;
        assert_eq!(
            (unheld.0, code_of(&unheld.2).as_deref(), unheld.3),
            (404, Some("dispatch_capability_not_found"), false),
            "baseline: an unheld dispatch_capability is CONTINUATION §3.2 step 4's 404"
        );
        for writer in [stranger, admin] {
            let held = install_naming(&admin_cap, writer, true, None).await;
            assert_eq!(
                (held.0, &held.1, &held.2, held.3),
                (unheld.0, &unheld.1, &unheld.2, unheld.3),
                "held-not-carried must be byte-identical to not-held"
            );
        }
    }

    /// *Carried* is keyed by the hash the peer COMPUTES: an `included` entry
    /// under H(C) whose entity is another capability (one the writer issued)
    /// presents nothing.
    #[tokio::test]
    async fn a_carried_dispatch_capability_is_keyed_by_the_hash_the_peer_computes() {
        let admin = Hash::compute("test", b"admin");
        let writer = Hash::compute("test", b"writer");
        let admin_cap = make_cap_entity_for_install(admin, admin, None);
        let impostor = make_cap_entity_for_install(writer, writer, None);
        let (status, _, data, bound) =
            install_naming(&admin_cap, writer, false, Some(impostor)).await;
        assert_eq!(
            (status, code_of(&data).as_deref(), bound),
            (404, Some("dispatch_capability_not_found"), false),
            "an included entry whose hash is not its key presents nothing"
        );
    }

    // -------------------------------------------------------------------
    // EXTENSION-CONTINUATION v1.16 — result_merge + per-reason marker path
    // -------------------------------------------------------------------

    /// Build an install-request entity with the given fields. Variant of
    /// `make_install_params` that allows result_merge and result_field.
    fn make_install_params_v116(
        target: &str,
        operation: &str,
        dispatch_capability: Hash,
        static_params: Option<ciborium::Value>,
        result_field: Option<&str>,
        result_merge: bool,
    ) -> Entity {
        let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("operation"), entity_ecf::text(operation)),
            (entity_ecf::text("target"), entity_ecf::text(target)),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(dispatch_capability.to_bytes().to_vec()),
            ),
        ];
        if let Some(p) = static_params {
            fields.push((entity_ecf::text("params"), p));
        }
        if let Some(rf) = result_field {
            fields.push((entity_ecf::text("result_field"), entity_ecf::text(rf)));
        }
        if result_merge {
            fields.push((entity_ecf::text("result_merge"), entity_ecf::bool_val(true)));
        }
        Entity::new(
            entity_types::TYPE_CONTINUATION,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_v116_install_result_merge_accepted() {
        // v1.16 §2.1: result_merge as a standalone field installs cleanly.
        let h = make_handler();
        let author = Hash::compute("test", b"author-rm-1");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let static_params = ciborium::Value::Map(vec![(
            ciborium::Value::Text("scaffold".into()),
            ciborium::Value::Text("static-value".into()),
        )]);

        let path = format!("/{}/system/continuation/suspended/rm-1", test_peer_id());
        let params = make_install_params_v116(
            "app/handler",
            "process",
            cap_hash,
            Some(static_params),
            None,
            true,
        );
        let ctx = make_install_ctx(author, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "result_merge alone should install"
        );

        // Round-trip: stored continuation should carry result_merge=true.
        let stored_hash = h.location_index.get(&path).expect("path bound");
        let stored = h
            .content_store
            .load(&stored_hash)
            .await
            .unwrap()
            .expect("entity stored");
        let val: ciborium::Value = ciborium::from_reader(stored.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let rm = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("result_merge"))
            .map(|(_, v)| matches!(v, ciborium::Value::Bool(true)))
            .unwrap_or(false);
        assert!(rm, "stored continuation should preserve result_merge=true");
    }

    #[tokio::test]
    async fn test_v116_install_mutex_result_merge_and_result_field() {
        // v1.16 §3.2: result_merge + result_field MUST reject with
        // 400 invalid_continuation.
        let h = make_handler();
        let author = Hash::compute("test", b"author-rm-2");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let static_params = ciborium::Value::Map(vec![(
            ciborium::Value::Text("x".into()),
            ciborium::Value::Text("y".into()),
        )]);

        let path = format!("/{}/system/continuation/suspended/rm-2", test_peer_id());
        let params = make_install_params_v116(
            "app/handler",
            "process",
            cap_hash,
            Some(static_params),
            Some("dyn"),
            true,
        );
        let ctx = make_install_ctx(author, &path, params, included);

        let result = h.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);

        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .unwrap()
            .1
            .as_text()
            .unwrap()
            .to_string();
        assert_eq!(code, "invalid_continuation");
    }

    #[test]
    fn test_v116_assemble_params_merge_shallow_union() {
        // v1.16 §3.6 Step 2: result keys win on collision.
        let static_params = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("scaffold"), entity_ecf::text("S")),
            (entity_ecf::text("collide"), entity_ecf::text("static")),
        ]));
        let result = cbor(ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("collide".into()),
                ciborium::Value::Text("dynamic".into()),
            ),
            (
                ciborium::Value::Text("added".into()),
                ciborium::Value::Text("from_result".into()),
            ),
        ]));
        let (assembled, degraded) = assemble_params_merge(&Some(static_params), &result).unwrap();
        assert!(!degraded);
        let v = decode(&assembled);
        let map = v.as_map().unwrap();
        // 3 keys: scaffold + collide + added (collide overwritten, not duplicated).
        assert_eq!(map.len(), 3, "merged map must dedup overlapping keys");
        let get = |k: &str| -> Option<&ciborium::Value> {
            map.iter()
                .find(|(mk, _)| mk.as_text() == Some(k))
                .map(|(_, mv)| mv)
        };
        assert_eq!(get("scaffold").and_then(|x| x.as_text()), Some("S"));
        assert_eq!(get("collide").and_then(|x| x.as_text()), Some("dynamic"));
        assert_eq!(get("added").and_then(|x| x.as_text()), Some("from_result"));
    }

    #[test]
    fn test_v116_assemble_params_merge_non_map_value_degrades() {
        // v1.16 §3.4: non-map post-transform value degrades to static-only
        // params and signals the merge_value_not_map marker.
        let static_params = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("scaffold"),
            entity_ecf::text("S"),
        )]));
        let result = cbor(ciborium::Value::Text("not-a-map".into()));
        let (assembled, degraded) = assemble_params_merge(&Some(static_params), &result).unwrap();
        assert!(degraded, "non-map value MUST flag degradation");
        let v = decode(&assembled);
        let map = v.as_map().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(
            map[0].0.as_text(),
            Some("scaffold"),
            "static-only params on degrade"
        );
    }

    #[test]
    fn test_v116_assemble_params_merge_absent_static_params() {
        // v1.16 §3.6 Step 2: absent static params + merge mode → result map is
        // the assembled params verbatim.
        let result = cbor(ciborium::Value::Map(vec![(
            ciborium::Value::Text("only".into()),
            ciborium::Value::Text("from-result".into()),
        )]));
        let (assembled, degraded) = assemble_params_merge(&None, &result).unwrap();
        assert!(!degraded);
        let v = decode(&assembled);
        let map = v.as_map().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].0.as_text(), Some("only"));
        assert_eq!(map[0].1.as_text(), Some("from-result"));
    }

    // -----------------------------------------------------------------
    // §3.6 step 6 — dispatch with fresh bounds carrying the chain
    // -----------------------------------------------------------------

    /// Step 6 (`dispatch(execute, bounds: {chain_id: context.chain_id or
    /// generate_id()})`). A dispatch out of an advance MUST carry a chain:
    /// inherited when the trigger had one, freshly minted when it did not.
    ///
    /// Unimplemented, the dispatch went out chain-less and every downstream
    /// marker binder invented a coordinate off its own fallback — which for
    /// a handler-to-handler dispatch is the literal request id `"internal"`
    /// (`ExecuteOptions::request_id`'s default), so every chain-less
    /// advance's markers collided in one meaningless slot. Cross-impl: Go
    /// landed on its own request id (`chain_id == step_index`), Python on
    /// `"unknown"`. The sentinels were never the bug — this was.
    #[tokio::test]
    async fn step6_dispatch_bounds_carry_the_chain() {
        // Trigger carries a chain → the dispatch runs under it, ttl
        // decremented per §5.9 (an explicit override bypasses the execute
        // seam's own decrement, so the advance owes it).
        // (`chain_id` here is what `handle_advance` resolved off these same
        // bounds — resolved once, so the marker and the dispatch cannot name
        // different chains.)
        let inherited = dispatch_bounds(&ChainErr {
            chain_id: "chain-from-trigger".to_string(),
            parent_bounds: Some(Bounds {
                ttl: Some(4),
                budget: Some(99),
                chain_id: Some("chain-from-trigger".to_string()),
                ..Default::default()
            }),
            ..marker_chainerr()
        })
        .expect("bounds for a live ttl");
        assert_eq!(inherited.chain_id.as_deref(), Some("chain-from-trigger"));
        assert_eq!(inherited.ttl, Some(3), "§5.9 ttl decrement");
        assert_eq!(inherited.budget, Some(99), "budget rides the parent's");

        // Trigger carries no chain at all → mint one. Never the request id:
        // `"internal"` is not a chain, it is every internal dispatch.
        let minted = dispatch_bounds(&ChainErr {
            chain_id: new_chain_id(),
            request_id: "internal".to_string(),
            step_index: "internal".to_string(),
            parent_bounds: None,
            ..marker_chainerr()
        })
        .expect("a chain-less trigger still dispatches");
        let chain_id = minted.chain_id.expect("step 6 mints on absence");
        assert_ne!(chain_id, "internal");
        assert!(!chain_id.is_empty());
        // §3.11 / §3.10.1: the id is a path segment in the marker path.
        assert!(
            !chain_id.contains('/'),
            "chain_id {:?} is not a single path segment",
            chain_id
        );
        assert_ne!(
            new_chain_id(),
            new_chain_id(),
            "a minted chain must be unique per advance"
        );
        // §5.9 (0.8.1 Ruling 1/2): a root chain (no inherited ttl) seeds the
        // default resource-backstop TTL, set above the depth ceiling so the
        // §3.9 chain_depth brake fires first (depth is the primary brake).
        assert_eq!(
            minted.ttl,
            Some(DEFAULT_CHAIN_TTL),
            "root chain seeds the default ttl"
        );
        // A `const` block, because both operands are consts: this is a
        // compile-time invariant about the two ceilings, not a runtime
        // observation about `minted`. Written as a runtime `assert!` it also
        // trips `clippy::assertions_on_constants` under `-D warnings`.
        const {
            assert!(
                DEFAULT_CHAIN_TTL > MAX_CHAIN_DEPTH,
                "the seeded ttl MUST exceed the depth ceiling so ttl never masks the depth brake"
            )
        };

        // ttl already spent → hand the seam None so it raises
        // ttl_exhausted itself, rather than a second code path here.
        assert!(
            dispatch_bounds(&ChainErr {
                parent_bounds: Some(Bounds {
                    ttl: Some(0),
                    ..Default::default()
                }),
                ..marker_chainerr()
            })
            .is_none(),
            "an exhausted ttl defers to the execute seam"
        );
    }

    /// Step 6 end-to-end: drive a real `advance` whose trigger carries no
    /// chain, and read the `chain_id` off the bounds the dispatch actually
    /// went out with. This is the assertion that would have caught the gap —
    /// the seam handed `bounds: None` straight through.
    #[tokio::test]
    async fn step6_chainless_advance_dispatches_under_a_minted_chain() {
        let h = make_handler();
        let author = Hash::compute("test", b"step6-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        h.content_store.put(cap.clone()).unwrap();
        let included: HashMap<Hash, Entity> = [(cap_hash, cap)].into();

        let path = format!("/{}/system/continuation/suspended/step6", test_peer_id());
        let install_params = make_install_params("app/handler", "process", cap_hash, None, None);
        let install_ctx = make_install_ctx(author, &path, install_params, included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        // Capture the bounds the dispatch is made with.
        let seen: Arc<std::sync::Mutex<Option<Bounds>>> = Arc::new(std::sync::Mutex::new(None));
        let seen_in_mock = seen.clone();
        let mock: ExecuteFn = Arc::new(move |_uri, _op, _params, opts| {
            *seen_in_mock.lock().unwrap() = opts.bounds.clone();
            Box::pin(async {
                Ok(HandlerResult {
                    status: 200,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Bytes(entity_ecf::to_ecf(&entity_ecf::Value::Null)),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);
        // The shape a handler-to-handler advance actually arrives in: no
        // bounds, and the default internal request id.
        adv_ctx.request_id = "internal".to_string();
        adv_ctx.bounds = None;

        assert_eq!(h.handle(&adv_ctx).await.unwrap().status, STATUS_OK);

        let bounds = seen
            .lock()
            .unwrap()
            .clone()
            .expect("the dispatch carries bounds");
        let chain_id = bounds.chain_id.expect("step 6 mints a chain on absence");
        assert_ne!(
            chain_id, "internal",
            "the request id is not a chain — it is every internal dispatch"
        );
        assert!(!chain_id.contains('/'), "§3.11 single path segment");
    }

    // -----------------------------------------------------------------
    // v1.20 §3.10.1 + §3.10.6 — chain-error marker path scheme + timestamp
    // -----------------------------------------------------------------

    fn marker_chainerr() -> ChainErr {
        ChainErr {
            chain_id: "chain-xyz".to_string(),
            request_id: "req-1".to_string(),
            step_index: "req-1".to_string(),
            author: None,
            caller_capability: None,
            handler_grant: None,
            parent_bounds: None,
        }
    }

    /// v1.20 §3.10.1 — the bound marker lands at a path whose terminal
    /// segment is the marker's own content_hash in V7 §3.5 hex form.
    /// Reading the location_index at that exact path returns the marker.
    #[tokio::test]
    async fn test_marker_path_includes_v1_20_terminal_hash() {
        let h = make_handler();
        let ce = marker_chainerr();
        let ts = capture_failure_timestamp_ms();
        h.write_lost_error_marker(
            &ce,
            "entity://peerB/system/tree",
            403,
            CODE_CAPABILITY_DENIED,
            ts,
            None,
        )
        .await;
        // Find a marker under the v1.20 path prefix.
        let prefix = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/capability_denied/",
            test_peer_id(),
        );
        let entries = h.location_index.list(&prefix);
        assert_eq!(entries.len(), 1, "exactly one marker bound");
        let entry = &entries[0];
        // Path has 5 segments after the peer_id prefix.
        let tail = entry.path.strip_prefix(&prefix).unwrap();
        assert_eq!(tail.len(), 66, "terminal hex segment is 66 chars (V7 §3.5)");
        assert!(
            tail.starts_with("00"),
            "ECFv1-SHA-256 hex has the 00 format-code prefix"
        );
        // The marker entity's content_hash matches the terminal segment.
        let marker = h.content_store.load(&entry.hash).await.unwrap().unwrap();
        assert_eq!(marker.entity_type, "system/runtime/chain-error-lost");
        assert_eq!(marker.content_hash.to_hex(), tail);
    }

    /// v1.20 §3.10.6 — distinct timestamps captured at failure-origination
    /// yield distinct marker `content_hash` → distinct terminal segments →
    /// distinct paths. Tree IS the event log: 3 occurrences → 3 paths
    /// coexist under the same `{reason}` prefix.
    #[tokio::test]
    async fn test_distinct_timestamps_yield_distinct_paths() {
        let h = make_handler();
        let ce = marker_chainerr();
        // 3 distinct origination timestamps — emulate 3 flaps.
        let timestamps = [1_700_000_000_000u64, 1_700_000_001_000, 1_700_000_002_000];
        for ts in &timestamps {
            h.write_lost_error_marker(
                &ce,
                "entity://peerB/system/tree",
                500,
                CODE_PROTOCOL_ERROR,
                *ts,
                None,
            )
            .await;
        }
        let prefix = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/protocol_error/",
            test_peer_id(),
        );
        let entries = h.location_index.list(&prefix);
        assert_eq!(
            entries.len(),
            3,
            "3 distinct timestamps → 3 distinct {{marker_hash}} paths (v1.20 §3.10.6)"
        );
    }

    /// v1.20 §3.10.6 — same timestamp + same body bytes → same
    /// `content_hash` → same path. Redelivery dedupes to a `tree:put` no-op.
    #[tokio::test]
    async fn test_same_timestamp_dedups() {
        let h = make_handler();
        let ce = marker_chainerr();
        let ts = 1_700_000_000_000u64;
        // Same body twice — re-binding at the same path is a content-store
        // idempotent put.
        for _ in 0..3 {
            h.write_lost_error_marker(
                &ce,
                "entity://peerB/system/tree",
                500,
                CODE_RECV_TIMEOUT,
                ts,
                None,
            )
            .await;
        }
        let prefix = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/recv_timeout/",
            test_peer_id(),
        );
        let entries = h.location_index.list(&prefix);
        assert_eq!(
            entries.len(),
            1,
            "same body bytes → same content_hash → one path (redelivery dedup)"
        );
    }

    /// v1.19 §3.10.5 path-safety: non-safe reasons fall back to
    /// `unspecified_error` while the original code remains in the body.
    #[tokio::test]
    async fn test_path_safety_sanitization() {
        let h = make_handler();
        let ce = marker_chainerr();
        h.write_lost_error_marker(
            &ce,
            "entity://peerB/x",
            400,
            "has/slash and space",
            1u64,
            None,
        )
        .await;
        let prefix = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/unspecified_error/",
            test_peer_id(),
        );
        let entries = h.location_index.list(&prefix);
        assert_eq!(
            entries.len(),
            1,
            "non-path-safe reason routed to unspecified_error"
        );
        // Body still carries the raw `code` field.
        let marker = h
            .content_store
            .load(&entries[0].hash)
            .await
            .unwrap()
            .unwrap();
        let v: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, val)| val.as_text())
            .unwrap();
        assert_eq!(code, "has/slash and space", "raw code preserved in body");
    }

    /// v1.20 §3.10.4 mirror-pointer: when a `rejected_marker_hash` is
    /// passed, the marker body carries the cross-peer audit reference.
    #[tokio::test]
    async fn test_mirror_pointer_in_body() {
        let h = make_handler();
        let ce = marker_chainerr();
        let receiver_marker = entity_hash::Hash::from_bytes(&[
            0x00, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde,
            0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe,
            0xef, 0xde, 0xad, 0xbe, 0xef,
        ])
        .unwrap();
        h.write_lost_error_marker(
            &ce,
            "entity://peerB/y",
            403,
            CODE_CAPABILITY_DENIED,
            1u64,
            Some(receiver_marker),
        )
        .await;
        let prefix = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/capability_denied/",
            test_peer_id(),
        );
        let entries = h.location_index.list(&prefix);
        assert_eq!(entries.len(), 1);
        let marker = h
            .content_store
            .load(&entries[0].hash)
            .await
            .unwrap()
            .unwrap();
        let v: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let mirror_field = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("rejected_marker_hash"))
            .and_then(|(_, val)| match val {
                ciborium::Value::Bytes(b) => entity_hash::Hash::from_bytes(b).ok(),
                _ => None,
            })
            .expect("rejected_marker_hash field present + bytes-decodable");
        assert_eq!(
            mirror_field, receiver_marker,
            "mirror body field equals the receiver's marker hash"
        );
    }

    /// PROPOSAL-CONTINUATION-LOST-ERROR-MARKER-MUST §4 vector 1 — the F2
    /// bind-under-denial vector (Go reference shape:
    /// `TestF2_BindUnderDenial_MarkerRidesHandlerAuthority`).
    ///
    /// A chain whose `dispatch_capability` covers `system/inbox/*` ONLY
    /// (the F11 misconfiguration, reproduced) suffers an `on_error`
    /// dispatch failure. The lost marker MUST land anyway — bound at the
    /// observing peer's own tree under the continuation handler's OWN
    /// authority, never the chain's propagated cap — keyed by the
    /// original request ID (F1 ratification), with no reactive dispatch.
    ///
    /// Rust's mechanism: `write_lost_error_marker` is a direct
    /// component-authority write through the handler's own store handles
    /// — no capability check exists at the bind site, so the bind cannot
    /// 403 under any chain cap (same class as the §3.10.7 receiver-side
    /// `rejected` marker in Go, which the proposal cites as precedent).
    /// The bind never crosses a peer boundary.
    #[tokio::test]
    async fn f2_bind_under_denial_marker_rides_handler_authority() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let h = make_handler();
        let author = Hash::compute("test", b"f2-author");

        // The chain's cap: a real scoped grant covering system/inbox/*
        // only — the marker namespace is explicitly outside it.
        let scope = |paths: Vec<&str>| {
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("include"),
                entity_ecf::Value::Array(paths.into_iter().map(entity_ecf::text).collect()),
            )])
        };
        let grant = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("handlers"),
                scope(vec!["system/continuation"]),
            ),
            (entity_ecf::text("operations"), scope(vec!["*"])),
            (entity_ecf::text("resources"), scope(vec!["system/inbox/*"])),
        ]);
        let cap_fields = vec![
            (entity_ecf::text("created_at"), entity_ecf::integer(0)),
            (
                entity_ecf::text("grantee"),
                entity_ecf::Value::Bytes(author.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("granter"),
                entity_ecf::Value::Bytes(author.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("grants"),
                entity_ecf::Value::Array(vec![grant]),
            ),
        ];
        let cap = Entity::new(
            entity_types::TYPE_CAP_TOKEN,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(cap_fields)),
        )
        .unwrap();
        let cap_hash = cap.content_hash;
        h.content_store.put(cap.clone()).unwrap();
        let included: HashMap<Hash, Entity> = [(cap_hash, cap)].into();

        // Install a chain with an on_error compensation target.
        let path = format!("/{}/system/continuation/suspended/f2-cb", test_peer_id());
        let install_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("on_error"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("put")),
                    (
                        entity_ecf::text("uri"),
                        entity_ecf::text("system/tree/error-log"),
                    ),
                ]),
            ),
            (entity_ecf::text("operation"), entity_ecf::text("put")),
            (entity_ecf::text("target"), entity_ecf::text("system/tree")),
        ]));
        let install_params =
            Entity::new(entity_types::TYPE_CONTINUATION, install_params_data).unwrap();
        let install_ctx = make_install_ctx(author, &path, install_params, included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        // on_error dispatch fails — and count dispatches for the §4
        // non-reactivity assertion.
        let dispatches = Arc::new(AtomicUsize::new(0));
        let dispatches_in_mock = dispatches.clone();
        let mock: ExecuteFn = Arc::new(move |_uri, _op, _params, _opts| {
            dispatches_in_mock.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(HandlerError::Internal(
                    "simulated on_error delivery failure".into(),
                ))
            })
        });

        // Advance with an error result (status 500) → on_error path.
        let adv_params = make_params(entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("result"),
                entity_ecf::Value::Bytes(entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("code"),
                    entity_ecf::text("boom"),
                )]))),
            ),
            (
                entity_ecf::text("status"),
                entity_ecf::Value::Integer(500u32.into()),
            ),
        ]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.request_id = "req-f2".to_string();
        adv_ctx.execute_fn = Some(mock);
        adv_ctx.bounds = Some(entity_handler::Bounds {
            chain_id: Some("chain-f2".to_string()),
            ..Default::default()
        });

        let resp = h.handle(&adv_ctx).await.unwrap();
        assert_eq!(
            resp.status, STATUS_OK,
            "marker path must stay best-effort/non-blocking (200)"
        );

        // 1. The marker LANDED despite the cap not covering the
        //    namespace, keyed by the original request ID (F1).
        let prefix = format!(
            "/{}/system/runtime/chain-errors/lost/chain-f2/req-f2/on_error_dispatch_failed/",
            test_peer_id(),
        );
        let entries = h.location_index.list(&prefix);
        assert_eq!(
            entries.len(),
            1,
            "bind-under-denial: expected exactly 1 marker under {} — MUST-bind must be satisfiable under handler authority",
            prefix
        );
        let marker = h
            .content_store
            .load(&entries[0].hash)
            .await
            .unwrap()
            .expect("marker in store");
        assert_eq!(marker.entity_type, "system/runtime/chain-error-lost");
        let v: ciborium::Value = ciborium::from_reader(marker.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let text_field = |key: &str| -> Option<&str> {
            map.iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .and_then(|(_, val)| val.as_text())
        };
        assert_eq!(
            text_field("chain_id"),
            Some("chain-f2"),
            "marker chain coordinate"
        );
        assert_eq!(
            text_field("step_index"),
            Some("req-f2"),
            "F1 RequestID ratification: step key is the original request ID"
        );

        // 2. Non-reactivity (§4): the marker bind triggered nothing —
        //    the only dispatch was the failed on_error delivery itself.
        assert_eq!(
            dispatches.load(Ordering::SeqCst),
            1,
            "marker MUST NOT trigger reactive behavior"
        );
    }

    /// W6 attribution on the marker bind (marker-proposal option (ii)
    /// security bound — the audit-trail half Go/Py already record). The
    /// bind's emit-pathway `ExecutionContext` MUST carry the authority
    /// split: `capability`/`handler_grant` = the continuation handler's
    /// own grant (what AUTHORIZED the write), `caller_capability` = the
    /// advancing chain's cap (NOTED, never authorizing). Observed here
    /// via a capture hook on the notifying index — the same surface
    /// history's W6 rule persists from.
    #[tokio::test]
    async fn w6_marker_bind_carries_attribution_split() {
        struct Capture {
            seen: std::sync::Mutex<Vec<(String, entity_store::ExecutionContext)>>,
        }
        impl entity_store::SyncTreeHook for Capture {
            fn on_tree_change_async<'a>(
                &'a self,
                event: &'a entity_store::TreeChangeEvent,
                _ctx: &'a mut entity_store::ExecutionContext,
            ) -> entity_store::PipelineFuture<'a, Result<(), entity_store::CascadeHalt>>
            {
                let answer: Result<(), entity_store::CascadeHalt> = {
                    if let Some(c) = &event.context {
                        self.seen
                            .lock()
                            .unwrap()
                            .push((event.path.clone(), c.clone()));
                    }
                    Ok(())
                };
                Box::pin(std::future::ready(answer))
            }
            fn name(&self) -> &str {
                "test/w6-capture"
            }
            fn handler_pattern(&self) -> &str {
                "test"
            }
        }

        let capture = Arc::new(Capture {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_evt| {}),
        ));
        notifying.register_hook(capture.clone());
        let h = ContinuationHandler::new(
            Arc::new(MemoryContentStore::new()),
            notifying,
            test_peer_id(),
        );

        let handler_grant = Hash::compute("test", b"w6-handler-grant");
        let chain_cap = Hash::compute("test", b"w6-chain-cap");
        let author = Hash::compute("test", b"w6-author");
        let ce = ChainErr {
            chain_id: "chain-w6".to_string(),
            request_id: "req-w6".to_string(),
            step_index: "req-w6".to_string(),
            author: Some(author),
            caller_capability: Some(chain_cap),
            handler_grant: Some(handler_grant),
            parent_bounds: None,
        };
        h.write_lost_error_marker(
            &ce,
            "system/inbox/w6-target",
            502,
            "connection_failed",
            7u64,
            None,
        )
        .await;

        let seen = capture.seen.lock().unwrap();
        let (path, bind_ctx) = seen
            .iter()
            .find(|(p, _)| p.contains("/system/runtime/chain-errors/lost/chain-w6/req-w6/"))
            .expect("marker bind fired the emit pathway with a context");
        assert!(path.contains("/connection_failed/"), "reason segment");
        assert_eq!(
            bind_ctx.capability,
            Some(handler_grant),
            "W6: the AUTHORIZING cap is the handler's own grant"
        );
        assert_eq!(
            bind_ctx.handler_grant,
            Some(handler_grant),
            "W6: handler_grant attribution present"
        );
        assert_eq!(
            bind_ctx.caller_capability,
            Some(chain_cap),
            "W6: the chain's cap is NOTED as caller_capability"
        );
        assert_eq!(bind_ctx.author, Some(author));
        assert_eq!(bind_ctx.chain_id.as_deref(), Some("chain-w6"));
        assert_eq!(
            bind_ctx.handler_pattern.as_deref(),
            Some("system/continuation")
        );
    }

    // -----------------------------------------------------------------
    // helpers / category classification
    // -----------------------------------------------------------------

    #[test]
    fn test_classify_transport_failure() {
        assert_eq!(
            classify_transport_failure("request foo timed out after 30s"),
            "recv_timeout"
        );
        assert_eq!(
            classify_transport_failure("reader task terminated"),
            "connection_broken"
        );
        assert_eq!(
            classify_transport_failure("decode failed"),
            "protocol_error"
        );
        // Unknown shape falls back to protocol_error per V7 §6.12.
        assert_eq!(
            classify_transport_failure("something else"),
            "protocol_error"
        );
    }

    #[test]
    fn test_sanitize_reason_segment() {
        assert_eq!(
            sanitize_reason_segment("capability_denied"),
            "capability_denied"
        );
        assert_eq!(sanitize_reason_segment("not_found"), "not_found");
        assert_eq!(sanitize_reason_segment("has/slash"), "unspecified_error");
        assert_eq!(sanitize_reason_segment(""), "unspecified_error");
        assert_eq!(sanitize_reason_segment("has\0null"), "unspecified_error");
        // Dot tokens: §1.4's enumeration doesn't name them, but they are
        // traversal tokens once concatenated (logged in SPEC-AMBIGUITIES).
        assert_eq!(sanitize_reason_segment(".."), "unspecified_error");
        assert_eq!(sanitize_reason_segment("."), "unspecified_error");

        // A space PASSES THROUGH, and that is a deliberate change. §1.4 says
        // "All other UTF-8 characters are valid in path segments" — only null
        // bytes and empty segments are named — and Go's `IsSafePathSegment`
        // rejects only the C0 range + DEL. This function used to enforce its
        // own stricter "no whitespace" rule, which disagreed with our OWN
        // `is_safe_path_segment` (the other two coordinates already let a
        // space through) and de-converged `{reason}` from Go: a space-carrying
        // code quarantined here and passed through there. Round-2 ruling 1
        // makes all three coordinates one function, which settles it in favour
        // of the spec's letter.
        assert_eq!(sanitize_reason_segment("has space"), "has space");
    }

    #[test]
    fn test_peer_id_from_uri() {
        assert_eq!(
            peer_id_from_uri("entity://abcd/system/tree").as_deref(),
            Some("abcd")
        );
        assert_eq!(
            peer_id_from_uri("/abcd/system/tree").as_deref(),
            Some("abcd")
        );
        assert_eq!(peer_id_from_uri("system/tree"), None);
    }

    // -----------------------------------------------------------------------
    // PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION — the wired chain_depth brake
    // (§3.6 step 6 inherit/increment, §3.9 suspend, §3.7 resume roots fresh)
    // + PROPOSAL-CONTINUATION-STANDING-MODEL §3 — reactive-trigger own-authority
    // -----------------------------------------------------------------------

    /// Capturing mock: records the `bounds` the continuation dispatched with,
    /// then returns 200. Lets a test assert the §3.6-step-6 child bounds.
    fn capturing_mock(sink: Arc<std::sync::Mutex<Option<Bounds>>>) -> ExecuteFn {
        Arc::new(move |_uri, _op, _params, opts: ExecuteOptions| {
            *sink.lock().unwrap() = opts.bounds.clone();
            Box::pin(async {
                Ok(HandlerResult {
                    status: 200,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        })
    }

    /// Install a standing continuation at `path` dispatching to `app/sink`
    /// under its own `dispatch_capability`. Returns the author.
    async fn install_standing_cont(h: &ContinuationHandler, path: &str) -> Hash {
        let author = Hash::compute("test", b"chain-depth-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap)].into();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new(entity_types::TYPE_CONTINUATION, data).unwrap();
        let ctx = make_install_ctx(author, path, params, included);
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        author
    }

    fn advance_ctx_with_bounds(
        author: Hash,
        path: &str,
        mock: ExecuteFn,
        bounds: Option<Bounds>,
    ) -> HandlerContext {
        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Null,
        )]));
        let mut ctx = make_install_ctx(author, path, adv_params, HashMap::new());
        ctx.operation = "advance".to_string();
        ctx.execute_fn = Some(mock);
        ctx.bounds = bounds;
        ctx
    }

    /// O1 — the classification keys ONLY on the presence of an inherited
    /// `chain_depth`: a fresh trigger (none) roots at 0 and dispatches at 1; a
    /// causal advancement inherits + 1.
    #[test]
    fn test_next_chain_depth_roots_at_zero_and_increments() {
        assert_eq!(
            next_chain_depth(None),
            1,
            "no bounds → fresh root, dispatch 1"
        );
        assert_eq!(
            next_chain_depth(Some(&Bounds::default())),
            1,
            "bounds present but no chain_depth = fresh handler entry → root at 0"
        );
        assert_eq!(
            next_chain_depth(Some(&Bounds {
                chain_depth: Some(0),
                ..Default::default()
            })),
            1
        );
        assert_eq!(
            next_chain_depth(Some(&Bounds {
                chain_depth: Some(41),
                ..Default::default()
            })),
            42,
            "causal advancement inherits 41 and +1"
        );
    }

    /// §3.6 step 6: a causal advance dispatches with the inherited chain_depth
    /// + 1 and the same chain_id — the accumulation the cross-peer brake needs.
    #[tokio::test]
    async fn test_advance_dispatches_incremented_chain_depth() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/cd-inherit", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        let ctx = advance_ctx_with_bounds(
            author,
            &path,
            capturing_mock(captured.clone()),
            Some(Bounds {
                chain_id: Some("cd-chain".into()),
                chain_depth: Some(7),
                ..Default::default()
            }),
        );

        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let dispatched = captured.lock().unwrap().clone().expect("dispatch happened");
        assert_eq!(
            dispatched.chain_depth,
            Some(8),
            "causal advance inherits 7 and +1"
        );
        assert_eq!(
            dispatched.chain_id.as_deref(),
            Some("cd-chain"),
            "chain_id rides through unchanged (correlation axis)"
        );
    }

    /// A fresh trigger with no inherited chain_depth roots the dispatched chain
    /// at 1 — so schedule-paced retry-forever never accumulates (§5).
    #[tokio::test]
    async fn test_fresh_trigger_roots_chain_depth_at_one() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/cd-fresh", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        // No bounds on the advance = a fresh external trigger.
        let ctx = advance_ctx_with_bounds(author, &path, capturing_mock(captured.clone()), None);

        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let dispatched = captured.lock().unwrap().clone().expect("dispatch happened");
        assert_eq!(
            dispatched.chain_depth,
            Some(1),
            "fresh trigger roots at 0 → 1"
        );
    }

    /// §3.9 depth brake: at the ceiling the advance SUSPENDS rather than
    /// dispatching — the runaway stops, a resumable suspended entity is
    /// persisted, and the outcome is attributable to the (global) chain_depth.
    #[tokio::test]
    async fn test_advance_suspends_at_chain_depth_ceiling() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/cd-brake", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        // Parent already at the ceiling → the next dispatch (MAX+1) exceeds it.
        let ctx = advance_ctx_with_bounds(
            author,
            &path,
            capturing_mock(captured.clone()),
            Some(Bounds {
                chain_id: Some("runaway".into()),
                chain_depth: Some(MAX_CHAIN_DEPTH),
                ..Default::default()
            }),
        );

        let r = h.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_RATE_LIMITED,
            "§3.9 (0.8.1): the depth brake is 429 — a self-referential caller \
             observes this non-2xx and binds the lost-error marker"
        );
        assert!(
            captured.lock().unwrap().is_none(),
            "the chain MUST be stopped — no onward dispatch past the ceiling"
        );

        let body: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let get = |k: &str| {
            body.as_map()
                .unwrap()
                .iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(get("suspended").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            get("reason")
                .and_then(|v| v.as_text().map(str::to_string))
                .as_deref(),
            Some(CODE_BOUNDS_EXCEEDED),
            "the suspension names the global depth as the cause (§8 anchor 1)"
        );
        assert_eq!(
            get("code")
                .and_then(|v| v.as_text().map(str::to_string))
                .as_deref(),
            Some(CODE_BOUNDS_EXCEEDED),
            "§4.10(b) Ruling 3: the §3.9 depth-brake code is bounds_exceeded, so a \
             self-referential caller's lost-error marker reason is bounds_exceeded"
        );
        // A resumable suspended entity was persisted at the reported path.
        let susp_path = get("suspended_path")
            .and_then(|v| v.as_text().map(str::to_string))
            .expect("suspended_path in result");
        let susp_hash = h
            .location_index
            .get(&susp_path)
            .expect("suspended entity bound at path");
        assert_eq!(
            h.content_store
                .load(&susp_hash)
                .await
                .unwrap()
                .unwrap()
                .entity_type,
            "system/continuation/suspended"
        );
    }

    /// §3.9 cb2 mechanism (end-to-end): the depth brake's `429 bounds_exceeded`,
    /// observed by a self-referential caller as a non-2xx forward dispatch,
    /// binds a lost-error marker whose `{reason}` path segment is
    /// `bounds_exceeded` — the exact observable
    /// `continuation_bounds.cb2_self_referential_chain_brakes` keys on (a marker
    /// under the lost sink with a depth-brake reason). Before this fix the brake
    /// returned 200 with no `code`, so no marker surfaced and cb2 WARNed.
    #[tokio::test]
    async fn test_depth_brake_429_surfaces_bounds_exceeded_lost_marker() {
        let h = make_handler();
        let author = Hash::compute("test", b"cb2-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap.clone())].into();

        let path = format!("/{}/system/continuation/cb2-selfref", test_peer_id());
        let install_params = make_install_params("app/target", "process", cap_hash, None, None);
        let install_ctx = make_install_ctx(author, &path, install_params, included);
        assert_eq!(h.handle(&install_ctx).await.unwrap().status, STATUS_OK);

        // The forward dispatch reaches the §3.9 brake deep in the would-be
        // recursion and returns `429 bounds_exceeded` — exactly the shape
        // `suspended_result` now produces.
        let mock: ExecuteFn = Arc::new(|_uri, _op, _params, _opts| {
            Box::pin(async {
                Ok(HandlerResult {
                    status: STATUS_RATE_LIMITED,
                    result: Entity::new(
                        "system/continuation/advancement-result",
                        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                            entity_ecf::text("code"),
                            entity_ecf::text(CODE_BOUNDS_EXCEEDED),
                        )])),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        let adv_params = make_params(entity_ecf::Value::Map(vec![(
            entity_ecf::text("result"),
            entity_ecf::Value::Map(vec![(entity_ecf::text("k"), entity_ecf::text("v"))]),
        )]));
        let mut adv_ctx = make_install_ctx(author, &path, adv_params, HashMap::new());
        adv_ctx.operation = "advance".to_string();
        adv_ctx.execute_fn = Some(mock);

        // Forward dispatch is fire-and-forget: the advance itself completes 200.
        let r = h.handle(&adv_ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK);

        // The observable: a lost-error marker whose reason segment is
        // `bounds_exceeded` surfaced under the lost sink.
        let sink = format!("/{}/system/runtime/chain-errors/lost/", test_peer_id());
        let entries = h.location_index.list(&sink);
        assert!(
            entries.iter().any(|e| e.path.contains("/bounds_exceeded/")),
            "cb2: a depth-braked (429 bounds_exceeded) forward dispatch MUST surface a \
             bounds_exceeded lost-error marker under {} (got {:?})",
            sink,
            entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
        );
    }

    /// §3.9 cb2 mechanism (inbox-receive half): when the depth brake fires on a
    /// **reactive-trigger** advance — the live cb2 self-delivery loop, where the
    /// advance was reached by delivery and its `429` return goes to the delivery
    /// layer (which binds no chain marker) — the brake MUST self-bind the
    /// `bounds_exceeded` lost-error marker, else the observable never surfaces.
    ///
    /// This is the path the synchronous `test_depth_brake_429_surfaces_...` test
    /// could not reach: that test mocks the caller observing the deep `429`; here
    /// the REAL brake fires under a reactive trigger with no such caller. This is
    /// exactly the gap core-go's live gate caught — the reason migration had
    /// landed only on the direct-advance path.
    #[tokio::test]
    async fn test_reactive_depth_brake_self_binds_bounds_exceeded_marker() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/cd-reactive-brake", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        // Parent at the ceiling → the next dispatch (MAX+1) trips the brake…
        let mut ctx = advance_ctx_with_bounds(
            author,
            &path,
            capturing_mock(captured.clone()),
            Some(Bounds {
                chain_id: Some("reactive-runaway".into()),
                chain_depth: Some(MAX_CHAIN_DEPTH),
                ..Default::default()
            }),
        );
        // …reached by reactive delivery (the inbox-receive self-delivery loop):
        // no synchronous caller will observe the 429 and bind the marker.
        ctx.reactive_trigger = true;

        let r = h.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_RATE_LIMITED,
            "the depth brake is still 429 on the reactive path"
        );
        assert!(
            captured.lock().unwrap().is_none(),
            "the chain MUST be stopped — no onward dispatch past the ceiling"
        );

        // The observable cb2 keys on: a `bounds_exceeded` lost-error marker
        // under the lost sink — self-bound by the brake, since no caller could.
        let sink = format!("/{}/system/runtime/chain-errors/lost/", test_peer_id());
        let entries = h.location_index.list(&sink);
        assert!(
            entries.iter().any(|e| e.path.contains("/bounds_exceeded/")),
            "reactive cb2: a depth-braked reactive advance MUST self-bind a \
             bounds_exceeded lost-error marker under {} (got {:?})",
            sink,
            entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
        );
    }

    /// The synchronous mirror of the above: on the direct forward-dispatch path
    /// (`reactive_trigger == false`) the brake MUST NOT self-bind — the caller
    /// advance observes the 429 and binds, so a brake self-bind would double it.
    /// The real brake fires here (no mocked 429); the sink must stay empty.
    #[tokio::test]
    async fn test_synchronous_depth_brake_does_not_self_bind() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/cd-sync-brake", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        // reactive_trigger defaults to false — a synchronous forward-dispatch
        // advance whose caller will observe the 429 and bind the marker itself.
        let ctx = advance_ctx_with_bounds(
            author,
            &path,
            capturing_mock(captured.clone()),
            Some(Bounds {
                chain_id: Some("sync-runaway".into()),
                chain_depth: Some(MAX_CHAIN_DEPTH),
                ..Default::default()
            }),
        );

        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_RATE_LIMITED);
        let sink = format!("/{}/system/runtime/chain-errors/lost/", test_peer_id());
        assert!(
            h.location_index.list(&sink).is_empty(),
            "synchronous brake must NOT self-bind — the caller binds via §3.10.2"
        );
    }

    /// §3.7: `resume` is a fresh operator dispatch — it MUST root chain_depth at
    /// 0 even if reached from within a chain carrying ambient depth, else a
    /// chain resumed after `chain_depth_exceeded` re-suspends immediately.
    #[tokio::test]
    async fn test_resume_roots_chain_depth_fresh() {
        let h = make_handler();
        let susp_path = format!("/{}/system/continuation/cd-resume", test_peer_id());
        let susp_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("reason"),
                entity_ecf::text(CODE_BOUNDS_EXCEEDED),
            ),
        ]));
        let susp = Entity::new("system/continuation/suspended", susp_data).unwrap();
        let hash = h.content_store.put(susp).unwrap();
        h.location_index.set(&susp_path, hash);

        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut ctx = make_install_ctx(
            Hash::compute("test", b"operator"),
            &susp_path,
            make_params(entity_ecf::Value::Map(vec![])),
            HashMap::new(),
        );
        ctx.operation = "resume".to_string();
        ctx.execute_fn = Some(capturing_mock(captured.clone()));
        // Ambient depth that MUST be ignored by resume.
        ctx.bounds = Some(Bounds {
            chain_depth: Some(99),
            ..Default::default()
        });

        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let dispatched = captured
            .lock()
            .unwrap()
            .clone()
            .expect("resume re-dispatched the suspended target");
        assert_eq!(
            dispatched.chain_depth,
            Some(0),
            "§3.7: resume roots chain_depth at 0 regardless of ambient bounds"
        );
    }

    /// Standing-model §3: a reactive delivery trigger advances under the
    /// continuation's OWN `dispatch_capability` with NO caller capability on the
    /// context — the deliverer needs no advance-cap on the continuation path.
    /// (Rust enforces caps at the dispatch seam, so this holds by construction;
    /// the test pins that a reactive advance carrying the flag still advances.)
    #[tokio::test]
    async fn test_reactive_advance_runs_under_own_authority() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/reactive", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut ctx =
            advance_ctx_with_bounds(author, &path, capturing_mock(captured.clone()), None);
        // The delivery mechanism declares the reactive classification in-band…
        ctx.reactive_trigger = true;
        // …and holds NO caller capability over the continuation path.
        ctx.caller_capability = None;

        let r = h.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_OK,
            "a reactive trigger advances under the continuation's own authority"
        );
        assert!(
            captured.lock().unwrap().is_some(),
            "the reactive advance dispatched (own dispatch_capability), no advance-cap required"
        );
    }

    /// Standing-model §3 AT-3 (`entity-core-go`
    /// `HANDOFF-2026-07-28-rust-py-convergence-standing-model-s3-s4.md`): "a
    /// reactive reconnect continuation, no advance rights (browser-defer
    /// signal)". Rust has exactly ONE reactive_trigger production site
    /// (`extensions/inbox`'s continuation-delegation on message receive —
    /// confirmed by exhaustive grep, no separate reconnect/browser-defer
    /// mechanism exists anywhere in the workspace) — a reconnect redelivery
    /// is itself an inbox delivery, so it reaches this exact same code path.
    /// Go's own oracle test (`TestAdvanceAuthoritySplit_AT1234`,
    /// `ext/continuation/advance_authority_split_test.go`) pins AT-3 with the
    /// byte-identical `setup` call as AT-1, varying only the sub-test name —
    /// there is no separate mechanism on their side either. This test is
    /// that same duplicate-by-design pin: the surface answer is "AT-1 and
    /// AT-3 are one code path," not a second one to build.
    #[tokio::test]
    async fn test_reactive_reconnect_continuation_advances_at3() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/reconnect", test_peer_id());
        let author = install_standing_cont(&h, &path).await;

        let captured = Arc::new(std::sync::Mutex::new(None));
        let mut ctx =
            advance_ctx_with_bounds(author, &path, capturing_mock(captured.clone()), None);
        ctx.reactive_trigger = true;
        ctx.caller_capability = None;

        let r = h.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_OK,
            "AT-3: a reactive reconnect redelivery advances under the continuation's own authority"
        );
        assert!(
            captured.lock().unwrap().is_some(),
            "AT-3: the reactive advance dispatched (own dispatch_capability), no advance-cap required"
        );
    }

    // -----------------------------------------------------------------------
    // PROPOSAL-CONTINUATION-STANDING-MODEL §4 (Facet B) — join completion
    // policy: mechanism 2 (deadline -> abandon/fire-partial self-heal),
    // mechanism 1 (delivered-error slot preserved), §4.1 (round_id straggler
    // guard). Clock driven by backdating `round_started_ms` on the stored
    // join rather than sleeping — `join_round_incomplete` takes `now_ms`
    // explicitly, so a backdated round start is the same input a slow round
    // produces.
    // -----------------------------------------------------------------------

    /// Install a join continuation at `path` with `expected` slots, dispatching
    /// to `target`. `deadline_ms`/`on_incomplete` are STANDING-MODEL §4's
    /// opt-in completion policy fields. Returns the author.
    async fn install_join(
        h: &ContinuationHandler,
        path: &str,
        target: &str,
        expected: &[&str],
        deadline_ms: Option<u64>,
        on_incomplete: Option<&str>,
    ) -> Hash {
        let author = Hash::compute("test", path.as_bytes());
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let included: HashMap<Hash, Entity> = [(cap_hash, cap)].into();

        let mut fields = vec![
            (entity_ecf::text("operation"), entity_ecf::text("put")),
            (entity_ecf::text("target"), entity_ecf::text(target)),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("expected"),
                entity_ecf::Value::Array(expected.iter().map(|s| entity_ecf::text(*s)).collect()),
            ),
        ];
        if let Some(ms) = deadline_ms {
            fields.push((
                entity_ecf::text("completion_deadline_ms"),
                entity_ecf::integer(ms as i64),
            ));
        }
        if let Some(oi) = on_incomplete {
            fields.push((entity_ecf::text("on_incomplete"), entity_ecf::text(oi)));
        }
        let params = Entity::new(
            entity_types::TYPE_CONTINUATION_JOIN,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap();
        let ctx = make_install_ctx(author, path, params, included);
        assert_eq!(
            h.handle(&ctx).await.unwrap().status,
            STATUS_OK,
            "join install must succeed"
        );
        author
    }

    /// Build an `advance` context targeting one join slot: `{result, status,
    /// round_id?}` per STANDING-MODEL §4.1's advance-request shape.
    fn join_slot_advance_ctx(
        author: Hash,
        slot_path: &str,
        status: u32,
        round_id: Option<u64>,
        result: entity_ecf::Value,
        mock: ExecuteFn,
    ) -> HandlerContext {
        let mut fields = vec![
            (entity_ecf::text("result"), result),
            (
                entity_ecf::text("status"),
                entity_ecf::integer(status as i64),
            ),
        ];
        if let Some(rid) = round_id {
            fields.push((
                entity_ecf::text("round_id"),
                entity_ecf::integer(rid as i64),
            ));
        }
        let params = make_params(entity_ecf::Value::Map(fields));
        let mut ctx = make_install_ctx(author, slot_path, params, HashMap::new());
        ctx.operation = "advance".to_string();
        ctx.execute_fn = Some(mock);
        ctx
    }

    /// Records each dispatched params entity's raw CBOR bytes, then returns
    /// 200 — lets a test decode and assert on what a join round dispatched.
    fn capturing_params_mock(sink: Arc<std::sync::Mutex<Vec<Vec<u8>>>>) -> ExecuteFn {
        Arc::new(move |_uri, _op, params: Entity, _opts: ExecuteOptions| {
            sink.lock().unwrap().push(params.data.clone());
            Box::pin(async {
                Ok(HandlerResult {
                    status: 200,
                    result: Entity::new(
                        "primitive/null",
                        entity_ecf::to_ecf(&entity_ecf::Value::Null),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        })
    }

    /// Read the stored join entity back out of the tree, decoded.
    async fn loaded_join(h: &ContinuationHandler, path: &str) -> JoinData {
        let hash = h.location_index.get(path).expect("join present");
        let entity = h
            .content_store
            .load(&hash)
            .await
            .unwrap()
            .expect("join entity stored");
        decode_join(&entity).expect("decode join")
    }

    /// Rewrite the stored join's `round_started_ms` to `ago_ms` in the past,
    /// simulating a round that has been open that long — the same input a
    /// slow round produces, without sleeping in the suite.
    async fn backdate_join_round(h: &ContinuationHandler, path: &str, ago_ms: u64) {
        let mut join = loaded_join(h, path).await;
        let started = join
            .round_started_ms
            .expect("backdate: round not armed — the first slot should have armed it");
        join.round_started_ms = Some(started.saturating_sub(ago_ms));
        let entity = Entity::new(entity_types::TYPE_CONTINUATION_JOIN, encode_join(&join)).unwrap();
        let hash = h.content_store.put(entity).unwrap();
        h.location_index.set(path, hash);
    }

    /// Decode every bound lost marker carrying `reason`.
    async fn lost_markers_with_reason(
        h: &ContinuationHandler,
        reason: &str,
    ) -> Vec<ciborium::Value> {
        let prefix = format!("/{}/system/runtime/chain-errors/lost/", test_peer_id());
        let mut bodies = Vec::new();
        for entry in h.location_index.list(&prefix) {
            if let Some(ent) = h.content_store.load(&entry.hash).await.unwrap() {
                bodies.push(ent);
            }
        }
        bodies
            .into_iter()
            .filter_map(|ent| {
                let v: ciborium::Value = ciborium::from_reader(ent.data.as_slice()).ok()?;
                let m = v.as_map()?;
                let r = m
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("reason"))
                    .and_then(|(_, v)| v.as_text());
                (r == Some(reason)).then_some(v)
            })
            .collect()
    }

    /// Extract `join_slots` from a decoded lost-marker body.
    fn marker_join_slots(marker: &ciborium::Value) -> Vec<String> {
        marker
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("join_slots")))
            .and_then(|(_, v)| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_text().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Decode a dispatched params entity's raw bytes into a text-keyed map,
    /// for `dispatched[i]["slot"]`-style assertions.
    fn decoded_params_map(raw: &[u8]) -> Vec<(ciborium::Value, ciborium::Value)> {
        let v: ciborium::Value = ciborium::from_reader(raw).unwrap();
        v.as_map().unwrap().clone()
    }

    fn map_get<'a>(
        map: &'a [(ciborium::Value, ciborium::Value)],
        key: &str,
    ) -> Option<&'a ciborium::Value> {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    }

    /// §6 anchor 3: a standing join whose round blows its deadline one slot
    /// short abandons that round with a `join_incomplete` lost marker and
    /// fires CLEAN on the next round. Before §4 this wedged permanently.
    #[tokio::test]
    async fn test_join_self_heals_after_deadline() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/join-heal", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());
        let author = install_join(&h, &path, "app/sink", &["a", "b"], Some(50), None).await;

        // Round 1: slot a arrives, b never does.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            None,
            entity_ecf::text("round1-a"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        assert!(
            dispatched.lock().unwrap().is_empty(),
            "must not dispatch on an incomplete round"
        );

        backdate_join_round(&h, &path, 5_000).await; // 5s open against a 50ms budget

        // Round 2 opens: slot a arrives again — the dead round must be
        // reaped first or this slot lands in it and the join stays wedged.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            None,
            entity_ecf::text("round2-a"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        let markers = lost_markers_with_reason(&h, CODE_JOIN_INCOMPLETE).await;
        assert_eq!(
            markers.len(),
            1,
            "expected exactly 1 join_incomplete marker"
        );
        assert_eq!(
            marker_join_slots(&markers[0]),
            vec!["b".to_string()],
            "the abandoned round was short exactly b"
        );
        let join = loaded_join(&h, &path).await;
        assert!(
            !join.received.contains_key("b"),
            "slot b survived the abandon — the round did not reset"
        );
        assert_eq!(
            join.received.len(),
            1,
            "the fresh round holds only the new slot a"
        );

        // Round 2 completes: it must fire, and fire with ROUND 2's values only.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            None,
            entity_ecf::text("round2-b"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        let dispatched = dispatched.lock().unwrap();
        assert_eq!(dispatched.len(), 1, "the next round did not fire clean");
        let map = decoded_params_map(&dispatched[0]);
        assert_eq!(
            map_get(&map, "a").and_then(|v| v.as_text()),
            Some("round2-a"),
            "a stale slot leaked across the abandon"
        );
        assert!(
            map_get(&map, JOIN_INCOMPLETE_FIELD).is_none(),
            "a COMPLETE round carried an incomplete marker"
        );
    }

    /// STANDING-MODEL §4 O5 (sweep-all, RULED): a standing join whose round
    /// expires while nothing ever touches it again must still self-heal —
    /// not just the join being advanced. Join A arms a round and goes silent
    /// (b never arrives); only join B is ever advanced again. B's advance
    /// must trigger a sweep that reaps A's expired round anyway, or A wedges
    /// forever and never emits `join_incomplete` — the permanent cross-peer
    /// liveness divergence O5 exists to close.
    #[tokio::test]
    async fn test_sweep_reaps_untouched_expired_join() {
        let h = make_handler();
        let path_a = format!("/{}/system/continuation/join-sweep-a", test_peer_id());
        let path_b = format!("/{}/system/continuation/join-sweep-b", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());

        let author_a = install_join(&h, &path_a, "app/sink-a", &["a", "b"], Some(50), None).await;
        let author_b = install_join(&h, &path_b, "app/sink-b", &["x", "y"], Some(50), None).await;

        // Arm A's round with slot a; b never arrives. Let it expire.
        let ctx = join_slot_advance_ctx(
            author_a,
            &format!("{path_a}/a"),
            200,
            None,
            entity_ecf::text("a-arrives"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        backdate_join_round(&h, &path_a, 5_000).await; // 5s open against a 50ms budget

        // A's own arrival above already paid for one throttled sweep pass
        // (a no-op — A had not armed yet at that point). Reset the throttle
        // so B's advance below pays for a real one instead of waiting out
        // the real-time floor, exactly like `backdate_join_round` fakes the
        // round clock without sleeping.
        *h.last_join_sweep.lock().await = None;

        // The ONLY other advance in this test targets join B — join A is
        // never touched again. The sweep B's advance triggers must reap A.
        let ctx = join_slot_advance_ctx(
            author_b,
            &format!("{path_b}/x"),
            200,
            None,
            entity_ecf::text("x-arrives"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        let markers = lost_markers_with_reason(&h, CODE_JOIN_INCOMPLETE).await;
        assert_eq!(
            markers.len(),
            1,
            "the sweep triggered by B's advance must have reaped A's expired round"
        );
        assert_eq!(
            marker_join_slots(&markers[0]),
            vec!["b".to_string()],
            "A's abandoned round was short exactly b"
        );

        let join_a = loaded_join(&h, &path_a).await;
        assert!(
            join_a.received.is_empty(),
            "A's round must have been reset by the sweep, not left wedged"
        );
        assert!(
            dispatched.lock().unwrap().is_empty(),
            "neither A (abandoned) nor B (still short y) should have fired"
        );
    }

    /// §6 anchor 5 (§4.1, the abandon straggler guard — a MUST): slot A
    /// arrives round N; the deadline passes (B never arrives); round N is
    /// abandoned; round N+1 opens and A arrives; THEN B *of round N* arrives
    /// late. Without §4.1, B lands in round N+1's B slot and the round fires
    /// stitched from two generations. With it, B is dropped loudly and round
    /// N+1 fires clean from a single generation. This is the anchor
    /// `test_join_self_heals_after_deadline` (anchor 3) passes straight
    /// through — it never re-delivers the abandoned round's missing slot.
    #[tokio::test]
    async fn test_join_straggler_bleed_caught() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/join-bleed", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());
        let author = install_join(&h, &path, "app/sink", &["a", "b"], Some(50), None).await;

        // Round 0: slot a arrives tagged round 0, b never does.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            Some(0),
            entity_ecf::text("round0-a"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        assert_eq!(loaded_join(&h, &path).await.round_id, 0);

        backdate_join_round(&h, &path, 5_000).await;

        // Round 1 opens: slot a arrives tagged round 1. The touch reaps the
        // dead round 0 (round_id 0->1), then a(round 1) accumulates.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            Some(1),
            entity_ecf::text("round1-a"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        assert_eq!(
            loaded_join(&h, &path).await.round_id,
            1,
            "abandon should have advanced the round to 1"
        );

        // THE STRAGGLER: b of the abandoned round 0 arrives late, still
        // tagged round 0. It MUST NOT fill round 1's b slot.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            Some(0),
            entity_ecf::text("round0-b-STRAGGLER"),
            mock.clone(),
        );
        let resp = h.handle(&ctx).await.unwrap();
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap().clone();
        assert_eq!(
            map_get(&map, "advanced").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            map_get(&map, "dropped").and_then(|v| v.as_text()),
            Some("stale_round")
        );
        assert!(
            dispatched.lock().unwrap().is_empty(),
            "a mixed-generation round FIRED — the straggler bled across"
        );
        assert!(
            !loaded_join(&h, &path).await.received.contains_key("b"),
            "the round-0 straggler b landed in round 1 — the §4.1 guard did not hold"
        );
        let late = lost_markers_with_reason(&h, CODE_JOIN_LATE).await;
        assert_eq!(late.len(), 1);
        assert_eq!(marker_join_slots(&late[0]), vec!["b".to_string()]);

        // Round 1's real b (tagged round 1) arrives — fires CLEAN, stitched
        // from a single generation.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            Some(1),
            entity_ecf::text("round1-b"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let dispatched = dispatched.lock().unwrap();
        assert_eq!(
            dispatched.len(),
            1,
            "round 1 did not fire clean after its own b"
        );
        let map = decoded_params_map(&dispatched[0]);
        assert_eq!(
            map_get(&map, "a").and_then(|v| v.as_text()),
            Some("round1-a")
        );
        assert_eq!(
            map_get(&map, "b").and_then(|v| v.as_text()),
            Some("round1-b")
        );
    }

    /// No-silent-change: an advance that does NOT tag a `round_id` (pre-§4.1
    /// substrate) is admitted regardless of the join's current round — the
    /// guard engages only when the fan-out opts in by tagging.
    #[tokio::test]
    async fn test_join_untagged_advance_still_admitted() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/join-untagged", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());
        // Large deadline: no spurious reap between back-to-back slots.
        let author = install_join(&h, &path, "app/sink", &["a", "b"], Some(60_000), None).await;

        // Round 0 fires cleanly (tagged slots) -> reset advances round_id to 1.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            Some(0),
            entity_ecf::text("r0-a"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            Some(0),
            entity_ecf::text("r0-b"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        assert_eq!(dispatched.lock().unwrap().len(), 1, "round 0 did not fire");
        assert_eq!(loaded_join(&h, &path).await.round_id, 1);

        // Untagged slots must be admitted despite round_id=1.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            None,
            entity_ecf::text("untagged-a"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            None,
            entity_ecf::text("untagged-b"),
            mock.clone(),
        );
        let resp = h.handle(&ctx).await.unwrap();
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap().clone();
        assert!(
            map_get(&map, "dropped").is_none(),
            "an untagged advance was dropped by the round guard"
        );
        assert_eq!(
            dispatched.lock().unwrap().len(),
            2,
            "the untagged round did not fire (admitted)"
        );
        assert!(lost_markers_with_reason(&h, CODE_JOIN_LATE)
            .await
            .is_empty());
    }

    /// No-silent-change: a deadline-less (wait-forever) join never turns a
    /// round over — its `round_id` stays 0 even across a fire+reset.
    #[tokio::test]
    async fn test_join_round_id_stays_zero_without_deadline() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/join-noddl-round", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());
        let author = install_join(&h, &path, "app/sink", &["a", "b"], None, None).await;

        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            None,
            entity_ecf::text("va"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            None,
            entity_ecf::text("vb"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        assert_eq!(dispatched.lock().unwrap().len(), 1);
        assert_eq!(
            loaded_join(&h, &path).await.round_id,
            0,
            "a deadline-less join advanced round_id on fire — must stay 0"
        );
    }

    /// §6 anchor 4 (mechanism 1): a delivered non-2xx FILLS its slot, so the
    /// barrier completes and the failure would otherwise vanish into the
    /// stitch. The error payload reaches the target UNCOERCED, and the round
    /// is observably failed via a `join_error_slot` lost marker.
    #[tokio::test]
    async fn test_join_error_slot_preserved_and_marked() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/join-errslot", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());
        let author = install_join(&h, &path, "app/sink", &["good", "bad"], None, None).await;

        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/good"),
            200,
            None,
            entity_ecf::text("clean-value"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        let err_payload = entity_ecf::Value::Map(vec![
            (entity_ecf::text("code"), entity_ecf::text("compute_failed")),
            (
                entity_ecf::text("message"),
                entity_ecf::text("shard 2 died"),
            ),
        ]);
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/bad"),
            500,
            None,
            err_payload,
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        {
            let dispatched = dispatched.lock().unwrap();
            assert_eq!(
                dispatched.len(),
                1,
                "the barrier did not fire — a delivered error still fills its slot"
            );
            let map = decoded_params_map(&dispatched[0]);
            let bad = map_get(&map, "bad").expect("bad slot present").clone();
            let bad_map = bad.as_map().unwrap();
            let code = bad_map
                .iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text());
            assert_eq!(code, Some("compute_failed"), "error payload lost its shape");
            assert_eq!(
                map_get(&map, "good").and_then(|v| v.as_text()),
                Some("clean-value"),
                "clean slot was disturbed by its errored sibling"
            );
        }

        let markers = lost_markers_with_reason(&h, CODE_JOIN_ERROR_SLOT).await;
        assert_eq!(markers.len(), 1);
        assert_eq!(marker_join_slots(&markers[0]), vec!["bad".to_string()]);
    }

    /// Opt-in policy: at the deadline the target fires with the partial
    /// `received` plus an explicit `incomplete` marker naming what is
    /// missing. Never the default — a stitch assuming k fragments must ask
    /// for this.
    #[tokio::test]
    async fn test_join_fire_partial_dispatches_with_incomplete_marker() {
        let h = make_handler();
        let path = format!("/{}/system/continuation/join-partial", test_peer_id());
        let dispatched = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mock = capturing_params_mock(dispatched.clone());
        let author = install_join(
            &h,
            &path,
            "app/sink",
            &["a", "b", "c"],
            Some(50),
            Some("fire-partial"),
        )
        .await;

        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/a"),
            200,
            None,
            entity_ecf::text("va"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        backdate_join_round(&h, &path, 5_000).await;

        // Any subsequent touch reaps the expired round — here, slot "b" of
        // the next (fresh) round.
        let ctx = join_slot_advance_ctx(
            author,
            &format!("{path}/b"),
            200,
            None,
            entity_ecf::text("vb"),
            mock.clone(),
        );
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);

        let dispatched = dispatched.lock().unwrap();
        assert_eq!(
            dispatched.len(),
            1,
            "fire-partial did not dispatch at the deadline"
        );
        let map = decoded_params_map(&dispatched[0]);
        assert_eq!(
            map_get(&map, "a").and_then(|v| v.as_text()),
            Some("va"),
            "fire-partial dropped the slot it DID have"
        );
        let incomplete = map_get(&map, JOIN_INCOMPLETE_FIELD)
            .expect("fire-partial dispatched without an incomplete marker")
            .clone();
        let incomplete_map = incomplete.as_map().unwrap();
        let missing: Vec<String> = incomplete_map
            .iter()
            .find(|(k, _)| k.as_text() == Some("missing"))
            .and_then(|(_, v)| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_text().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(
            missing,
            vec!["b".to_string(), "c".to_string()],
            "missing slots in expected order"
        );
    }
    // -----------------------------------------------------------------------
    // v1.23 §3.4 A.1 — marker COLLECTION. The bind half shipped long ago; this
    // is the half that was missing, and its absence was a leak by construction:
    // a retry loop with no `on_error` mints ~1,440 markers a day into a tree
    // nothing reaped.
    // -----------------------------------------------------------------------

    const HOUR_MS: u64 = 60 * 60 * 1000;

    /// Bind a §3.10 marker directly at `kind`/`reason` with a chosen
    /// origination timestamp, bypassing the failure path so a test can place a
    /// marker at any age. Returns the bound path.
    fn bind_marker_at(
        h: &ContinuationHandler,
        kind: &str,
        reason: &str,
        timestamp_ms: u64,
    ) -> String {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("chain_id"), entity_ecf::text("chain-xyz")),
            (entity_ecf::text("reason"), entity_ecf::text(reason)),
            (entity_ecf::text("step_index"), entity_ecf::text("req-1")),
            (
                entity_ecf::text("timestamp"),
                entity_ecf::integer(timestamp_ms as i64),
            ),
        ]));
        let entity = Entity::new("system/runtime/chain-error-lost", data).unwrap();
        let path = format!(
            "/{}/system/runtime/chain-errors/{}/chain-xyz/req-1/{}/{}",
            test_peer_id(),
            kind,
            reason,
            entity.content_hash.to_hex(),
        );
        let hash = h.content_store.put(entity).unwrap();
        h.location_index.set(&path, hash);
        path
    }

    fn marker_count(h: &ContinuationHandler) -> usize {
        h.location_index
            .list(&marker_collect::marker_root(&test_peer_id()))
            .len()
    }

    /// Write the operator's v1.23 knob into this peer's own tree.
    async fn set_retention_config(h: &ContinuationHandler, retention_ms: u64) {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("retention_ms"),
            entity_ecf::integer(retention_ms as i64),
        )]));
        let entity = Entity::new("system/config/chain-errors", data).unwrap();
        let hash = h.content_store.put(entity).unwrap();
        h.location_index.set(
            &format!(
                "/{}/{}",
                test_peer_id(),
                marker_collect::MARKER_RETENTION_CONFIG_PATH
            ),
            hash,
        );
    }

    /// The window is measured against the **origination** timestamp (§3.10.6),
    /// and it is an eligibility threshold: older goes, younger stays.
    #[tokio::test]
    async fn expired_markers_are_collected_and_fresh_ones_are_kept() {
        let h = make_handler();
        let now = 100 * HOUR_MS;
        let old = bind_marker_at(&h, "lost", "capability_denied", now - 25 * HOUR_MS);
        let fresh = bind_marker_at(&h, "lost", "capability_denied", now - HOUR_MS);
        assert_eq!(marker_count(&h), 2);

        h.collect_markers_at(now).await;

        assert!(
            h.location_index.get(&old).is_none(),
            "a marker older than the 24h default must be collected"
        );
        assert!(
            h.location_index.get(&fresh).is_some(),
            "a marker inside the window must survive"
        );
    }

    /// §5: the collect obligation "applies to both kinds". `lost` is bound by
    /// the continuation and subscription engines, `rejected` by the dispatcher
    /// — all three into this peer's own tree, all three carrying the same
    /// entity type, so one sweep is the whole obligation.
    #[tokio::test]
    async fn both_marker_kinds_are_collected() {
        let h = make_handler();
        let now = 100 * HOUR_MS;
        let lost = bind_marker_at(&h, "lost", "on_error_dispatch_failed", now - 30 * HOUR_MS);
        let rejected = bind_marker_at(&h, "rejected", "capability_denied", now - 30 * HOUR_MS);

        h.collect_markers_at(now).await;

        assert!(h.location_index.get(&lost).is_none(), "lost kind collected");
        assert!(
            h.location_index.get(&rejected).is_none(),
            "rejected kind collected — the dispatcher binds these into the same tree"
        );
    }

    /// A binding under the marker root that is **not** a marker is left alone.
    /// Removing a binding the sweep could not identify is how a reaper becomes
    /// a data-loss bug.
    #[tokio::test]
    async fn a_non_marker_binding_under_the_root_is_never_removed() {
        let h = make_handler();
        let now = 100 * HOUR_MS;
        let entity = Entity::new(
            "system/some-other-thing",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("timestamp"),
                entity_ecf::integer((now - 99 * HOUR_MS) as i64),
            )])),
        )
        .unwrap();
        let path = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/notes/x",
            test_peer_id()
        );
        let hash = h.content_store.put(entity).unwrap();
        h.location_index.set(&path, hash);

        h.collect_markers_at(now).await;

        assert!(
            h.location_index.get(&path).is_some(),
            "an unidentified binding under the root must survive the sweep"
        );
    }

    /// Absent evidence is not evidence of age. A marker whose body carries no
    /// usable timestamp is never aged out — it would otherwise be collected on
    /// the first sweep, which is the opposite of the retention contract.
    #[tokio::test]
    async fn a_marker_without_a_usable_timestamp_is_never_aged_out() {
        let h = make_handler();
        let now = 100 * HOUR_MS;
        let zero = bind_marker_at(&h, "lost", "capability_denied", 0);

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("reason"),
            entity_ecf::text("capability_denied"),
        )]));
        let entity = Entity::new("system/runtime/chain-error-lost", data).unwrap();
        let missing = format!(
            "/{}/system/runtime/chain-errors/lost/chain-xyz/req-1/capability_denied/{}",
            test_peer_id(),
            entity.content_hash.to_hex(),
        );
        let hash = h.content_store.put(entity).unwrap();
        h.location_index.set(&missing, hash);

        h.collect_markers_at(now).await;

        assert!(h.location_index.get(&zero).is_some(), "timestamp 0 is kept");
        assert!(
            h.location_index.get(&missing).is_some(),
            "a marker with no timestamp field is kept"
        );
    }

    /// The operator's tree config is the RUNTIME knob and outranks the
    /// deploy-time default — proven in the direction that cannot pass by
    /// accident: a handler built to retain forever still collects when the tree
    /// says 1000ms, which is only possible if the sweep actually reads the tree.
    /// (Mirrors Go's `TestTreeConfigOverridesBuilderRetention`.)
    #[tokio::test]
    async fn tree_config_overrides_the_builder_default() {
        let h = make_handler().with_marker_retention_ms(marker_collect::RETAIN_MARKERS_FOREVER);
        let now = 100 * HOUR_MS;
        let path = bind_marker_at(&h, "lost", "capability_denied", now - 5000);

        h.collect_markers_at(now).await;
        assert!(
            h.location_index.get(&path).is_some(),
            "retain-forever builder default: nothing collected yet"
        );

        set_retention_config(&h, 1000).await;
        h.collect_markers_at(now).await;
        assert!(
            h.location_index.get(&path).is_none(),
            "the tree config must override the builder default"
        );
    }

    /// An explicit `0` in the tree is the operator choosing to keep everything,
    /// and it must beat a bounded builder default — the same precedence rule in
    /// the other direction, which is what distinguishes "operator set 0" from
    /// "operator set nothing".
    #[tokio::test]
    async fn an_explicit_zero_in_the_tree_turns_collection_off() {
        let h = make_handler().with_marker_retention_ms(1000);
        let now = 100 * HOUR_MS;
        let path = bind_marker_at(&h, "lost", "capability_denied", now - 50 * HOUR_MS);

        set_retention_config(&h, marker_collect::RETAIN_MARKERS_FOREVER).await;
        h.collect_markers_at(now).await;

        assert!(
            h.location_index.get(&path).is_some(),
            "explicit retain-forever must be honored over a bounded default"
        );
    }

    /// A malformed config must not turn collection off — that would silently
    /// restore the leak v1.23 closed. Unreadable config ⇒ fall back to the
    /// default, never to "keep everything".
    #[tokio::test]
    async fn a_malformed_retention_config_falls_back_to_the_default() {
        let h = make_handler();
        let now = 100 * HOUR_MS;
        let path = bind_marker_at(&h, "lost", "capability_denied", now - 30 * HOUR_MS);

        let entity = Entity::new(
            "system/config/chain-errors",
            entity_ecf::to_ecf(&entity_ecf::text("not a map")),
        )
        .unwrap();
        let hash = h.content_store.put(entity).unwrap();
        h.location_index.set(
            &format!(
                "/{}/{}",
                test_peer_id(),
                marker_collect::MARKER_RETENTION_CONFIG_PATH
            ),
            hash,
        );

        h.collect_markers_at(now).await;

        assert!(
            h.location_index.get(&path).is_none(),
            "an undecodable config means 'operator set nothing', not 'retain forever'"
        );
    }

    /// A clock before epoch+window collects nothing. Without the guard the
    /// unsigned subtraction wraps and the cutoff swallows the whole tree.
    #[tokio::test]
    async fn a_clock_inside_the_first_window_collects_nothing() {
        let h = make_handler();
        let path = bind_marker_at(&h, "lost", "capability_denied", 1);
        h.collect_markers_at(HOUR_MS).await;
        assert!(h.location_index.get(&path).is_some());
    }

    /// **The wiring, not just the function.** Binding a marker through the real
    /// failure path runs the sweep — this is what makes "the collector is the
    /// binder" true of this build rather than of a helper nobody calls.
    #[tokio::test]
    async fn binding_a_marker_collects_the_expired_ones() {
        let h = make_handler();
        let now = capture_failure_timestamp_ms();
        let old = bind_marker_at(&h, "lost", "capability_denied", now - 30 * HOUR_MS);

        h.write_lost_error_marker(
            &marker_chainerr(),
            "entity://peerB/system/tree",
            403,
            CODE_CAPABILITY_DENIED,
            now,
            None,
        )
        .await;

        assert!(
            h.location_index.get(&old).is_none(),
            "the bind path must sweep: an expired marker is gone after a new bind"
        );
        assert_eq!(
            marker_count(&h),
            1,
            "and the marker just bound is not swept by its own sweep"
        );
    }

    /// The sweep is throttled off the bind path: a second bind inside the
    /// window does not pay for another pass. Asserted through the throttle's
    /// observable consequence, since a peer binding at high rate is exactly the
    /// case the throttle exists for.
    #[tokio::test]
    async fn the_bind_time_sweep_is_throttled() {
        let h = make_handler();
        let now = capture_failure_timestamp_ms();

        h.write_lost_error_marker(
            &marker_chainerr(),
            "entity://peerB/system/tree",
            403,
            CODE_CAPABILITY_DENIED,
            now,
            None,
        )
        .await;
        // Placed AFTER the first sweep has already run and taken the throttle.
        let old = bind_marker_at(&h, "lost", "internal", now - 30 * HOUR_MS);

        h.write_lost_error_marker(
            &marker_chainerr(),
            "entity://peerB/system/tree",
            500,
            "internal",
            now,
            None,
        )
        .await;

        assert!(
            h.location_index.get(&old).is_some(),
            "the second bind is inside the throttle window and must not sweep"
        );
        // ...and the sweep is not lost, only deferred: driven directly, it goes.
        h.collect_markers_at(now).await;
        assert!(h.location_index.get(&old).is_none());
    }

    // -------------------------------------------------------------------
    // PLAN-2026-11-18-a step 3 (K-41): a held entity that cannot be READ is
    // `500 storage_error`, never the answer its absence would give.
    // -------------------------------------------------------------------

    fn cold_handler(store: Arc<entity_store::testing::ColdBodiesStore>) -> ContinuationHandler {
        ContinuationHandler::new(
            store,
            entity_store::Unhooked::over(Arc::new(MemoryLocationIndex::new())),
            test_peer_id(),
        )
    }

    fn ok_result() -> HandlerResult {
        HandlerResult {
            status: 200,
            result: Entity::new(
                "primitive/null",
                entity_ecf::to_ecf(&entity_ecf::Value::Null),
            )
            .unwrap(),
            included: HashMap::new(),
        }
    }

    fn pair(r: &HandlerResult) -> (u32, Option<String>) {
        (
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
        )
    }

    /// ⛔ An installed continuation that cannot be read is not an absent one.
    /// Read with `get`, the advance fell through to `advancement_not_found`
    /// (`200`, `advanced: false`), as if nothing were installed. Now
    /// `(500, storage_error)`, and nothing is dispatched.
    #[tokio::test]
    async fn advancing_an_unreadable_continuation_is_a_storage_error_not_not_found() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let h = cold_handler(store.clone());
        let path = format!("/{}/system/continuation/unreadable", test_peer_id());
        let author = install_standing_cont(&h, &path).await;
        store.make_unreadable(h.location_index.get(&path).expect("installed"));
        let dispatched = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let d = dispatched.clone();
        let mock: ExecuteFn = Arc::new(move |_uri, _op, _params, _opts| {
            d.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Box::pin(async { Ok(ok_result()) })
        });
        let r = h
            .handle(&advance_ctx_with_bounds(author, &path, mock, None))
            .await
            .unwrap();
        assert_eq!(
            pair(&r),
            (500, Some("storage_error".into())),
            "an unreadable continuation was advanced as not found"
        );
        assert_eq!(dispatched.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    /// ⛔ The `remaining_executions` decrement (§3.3 CAS) re-reads the
    /// continuation after the dispatch. Read with `get`, an unreadable one
    /// was "a stale pointer, nothing to update": the advance answered `200`
    /// with the count NOT decremented, so a `remaining_executions: 1`
    /// continuation stayed bound to fire again. Now `(500, storage_error)`.
    /// The dispatch itself makes the body unreadable, so the first read
    /// succeeds and only the decrement's read fails.
    #[tokio::test]
    async fn an_unreadable_continuation_at_the_decrement_is_a_storage_error_not_a_completed_advance(
    ) {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let h = cold_handler(store.clone());
        let path = format!("/{}/system/continuation/once", test_peer_id());
        let author = Hash::compute("test", b"once-author");
        let cap = make_cap_entity_for_install(author, author, None);
        let cap_hash = cap.content_hash;
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("remaining_executions"),
                entity_ecf::integer(1),
            ),
        ]));
        let params = Entity::new(entity_types::TYPE_CONTINUATION, data).unwrap();
        let ctx = make_install_ctx(author, &path, params, [(cap_hash, cap)].into());
        assert_eq!(h.handle(&ctx).await.unwrap().status, STATUS_OK);
        let bound = h.location_index.get(&path).expect("installed");

        let s = store.clone();
        let mock: ExecuteFn = Arc::new(move |_uri, _op, _params, _opts| {
            s.make_unreadable(bound);
            Box::pin(async { Ok(ok_result()) })
        });
        let r = h
            .handle(&advance_ctx_with_bounds(author, &path, mock, None))
            .await
            .unwrap();
        assert_eq!(
            pair(&r),
            (500, Some("storage_error".into())),
            "the decrement's failed read was answered as a completed advance"
        );
    }

    /// ⛔ **G7-c (`-41-B` DRAFT 6, E2): an uncarried chain link is unreachable
    /// WHATEVER THE STORE HOLDS.** The installer's authority is at the ROOT,
    /// which is not carried. This row asserted the opposite rule (K-41): the
    /// root held → the walk read it → `200`, and held-but-unreadable → `500`.
    /// That store read is the probe G7 closes (`403 embedded_cap_unauthorized`
    /// against `404 chain_unreachable` told a writer whether this peer held a
    /// chain under a hash it named), so the row is re-taken, not ported: held
    /// and readable, held and unreadable, and not held all answer the same
    /// pair, and the store is never asked. **Control:** the root carried →
    /// `200`, so the `404`s are the carriage and not the chain.
    #[tokio::test]
    async fn an_uncarried_chain_link_at_install_is_unreachable_whatever_the_store_holds() {
        let a = Hash::compute("test", b"identity-A");
        let b = Hash::compute("test", b"identity-B");
        let c = Hash::compute("test", b"identity-C");
        let root = make_cap_entity_for_install(a, b, None);
        let child = make_cap_entity_for_install(b, c, Some(root.content_hash));
        let cap_hash = child.content_hash;
        let path = format!("/{}/system/continuation/suspended/c1", test_peer_id());

        for (label, held, unreadable) in [
            ("held and readable", true, false),
            ("held and unreadable", true, true),
            ("not held", false, false),
        ] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let h = cold_handler(store.clone());
            if held {
                h.content_store.put(root.clone()).unwrap();
            }
            if unreadable {
                store.make_unreadable(root.content_hash);
            }
            let params = make_install_params("app/handler", "process", cap_hash, None, None);
            let ctx = make_install_ctx(a, &path, params, [(cap_hash, child.clone())].into());
            let r = h.handle(&ctx).await.unwrap();
            assert_eq!(
                pair(&r),
                (404, Some("chain_unreachable".into())),
                "{label}: the verdict MUST NOT say whether this peer holds the root (G7-c)"
            );
        }

        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let h = cold_handler(store);
        let params = make_install_params("app/handler", "process", cap_hash, None, None);
        let ctx = make_install_ctx(
            a,
            &path,
            params,
            [(cap_hash, child.clone()), (root.content_hash, root.clone())].into(),
        );
        assert_eq!(
            h.handle(&ctx).await.unwrap().status,
            STATUS_OK,
            "CONTROL: the root carried, the installer is found at it"
        );
    }

    /// ⛔ `abandon` of a suspended continuation that cannot be read: `404
    /// not_found` with `get`, about something held. Now `(500, storage_error)`.
    #[tokio::test]
    async fn abandoning_an_unreadable_suspended_continuation_is_a_storage_error_not_not_found() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let h = cold_handler(store.clone());
        let path = format!("/{}/cont/suspended", test_peer_id());
        let suspended = Entity::new(
            "system/continuation/suspended",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let hash = h.content_store.put(suspended).unwrap();
        h.location_index.set(&path, hash);
        store.make_unreadable(hash);
        let mut ctx = make_install_ctx(
            Hash::zero(),
            &path,
            make_params(entity_ecf::Value::Null),
            HashMap::new(),
        );
        ctx.operation = "abandon".to_string();
        let r = h.handle(&ctx).await.unwrap();
        assert_eq!(pair(&r), (500, Some("storage_error".into())));
        assert_eq!(h.location_index.get(&path), Some(hash), "nothing removed");
    }

    /// ⛔ **An `abandon` whose unbind the pipeline refuses answers that
    /// refusal's pair, never `abandoned`** (step 4). Before: the synchronous
    /// `remove` on the peer's pipeline was refused in silence, the body was
    /// deleted from the store, and the answer said `abandoned: true` for a
    /// continuation still bound. A path whose first segment is not a peer id
    /// (§5.4) is refused by every pipeline write, so the suspended
    /// continuation is seeded under the pipeline, in the index it wraps.
    #[tokio::test]
    async fn an_abandon_whose_unbind_is_refused_answers_the_refusal() {
        let store = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let h = ContinuationHandler::new(store.clone(), pipeline, test_peer_id());
        let path = "/peerx/cont/suspended".to_string();
        let suspended = Entity::new(
            "system/continuation/suspended",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let hash = h.content_store.put(suspended).unwrap();
        inner.set(&path, hash);
        let mut ctx = make_install_ctx(
            Hash::zero(),
            &path,
            make_params(entity_ecf::Value::Null),
            HashMap::new(),
        );
        ctx.operation = "abandon".to_string();
        let r = h.handle(&ctx).await.unwrap();
        assert_eq!(
            pair(&r),
            (400, Some("invalid_path".into())),
            "a refused unbind was answered as abandoned"
        );
        assert_eq!(inner.get(&path), Some(hash), "it stays bound");
        assert!(store.has(&hash), "and its body stays");
    }

    /// ⛔ **A retention config bound and unreadable skips the sweep**, never
    /// the default window over it (step 4): the operator's knob includes `0`,
    /// keep forever, and the default over an unreadable `0` deleted what they
    /// kept. Control: with no config at all, the same expired marker IS
    /// collected — the sweep runs, and what it skips is the unreadable case.
    #[tokio::test]
    async fn an_unreadable_retention_config_skips_the_sweep() {
        let now = 100 * HOUR_MS;
        for unreadable in [false, true] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let h = cold_handler(store.clone());
            let path = bind_marker_at(&h, "lost", "capability_denied", now - 30 * HOUR_MS);
            if unreadable {
                set_retention_config(&h, marker_collect::RETAIN_MARKERS_FOREVER).await;
                let config = h
                    .location_index
                    .get(&format!(
                        "/{}/{}",
                        test_peer_id(),
                        marker_collect::MARKER_RETENTION_CONFIG_PATH
                    ))
                    .unwrap();
                store.make_unreadable(config);
            }
            h.collect_markers_at(now).await;
            assert_eq!(
                h.location_index.get(&path).is_some(),
                unreadable,
                "unreadable config: {unreadable} (control: no config collects)"
            );
        }
    }
}

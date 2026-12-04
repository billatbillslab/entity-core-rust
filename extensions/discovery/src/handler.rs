//! The `system/discovery` handler (§3, §8.1) — `:scan`, `:announce`,
//! `:announce-stop`.
//!
//! The handler is backend-agnostic: it owns the candidate-entity lifecycle and
//! the §3 surface, delegating the medium to pluggable [`DiscoveryBackend`]s. On
//! `:scan` it drives the backend's snapshot browse, writes each observation as
//! a `system/discovery/candidate/{backend}/{candidate_id}` entity into the tree
//! (§3.0), applies the §3.1 per-scan count ceiling (surfacing overflow, never
//! silent), and returns the [`ScanResult`] snapshot. `:announce` /
//! `:announce-stop` drive the backend's advertise lifecycle.
//!
//! Capability gating (§4 `discovery-scan` / `discovery-announce`) is enforced at
//! the dispatch layer against the envelope capability, exactly as for every
//! other handler — the handler body carries no cap checks (matches REGISTRY).
//!
//! Not yet wired here: the continuous watchable-session reap loop (§3.0.1) and
//! the §2.2 successor-candidate / decision admission path. The snapshot `:scan`
//! with its tree-write is the meaningful same-network MVP; the streaming half
//! layers on the same backend seam (`BackendEvent::Departed`).

use std::collections::HashMap;
use std::sync::Arc;

use entity_ecf::Value;
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_NOT_SUPPORTED,
};
use entity_store::{ContentStore, EmitContext, LocationIndex, WritePipeline};

use crate::backend::{AnnounceParams, DiscoveryBackend, Observation};
use crate::data::{CandidateData, ScanResult};
use crate::result::{error, status_result};
use crate::DiscoveryError;
use crate::{candidate_path, DEFAULT_SCAN_CEILING};

pub struct DiscoveryHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler binds through ([`Self::with_pipeline`]).
    /// `None` only for a handler built with [`Self::new`] alone, which writes
    /// through the synchronous write until step 5 deletes it.
    pipeline: Option<Arc<dyn WritePipeline>>,
    peer_id: String,
    qualified_pattern: String,
    backends: HashMap<String, Arc<dyn DiscoveryBackend>>,
    scan_ceiling: usize,
    /// §3.0.1's session-local index: backend → observation key → what is
    /// bound for it. `last_seen` lives here, never in the immutable entity.
    /// An async mutex: a scan holds it across the candidate writes it awaits.
    live: tokio::sync::Mutex<HashMap<String, HashMap<String, LiveCandidate>>>,
    grace_window_ms: i64,
}

/// §3.0.1 rule 2's default `grace_window`, `2 × 120 s` (RFC 6762 §10.5's
/// reap discipline at mDNS's common 120-second record TTL; go's
/// `DefaultGraceWindow`). Our backends report no per-record TTL.
pub const DEFAULT_GRACE_WINDOW_MS: i64 = 2 * 120_000;

/// One entry of the session-local index.
struct LiveCandidate {
    path: String,
    hash: entity_hash::Hash,
    /// The bound candidate with `observed_at` zeroed: what a re-observation
    /// is compared against.
    observed: CandidateData,
    last_seen: i64,
}

/// ⛔ **The `{candidate_id}` of a KEYED observation names the observed
/// service, not the entity** (class 5, go 11-06-b §3 row 5; DISCOVERY §3.0,
/// §3.0.1): SHA-256 over a domain-separated `(backend, key)`, lowercase hex,
/// format byte included — go's `CandidateKeyStoragePath`, so both seats bind
/// one service at one path. Keyed by content hash, which includes
/// `observed_at`, every re-observation bound a NEW path and the watchable
/// prefix grew without bound, reachable by any LAN neighbour.
pub fn candidate_key_id(backend: &str, key: &str) -> String {
    entity_hash::Hash::sha256_over_bytes(
        format!("system/discovery/candidate-key\0{backend}\0{key}").as_bytes(),
    )
    .to_hex()
}

impl DiscoveryHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
        backends: Vec<Arc<dyn DiscoveryBackend>>,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/discovery", local_peer_id);
        let backends = backends
            .into_iter()
            .map(|b| (b.name().to_string(), b))
            .collect();
        Self {
            content_store,
            location_index,
            pipeline: None,
            peer_id: local_peer_id,
            qualified_pattern,
            backends,
            scan_ceiling: DEFAULT_SCAN_CEILING,
            live: tokio::sync::Mutex::new(HashMap::new()),
            grace_window_ms: DEFAULT_GRACE_WINDOW_MS,
        }
    }

    /// Override §3.0.1 rule 2's `grace_window` (operator-configurable).
    pub fn with_grace_window_ms(mut self, grace_window_ms: i64) -> Self {
        self.grace_window_ms = grace_window_ms;
        self
    }

    /// ⭐ Write through the awaited write pipeline (PLAN-2026-11-18-a step 4):
    /// a candidate whose binding does not land answers the refusal's own pair,
    /// never a scan result naming it. The pipeline is also the index this
    /// handler reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.location_index = pipeline.clone();
        self.pipeline = Some(pipeline);
        self
    }

    /// Bind `path` → `hash`: `Err(refusal)` when the write did not land. A
    /// halt (committed, a consumer stopped the chain) answers as before.
    async fn bind(&self, path: &str, hash: entity_hash::Hash) -> Result<(), HandlerResult> {
        match &self.pipeline {
            Some(pipeline) => {
                let cascade = pipeline.set_async(path, hash, EmitContext::default()).await;
                match entity_handler::write_refusal_result(&cascade, "discovery: the candidate") {
                    Some(refused) => Err(refused),
                    None => Ok(()),
                }
            }
            None => {
                self.bind_unwired(path, hash);
                Ok(())
            }
        }
    }

    // step 5 deletes: a handler built without `with_pipeline` binds through
    // the synchronous write, which reports nothing.
    #[allow(clippy::disallowed_methods)]
    fn bind_unwired(&self, path: &str, hash: entity_hash::Hash) {
        self.location_index.set(path, hash);
    }

    /// Unbind `path` if it still binds `hash`. `false` when that could not be
    /// established or the removal was refused: the caller keeps what it would
    /// have dropped, so a later pass retries.
    async fn unbind_if_still(&self, path: &str, hash: entity_hash::Hash) -> bool {
        // ⛔ An index that cannot be read is not "no longer bound here".
        match self.location_index.lookup(path).await {
            Ok(Some(bound)) if bound == hash => {}
            Ok(_) => return true,
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "discovery: reap could not read the binding; kept for the next pass");
                return false;
            }
        }
        match &self.pipeline {
            Some(pipeline) => {
                let (_, cascade) = pipeline.remove_async(path, EmitContext::default()).await;
                if !cascade.binding_committed {
                    tracing::warn!(path = %path, "discovery: reap's unbind was refused; kept for the next pass");
                }
                cascade.binding_committed
            }
            None => {
                self.unbind_unwired(path);
                true
            }
        }
    }

    // step 5 deletes: as `bind_unwired`, for the reap.
    #[allow(clippy::disallowed_methods)]
    fn unbind_unwired(&self, path: &str) {
        self.location_index.remove(path);
    }

    /// §3.0.1 rule 2: reap every keyed candidate of `backend` not seen for
    /// longer than `grace_window` — its binding, if it still names what this
    /// index bound there. Historical entities stay in the store (§7). A
    /// candidate whose unbind could not be done stays in the session index,
    /// so the next scan reaps it rather than leaving it bound forever.
    async fn reap_aged(&self, backend: &str, now: i64) {
        let mut live = self.live.lock().await;
        let Some(by_key) = live.get_mut(backend) else {
            return;
        };
        let aged: Vec<String> = by_key
            .iter()
            .filter(|(_, c)| now - c.last_seen > self.grace_window_ms)
            .map(|(k, _)| k.clone())
            .collect();
        for key in aged {
            let (path, hash) = {
                let c = &by_key[&key];
                (c.path.clone(), c.hash)
            };
            if self.unbind_if_still(&path, hash).await {
                by_key.remove(&key);
            }
        }
    }

    /// Override the §3.1 per-scan candidate-count ceiling (default
    /// [`DEFAULT_SCAN_CEILING`]).
    pub fn with_scan_ceiling(mut self, ceiling: usize) -> Self {
        self.scan_ceiling = ceiling;
        self
    }

    async fn handle_scan(&self, ctx: &HandlerContext) -> HandlerResult {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e),
        };
        let backend_name = match field_text(&map, "backend") {
            Some(b) => b,
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "backend required"),
        };
        let Some(backend) = self.backends.get(&backend_name) else {
            // §3.4: e.g. mDNS on wasm32, or any backend not built/registered.
            return error(
                STATUS_BAD_REQUEST,
                "unknown_backend",
                &format!("no discovery backend '{}' on this peer", backend_name),
            );
        };
        let filter = field_value(&map, "filter");

        let observations = match backend.scan(filter).await {
            Ok(o) => o,
            Err(e) => {
                return error(
                    entity_handler::STATUS_UNAVAILABLE,
                    "backend_error",
                    &e.to_string(),
                )
            }
        };

        // §3.1 ceiling: truncate to the bound, dropping the overflow from this
        // snapshot, and surface `truncated` + the overflow code — NEVER silent.
        let over = observations.len() > self.scan_ceiling;
        let kept = if over {
            &observations[..self.scan_ceiling]
        } else {
            &observations[..]
        };
        if over {
            tracing::warn!(
                backend = %backend_name,
                ceiling = self.scan_ceiling,
                observed = observations.len(),
                "discovery: scan over per-call ceiling; dropping overflow"
            );
        }

        // Write each kept observation as an immutable candidate entity (§2.1)
        // and a live tree pointer at the §3.0 watchable path.
        let now = now_ms();
        // §3.0.1 rule 3: a re-scan refreshes what it still observes; what it
        // does not ages out under rule 2.
        self.reap_aged(&backend_name, now).await;
        let mut hashes = Vec::with_capacity(kept.len());
        for obs in kept {
            match self.write_candidate(&backend_name, obs, now).await {
                Ok(Some(h)) => hashes.push(h),
                // §3.1: at the session ceiling, a NEW candidate is not written.
                Ok(None) => {}
                Err(refused) => return refused,
            }
        }

        let result = if over {
            ScanResult::overflow(hashes)
        } else {
            ScanResult::ok(hashes)
        };
        status_result(result.to_fields())
    }

    /// Store `candidate` and bind it at `path`.
    async fn write_candidate_at(
        &self,
        candidate: &CandidateData,
        path: &str,
    ) -> Result<entity_hash::Hash, HandlerResult> {
        let failed = |e: String| {
            error(
                entity_handler::STATUS_INTERNAL_ERROR,
                "candidate_write_failed",
                &e,
            )
        };
        let entity = candidate.to_entity().map_err(|e| failed(e.to_string()))?;
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| failed(e.to_string()))?;
        self.bind(path, hash).await?;
        Ok(hash)
    }

    /// Build, store, and tree-link one candidate (§3.0, §3.0.1).
    ///
    /// - **Unkeyed** (`key` empty — a one-shot backend, §3.0.1 rule 4): keyed
    ///   by content hash, kept until explicit unbind or operator GC.
    /// - **Keyed, same service, nothing but `observed_at` changed**: `last_seen`
    ///   refreshed, no write (rule 3).
    /// - **Keyed, same service, anything else changed**: a new entity REPLACES
    ///   the binding at the same path.
    /// - **Keyed, new service**: bound — unless the session holds
    ///   `scan_ceiling` candidates for this backend already (§3.1's
    ///   per-session ceiling), when it is NOT written → `Ok(None)`.
    async fn write_candidate(
        &self,
        backend: &str,
        obs: &Observation,
        observed_at: i64,
    ) -> Result<Option<entity_hash::Hash>, HandlerResult> {
        let candidate = CandidateData {
            peer_id: obs.peer_id.clone(),
            backend: backend.to_string(),
            observed_at,
            endpoint_hint: obs.endpoint_hint.clone(),
            // v1 mDNS makes no signed identity claim — TOFU (§2.2.1 null).
            identity_hint: None,
            // Snapshot candidates are fresh observations, not successors (§2.2).
            supersedes: None,
        };
        let failed = |e: String| {
            error(
                entity_handler::STATUS_INTERNAL_ERROR,
                "candidate_write_failed",
                &e,
            )
        };
        if obs.key.is_empty() {
            let entity = candidate.to_entity().map_err(|e| failed(e.to_string()))?;
            let path = candidate_path(&self.peer_id, backend, &entity.content_hash.to_hex());
            return self.write_candidate_at(&candidate, &path).await.map(Some);
        }
        let observed = CandidateData {
            observed_at: 0,
            ..candidate.clone()
        };
        let mut live = self.live.lock().await;
        let by_key = live.entry(backend.to_string()).or_default();
        if let Some(cur) = by_key.get_mut(&obs.key) {
            cur.last_seen = observed_at;
            if cur.observed == observed {
                return Ok(Some(cur.hash));
            }
            cur.hash = self.write_candidate_at(&candidate, &cur.path).await?;
            cur.observed = observed;
            return Ok(Some(cur.hash));
        }
        if by_key.len() >= self.scan_ceiling {
            tracing::warn!(
                backend = %backend,
                ceiling = self.scan_ceiling,
                "discovery: watchable session at its ceiling; a new candidate is not written (§3.1)"
            );
            return Ok(None);
        }
        let path = candidate_path(&self.peer_id, backend, &candidate_key_id(backend, &obs.key));
        let hash = self.write_candidate_at(&candidate, &path).await?;
        by_key.insert(
            obs.key.clone(),
            LiveCandidate {
                path,
                hash,
                observed,
                last_seen: observed_at,
            },
        );
        Ok(Some(hash))
    }

    async fn handle_announce(&self, ctx: &HandlerContext) -> HandlerResult {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e),
        };
        let backend_name = match field_text(&map, "backend") {
            Some(b) => b,
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "backend required"),
        };
        let profile_ref = match field_text(&map, "profile_ref") {
            Some(p) => p,
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "profile_ref required"),
        };
        let Some(backend) = self.backends.get(&backend_name) else {
            return error(
                STATUS_BAD_REQUEST,
                "unknown_backend",
                &format!("no discovery backend '{}' on this peer", backend_name),
            );
        };

        // The announcing peer advertises ITS OWN peer-id as the §3.2
        // peer_id_hint. port/proto/display_name are caller-supplied hints
        // describing the transport the profile_ref names.
        let params = AnnounceParams {
            profile_ref: profile_ref.clone(),
            peer_id: Some(self.peer_id.clone()),
            proto: field_text(&map, "proto"),
            display_name: field_text(&map, "display_name"),
            port: field_u64(&map, "port").unwrap_or(0) as u16,
        };
        match backend.announce(&params).await {
            Ok(()) => status_result(vec![
                (entity_ecf::text("announced"), Value::Bool(true)),
                (
                    entity_ecf::text("profile_ref"),
                    entity_ecf::text(&profile_ref),
                ),
            ]),
            // §3.3 (Ruling-5 erratum) — an unresolvable `profile_ref` is a
            // caller error, the same class as the unknown `backend` answered
            // 400 a few lines above, and NOT a backend failure. A 5xx here
            // tells the caller to retry something that can never succeed.
            Err(DiscoveryError::UnknownProfileRef(detail)) => {
                error(STATUS_BAD_REQUEST, "unknown_profile_ref", &detail)
            }
            Err(e) => error(
                entity_handler::STATUS_UNAVAILABLE,
                "backend_error",
                &e.to_string(),
            ),
        }
    }

    async fn handle_announce_stop(&self, ctx: &HandlerContext) -> HandlerResult {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e),
        };
        let backend_name = match field_text(&map, "backend") {
            Some(b) => b,
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "backend required"),
        };
        let profile_ref = match field_text(&map, "profile_ref") {
            Some(p) => p,
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "profile_ref required"),
        };
        let Some(backend) = self.backends.get(&backend_name) else {
            return error(
                STATUS_BAD_REQUEST,
                "unknown_backend",
                &format!("no discovery backend '{}' on this peer", backend_name),
            );
        };
        match backend.announce_stop(&profile_ref).await {
            Ok(()) => status_result(vec![(entity_ecf::text("stopped"), Value::Bool(true))]),
            // §3.3 binds BOTH ops, and `:announce` a few lines above already
            // maps this sentinel. Missing it here is how a stop stays green by
            // being idempotent while never classifying — the two-case shape.
            Err(DiscoveryError::UnknownProfileRef(detail)) => {
                error(STATUS_BAD_REQUEST, "unknown_profile_ref", &detail)
            }
            Err(e) => error(
                entity_handler::STATUS_UNAVAILABLE,
                "backend_error",
                &e.to_string(),
            ),
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Handler for DiscoveryHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "scan" => Ok(self.handle_scan(ctx).await),
            "announce" => Ok(self.handle_announce(ctx).await),
            "announce-stop" => Ok(self.handle_announce_stop(ctx).await),
            other => Ok(error(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown discovery op: {}", other),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "discovery"
    }

    fn operations(&self) -> &[&str] {
        &["scan", "announce", "announce-stop"]
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn now_ms() -> i64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn decode_map(data: &[u8]) -> Result<Vec<(Value, Value)>, String> {
    let v: Value = ciborium::from_reader(data).map_err(|e| e.to_string())?;
    v.into_map()
        .map_err(|_| "expected CBOR map params".to_string())
}

fn field_text(map: &[(Value, Value)], key: &str) -> Option<String> {
    map.iter().find_map(|(k, v)| {
        if k.as_text() == Some(key) {
            v.as_text().map(|s| s.to_string())
        } else {
            None
        }
    })
}

fn field_u64(map: &[(Value, Value)], key: &str) -> Option<u64> {
    map.iter().find_map(|(k, v)| {
        if k.as_text() == Some(key) {
            v.as_integer().and_then(|i| u64::try_from(i).ok())
        } else {
            None
        }
    })
}

fn field_value(map: &[(Value, Value)], key: &str) -> Option<Value> {
    map.iter().find_map(|(k, v)| {
        if k.as_text() == Some(key) && !matches!(v, Value::Null) {
            Some(v.clone())
        } else {
            None
        }
    })
}

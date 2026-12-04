//! History engine — records transitions on tree mutations.
//!
//! Subscribes to TreeChangeEvent via broadcast channel and creates
//! transition entities for paths with history configuration enabled.

use std::sync::{Arc, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    ChangeType, ClockState, ContentStore, ExecutionContext, LocationIndex, PipelineFuture,
    SyncTreeHook, TreeChangeEvent,
};

// ---------------------------------------------------------------------------
// HistoryEngine
// ---------------------------------------------------------------------------

pub struct HistoryEngine {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    local_peer_id_str: String,
    /// Content hash of the peer's identity entity — used as author fallback
    /// for engine-initiated writes (when EmitContext has no author).
    local_identity_hash: Hash,
    /// Pre-computed self-guard prefix to avoid format! allocation per event.
    history_path_prefix: String,
    /// Pre-computed config-path prefix `/{peer_id}/system/history/config/`.
    config_path_prefix: String,
    /// Cached configs. Populated lazily from a sentinel `None` and refreshed
    /// whenever an event under `config_path_prefix` arrives. The hot path
    /// reads this cache instead of scanning + decoding the location index per
    /// put.
    cached_configs: RwLock<Option<Vec<HistoryConfig>>>,
}

impl HistoryEngine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
        local_identity_hash: Hash,
    ) -> Self {
        let history_path_prefix = format!("/{}/system/history/head", &local_peer_id);
        let config_path_prefix = format!("/{}/system/history/config/", &local_peer_id);
        Self {
            content_store,
            location_index,
            local_peer_id_str: local_peer_id,
            local_identity_hash,
            history_path_prefix,
            config_path_prefix,
            cached_configs: RwLock::new(None),
        }
    }

    /// Load+decode every history config from the location index.
    // step 5 deletes: the synchronous read, for the synchronous write road
    // (`on_tree_change`, the legacy `process_event`). ⚠ An unreadable config
    // is skipped on that road, and skipping can change which config wins;
    // the awaited form ([`Self::loaded_configs`]) halts instead.
    #[allow(clippy::disallowed_methods)]
    fn load_all_configs(&self) -> Vec<HistoryConfig> {
        let entries = self.location_index.list(&self.config_path_prefix);
        entries
            .into_iter()
            .filter_map(|e| {
                let entity = self.content_store.get(&e.hash)?;
                decode_history_config(&entity, config_name_of(&e.path))
            })
            .collect()
    }

    /// Read-through cache: populate on first call, return cloned slice
    /// (small list — O(configured patterns), not O(tree size)).
    fn cached_configs(&self) -> Vec<HistoryConfig> {
        if let Some(ref cached) = *self.cached_configs.read().unwrap() {
            return cached.clone();
        }
        let loaded = self.load_all_configs();
        *self.cached_configs.write().unwrap() = Some(loaded.clone());
        loaded
    }

    /// [`Self::cached_configs`] through the reads that wait and fail: `Err`
    /// when the config listing or a config body could not be read — never a
    /// config set missing one, which could select a less specific config or
    /// none. A config bound and not held, or not decoding, is skipped, as
    /// before.
    async fn loaded_configs(&self) -> Result<Vec<HistoryConfig>, entity_store::StoreError> {
        if let Some(ref cached) = *self.cached_configs.read().unwrap() {
            return Ok(cached.clone());
        }
        let entries =
            entity_store::scan_all(self.location_index.as_ref(), &self.config_path_prefix).await?;
        let mut loaded = Vec::with_capacity(entries.len());
        for e in entries {
            if let Some(entity) = self.content_store.load(&e.hash).await? {
                if let Some(config) = decode_history_config(&entity, config_name_of(&e.path)) {
                    loaded.push(config);
                }
            }
        }
        *self.cached_configs.write().unwrap() = Some(loaded.clone());
        Ok(loaded)
    }

    fn invalidate_cache(&self) {
        *self.cached_configs.write().unwrap() = None;
    }

    /// Start the engine: spawn a background task that processes tree change events.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start(
        self: &Arc<Self>,
        mut events_rx: tokio::sync::broadcast::Receiver<TreeChangeEvent>,
    ) {
        let engine = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match events_rx.recv().await {
                    Ok(event) => engine.process_event(&event).await,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "history engine lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        tracing::debug!("history engine: broadcast closed");
                        break;
                    }
                }
            }
        });
    }

    #[cfg(target_arch = "wasm32")]
    pub fn start(
        self: &Arc<Self>,
        mut events_rx: tokio::sync::broadcast::Receiver<TreeChangeEvent>,
    ) {
        let engine = Arc::clone(self);
        wasm_bindgen_futures::spawn_local(async move {
            loop {
                match events_rx.recv().await {
                    Ok(event) => engine.process_event(&event).await,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "history engine lagged");
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        tracing::debug!("history engine: broadcast closed");
                        break;
                    }
                }
            }
        });
    }
}

// ---------------------------------------------------------------------------
// SyncTreeHook — synchronous emit consumer (SYSTEM-COMPOSITION §2.2, position 4)
// ---------------------------------------------------------------------------

impl SyncTreeHook for HistoryEngine {
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        ctx: &mut ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        if !self.records_on(event) {
            return Ok(());
        }
        self.process_event_with_context(event, ctx);
        Ok(())
    }

    /// ⛔ **A config or a head pointer this peer could not READ halts the
    /// recorder `500 storage_error`** — never a transition recorded under the
    /// wrong config, or none, or one whose `previous` is cut off (a chain
    /// broken at its head, the history after it unreachable from the one
    /// before). A transition that could not be kept, or a head the pipeline
    /// refused to bind, halts too: the chain did not grow. The binding that
    /// fired it stays.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            if !self.records_on(event) {
                return Ok(());
            }
            let configs = self
                .loaded_configs()
                .await
                .map_err(|e| storage_halt(&e, "the history configs could not be read"))?;
            let Some((event_name, head_pointer_path)) = self.recordable(event, &configs) else {
                return Ok(());
            };
            let previous = self
                .location_index
                .lookup(&head_pointer_path)
                .await
                .map_err(|e| {
                    storage_halt(
                        &e,
                        &format!("the head at {head_pointer_path} could not be read"),
                    )
                })?;
            let transition = self.transition(event, event_name, Some(ctx), previous);
            let transition_hash = self.content_store.put(transition).map_err(|e| {
                storage_halt(
                    &e,
                    &format!("the transition of {} could not be stored", event.path),
                )
            })?;
            let cascade = self
                .location_index
                .set_async(&head_pointer_path, transition_hash, ctx.clone())
                .await;
            entity_handler::refused_as_store_error(&cascade, &head_pointer_path)
                .map_err(|e| storage_halt(&e, "the history head did not bind"))?;
            tracing::trace!(
                path = %event.path,
                event = event_name,
                transition_hash = %transition_hash,
                "history: recorded transition"
            );
            Ok(())
        })
    }

    fn name(&self) -> &str {
        RECORDER
    }

    fn handler_pattern(&self) -> &str {
        "system/history"
    }
}

/// The recorder's consumer name (§4.4), on every halt it reports.
const RECORDER: &str = "history/transition-recorder";

/// A store failure inside the recorder: an ERRORED halt, so the write that
/// fired it answers `207` naming this consumer, never `Ok`.
fn storage_halt(e: &entity_store::StoreError, what: &str) -> entity_store::CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    entity_store::CascadeHalt {
        consumer_name: RECORDER.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: format!("{what}: {e}"),
        is_error: true,
    }
}

impl HistoryEngine {
    /// The hook's own guards: a write to a history head records nothing; a
    /// config write invalidates the cache and is still recorded.
    fn records_on(&self, event: &TreeChangeEvent) -> bool {
        if event.path.starts_with(&self.history_path_prefix) {
            return false;
        }
        if event.path.starts_with(&self.config_path_prefix) {
            self.invalidate_cache();
        }
        true
    }

    /// Process a tree change event with cascade context preserved.
    /// The ctx carries inherited cascade fields (chain_id, author, etc.)
    /// and per-write fields set by the dispatcher to history's values.
    fn process_event_with_context(&self, event: &TreeChangeEvent, ctx: &ExecutionContext) {
        self.process_event_inner(event, Some(ctx));
    }

    /// Process a single tree change event (legacy path without cascade
    /// context): the awaited recorder, with a fresh context. ⛔ A config or a
    /// head this peer could not read halts the recorder (logged; this road
    /// has no caller to answer), never a transition under the wrong config or
    /// a chain cut off at its head.
    pub async fn process_event(&self, event: &TreeChangeEvent) {
        if let Err(halt) = self
            .on_tree_change_async(event, &mut ExecutionContext::default())
            .await
        {
            tracing::warn!(
                path = %event.path,
                code = %halt.wire_code,
                "history: the recorder halted: {}",
                halt.error_message
            );
        }
    }

    /// ⛔ **ONE recorder decision, both roads** — whether `event` is recorded
    /// and where its head is, from the configs. `None` when it is not.
    fn recordable(
        &self,
        event: &TreeChangeEvent,
        configs: &[HistoryConfig],
    ) -> Option<(&'static str, String)> {
        // §3.2 — recursion prevention: skip local system/history/ paths
        if is_local_history_path(&event.path, &self.local_peer_id_str) {
            return None;
        }
        // Fast path: nothing to do if no history configs are registered.
        if configs.is_empty() {
            return None;
        }
        // Find matching history config (most-specific pattern wins).
        let config = select_matching_config(configs, &event.path, &self.local_peer_id_str)?;
        if !config.enabled {
            return None;
        }
        // Map change type to event string
        let event_name = match event.change_type {
            ChangeType::Created => "created",
            ChangeType::Modified => "updated",
            ChangeType::Deleted => "deleted",
        };
        // Check if this event type is in the configured events list
        if !config.events.iter().any(|e| e == event_name) {
            return None;
        }
        Some((
            event_name,
            format!(
                "/{}/system/history/head{}",
                self.local_peer_id_str, event.path
            ),
        ))
    }

    /// ⛔ **ONE transition, both roads**: the entity recorded for `event`,
    /// linked to `previous` (the head before it).
    fn transition(
        &self,
        event: &TreeChangeEvent,
        event_name: &str,
        cascade_ctx: Option<&ExecutionContext>,
        previous: Option<Hash>,
    ) -> Entity {
        // Immutable cascade fields come from the event snapshot (set before hooks).
        // Extension-contributed fields (clock) come from cascade_ctx (the live
        // mutable context updated by earlier hooks — clock at position 2).
        let ectx = event.context.as_ref();
        let cap = ectx.and_then(|c| c.capability);
        let caller_cap = ectx.and_then(|c| c.caller_capability);
        let caller_capability = match (cap, caller_cap) {
            (Some(c), Some(cc)) if c != cc => Some(cc),
            _ => None,
        };
        build_transition_entity(&TransitionFields {
            path: &event.path,
            event: event_name,
            hash: event.new_hash,
            previous_hash: event.previous_hash,
            author: ectx
                .and_then(|c| c.author)
                .or(Some(self.local_identity_hash)),
            capability: cap,
            caller_capability,
            handler: ectx.and_then(|c| c.handler_pattern.as_deref()),
            operation: ectx.and_then(|c| c.operation.as_deref()),
            chain_id: ectx.and_then(|c| c.chain_id.as_deref()),
            parent_chain_id: ectx.and_then(|c| c.parent_chain_id.as_deref()),
            clock: cascade_ctx.and_then(|c| c.clock.as_ref()),
            previous,
        })
    }

    // step 5 deletes: the synchronous recorder, for the synchronous write
    // road. ⚠ A head that fails to read starts a new chain there (`previous`
    // absent); the awaited form halts.
    #[allow(clippy::disallowed_methods)]
    fn process_event_inner(&self, event: &TreeChangeEvent, cascade_ctx: Option<&ExecutionContext>) {
        let configs = self.cached_configs();
        let Some((event_name, head_pointer_path)) = self.recordable(event, &configs) else {
            return;
        };
        let previous_transition_hash = self.location_index.get(&head_pointer_path);
        let transition = self.transition(event, event_name, cascade_ctx, previous_transition_hash);

        match self.content_store.put(transition) {
            Ok(transition_hash) => {
                // Update head pointer with cascade context preserved
                if let Some(ctx) = cascade_ctx {
                    let _cascade = self.location_index.set_with_context(
                        &head_pointer_path,
                        transition_hash,
                        ctx.clone(),
                    );
                } else {
                    self.location_index.set(&head_pointer_path, transition_hash);
                }
                tracing::trace!(
                    path = %event.path,
                    event = event_name,
                    transition_hash = %transition_hash,
                    "history: recorded transition"
                );
            }
            Err(e) => {
                tracing::warn!(
                    path = %event.path,
                    error = %e,
                    "history: failed to store transition"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Transition entity builder
// ---------------------------------------------------------------------------

struct TransitionFields<'a> {
    path: &'a str,
    event: &'a str,
    hash: Option<Hash>,
    previous_hash: Option<Hash>,
    author: Option<Hash>,
    capability: Option<Hash>,
    /// Included only when it differs from capability (W6).
    caller_capability: Option<Hash>,
    handler: Option<&'a str>,
    operation: Option<&'a str>,
    chain_id: Option<&'a str>,
    parent_chain_id: Option<&'a str>,
    clock: Option<&'a ClockState>,
    previous: Option<Hash>,
}

fn build_transition_entity(f: &TransitionFields<'_>) -> Entity {
    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut fields = vec![
        (entity_ecf::text("path"), entity_ecf::text(f.path)),
        (entity_ecf::text("event"), entity_ecf::text(f.event)),
    ];

    if let Some(h) = f.hash {
        fields.push((
            entity_ecf::text("hash"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    if let Some(h) = f.previous_hash {
        fields.push((
            entity_ecf::text("previous_hash"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }

    let author_bytes = f.author.unwrap_or(Hash::zero()).to_bytes().to_vec();
    fields.push((
        entity_ecf::text("author"),
        entity_ecf::Value::Bytes(author_bytes),
    ));

    let cap_bytes = f.capability.unwrap_or(Hash::zero()).to_bytes().to_vec();
    fields.push((
        entity_ecf::text("capability"),
        entity_ecf::Value::Bytes(cap_bytes),
    ));

    // W6: caller_capability — only when it differs from capability
    if let Some(cc) = f.caller_capability {
        fields.push((
            entity_ecf::text("caller_capability"),
            entity_ecf::Value::Bytes(cc.to_bytes().to_vec()),
        ));
    }

    fields.push((
        entity_ecf::text("handler"),
        entity_ecf::text(f.handler.unwrap_or("")),
    ));

    fields.push((
        entity_ecf::text("operation"),
        entity_ecf::text(f.operation.unwrap_or("")),
    ));

    fields.push((
        entity_ecf::text("timestamp"),
        entity_ecf::integer(now_ms as i64),
    ));

    if let Some(cid) = f.chain_id {
        fields.push((entity_ecf::text("chain_id"), entity_ecf::text(cid)));
    }

    if let Some(pcid) = f.parent_chain_id {
        fields.push((entity_ecf::text("parent_chain_id"), entity_ecf::text(pcid)));
    }

    // F7: structured clock state (system/clock/state)
    if let Some(clock) = &f.clock {
        let mut clock_fields = vec![(entity_ecf::text("mode"), entity_ecf::text(&clock.mode))];
        if let Some(ts) = clock.timestamp {
            clock_fields.push((
                entity_ecf::text("timestamp"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("ms"),
                    entity_ecf::integer(ts as i64),
                )]),
            ));
        }
        if let Some(ref logical) = clock.logical {
            clock_fields.push((
                entity_ecf::text("logical"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("counter"),
                    entity_ecf::integer(logical.counter as i64),
                )]),
            ));
        }
        if let Some(ref vector) = clock.vector {
            let entries: Vec<_> = vector
                .iter()
                .map(|(k, v)| (entity_ecf::text(k), entity_ecf::integer(*v as i64)))
                .collect();
            clock_fields.push((
                entity_ecf::text("vector"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("entries"),
                    entity_ecf::Value::Map(entries),
                )]),
            ));
        }
        if let Some(ref hlc) = clock.hlc {
            clock_fields.push((
                entity_ecf::text("hlc"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("logical"),
                        entity_ecf::integer(hlc.logical as i64),
                    ),
                    (
                        entity_ecf::text("peer"),
                        entity_ecf::Value::Bytes(hlc.peer.to_bytes().to_vec()),
                    ),
                    (
                        entity_ecf::text("physical"),
                        entity_ecf::integer(hlc.physical as i64),
                    ),
                ]),
            ));
        }
        fields.push((
            entity_ecf::text("clock"),
            entity_ecf::Value::Map(clock_fields),
        ));
    }

    if let Some(prev) = f.previous {
        fields.push((
            entity_ecf::text("previous"),
            entity_ecf::Value::Bytes(prev.to_bytes().to_vec()),
        ));
    }

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_HISTORY_TRANSITION, data)
        .expect("transition entity creation should not fail")
}

// ---------------------------------------------------------------------------
// History configuration helpers
// ---------------------------------------------------------------------------

/// Parsed history configuration.
#[derive(Debug, Clone)]
pub struct HistoryConfig {
    /// The `{config_name}` segment of `system/history/config/{config_name}`
    /// — the §6.2 key-4 tiebreak, see [`more_specific`].
    pub name: String,
    pub pattern: String,
    pub enabled: bool,
    pub events: Vec<String>,
    pub max_depth: Option<u64>,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            pattern: String::new(),
            enabled: false,
            events: vec![
                "created".to_string(),
                "updated".to_string(),
                "deleted".to_string(),
            ],
            max_depth: None,
        }
    }
}

/// Check if a path is in the local peer's system/history/ namespace (§3.2).
pub fn is_local_history_path(path: &str, local_peer_id: &str) -> bool {
    let prefix = format!("/{}/", local_peer_id);
    if !path.starts_with(&prefix) {
        return false;
    }
    let suffix = &path[prefix.len()..];
    // Only skip head pointer paths (where the engine writes transitions).
    // Config paths (system/history/config/*) SHOULD be recorded — they're
    // operationally significant and written by handlers, not the engine.
    suffix.starts_with("system/history/head")
}

/// Canonicalize a history config pattern (spec §2.2).
///
/// Different from core `canonicalize`: peer-wildcard patterns like `*/project/*`
/// pass through unchanged.
pub fn canonicalize_pattern(pattern: &str, local_peer_id: &str) -> String {
    if pattern.starts_with('/') {
        return pattern.to_string(); // already absolute
    }
    // Check first segment — if it's `*`, it's a peer wildcard
    if let Some(first) = pattern.split('/').next() {
        if first == "*" {
            return pattern.to_string(); // peer wildcard — pass through
        }
    }
    // Short-form → prepend local peer namespace
    format!("/{}/{}", local_peer_id, pattern)
}

/// Compute pattern specificity for history config matching (§6.2, `[MUST,
/// v1.7]`).
///
/// **A scalar cannot carry a two-key order, and this used to be a scalar.**
/// §2.2 states the order as *"(1) number of literal (non-wildcard) segments,
/// then (2) total segment depth"*; the prior implementation collapsed both
/// into `2 points per literal segment, 1 per wildcard`. That scalar
/// manufactures ties §2.2 does not have — the spec's own worked pair
/// `a/b/c/d` (4 literal, depth 4) and `a/*/c/*/e` (3 literal, depth 5) both
/// score 8 — and `select_matching_config` then resolved them by whatever
/// `location_index.list` happened to yield first. Two peers with identical
/// configs and identical content could record different history with nothing
/// failing anywhere.
///
/// Returned as an ordered tuple, most significant first:
///
/// | Key | Value |
/// |---|---|
/// | 1 | count of **literal** (non-`*`) segments — higher wins |
/// | 2 | **total** segment depth — higher wins |
/// | 3 | lexicographic byte order on the canonicalized pattern — **lower** wins |
///
/// Key 3 is what makes the order **total**: keys 1–2 are not, since `a/*/c`
/// and `a/b/*` agree on both. It is peer-independent, so every conformant
/// peer selects the same config. This function returns keys 1–2; key 3 is
/// applied by [`more_specific`], which is the only comparison site.
///
/// §2.2's peer-ID rule needs no separate key — an explicit peer segment is
/// literal and a `*` peer segment is not, so key 1 already ranks
/// `/{peerA}/project/*` above `*/project/*`.
fn pattern_specificity(pattern: &str) -> (usize, usize) {
    let mut literal = 0usize;
    let mut depth = 0usize;
    for seg in pattern.split('/').filter(|s| !s.is_empty()) {
        depth += 1;
        if seg != "*" {
            literal += 1;
        }
    }
    (literal, depth)
}

/// The §6.2 order: keys 1–2 higher-wins, then key 3 lexicographic
/// **lower**-wins on the canonicalized pattern. Returns whether `cand` beats
/// `best`. Each argument is `(keys_1_2, canonical_pattern, config_name)`.
///
/// Written as an explicit `cmp` chain rather than one tuple compare because
/// key 3 runs the *other* direction — folding it in as a `Reverse` works but
/// leaves the flip invisible at the one site that has to get it right.
///
/// **Key 4 — the config `{name}` — is ours, not §6.2's, and it closes §6.2's
/// own MUST.** §6.2 stops its key list at the canonicalized pattern, but two
/// configs at `system/history/config/{name}` may legitimately carry the same
/// `pattern` under different `{name}`s (they are then *one* content-addressed
/// entity under two bindings). Keys 1–3 tie on that pair, so a pattern-only
/// order still resolves it by whatever `list` yielded first — the very
/// dependence the `[MUST, v1.7]` forbids. `EXTENSION-REVISION` §4.4.18 pins
/// exactly this tiebreak for merge-config (*"lexicographic byte order on
/// `pattern`, then on the config's `{name}`"*), one section over and for the
/// identical reason, so this is that ruling applied rather than a mechanism
/// invented here. Filed for arch in `docs/SPEC-AMBIGUITIES.md`.
fn more_specific(cand: ((usize, usize), &str, &str), best: ((usize, usize), &str, &str)) -> bool {
    let (cand_key, cand_pattern, cand_name) = cand;
    let (best_key, best_pattern, best_name) = best;
    match cand_key.cmp(&best_key) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => match cand_pattern.cmp(best_pattern) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            // Same canonical pattern: lower `{name}` wins. Never `<=` — an
            // all-key tie is the same config seen twice, and keeping the
            // incumbent is a no-op either way.
            std::cmp::Ordering::Equal => cand_name < best_name,
        },
    }
}

/// Check if a path matches a pattern (simplified §5.4 pattern matching).
fn matches_history_pattern(path: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    // Peer wildcard: `*/rest` matches any peer prefix
    if let Some(rest) = pattern.strip_prefix("*/") {
        // Path must be /{peer_id}/rest or /{peer_id}/rest/...
        if let Some(after_peer) = path.strip_prefix('/') {
            if let Some(slash_idx) = after_peer.find('/') {
                let after_peer_prefix = &after_peer[slash_idx + 1..];
                if let Some(prefix) = rest.strip_suffix("/*") {
                    return after_peer_prefix.starts_with(prefix)
                        && (after_peer_prefix.len() == prefix.len()
                            || after_peer_prefix.as_bytes().get(prefix.len()) == Some(&b'/'));
                }
                return after_peer_prefix == rest
                    || after_peer_prefix.starts_with(&format!("{}/", rest));
            }
        }
        return false;
    }
    // Subtree pattern: `prefix/*`
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return path.starts_with(prefix)
            && path.len() > prefix.len()
            && path.as_bytes()[prefix.len()] == b'/';
    }
    // Exact match
    path == pattern
}

/// Find the most specific history configuration matching a path.
///
/// ⛔ **`Err` when a config cannot be READ** (index or body), never skipped:
/// skipping one changes which config is the most specific, so a failed read
/// became a different config's policy (K-41).
pub async fn find_history_config(
    path: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
) -> Result<Option<HistoryConfig>, entity_store::StoreError> {
    let config_prefix = format!("/{}/system/history/config/", local_peer_id);
    let entries = entity_store::scan_all(location_index, &config_prefix).await?;

    let mut configs: Vec<HistoryConfig> = Vec::with_capacity(entries.len());
    for e in entries {
        let Some(entity) = content_store.load(&e.hash).await? else {
            continue;
        };
        if let Some(cfg) = decode_history_config(&entity, config_name_of(&e.path)) {
            configs.push(cfg);
        }
    }

    Ok(select_matching_config(&configs, path, local_peer_id))
}

/// Pick the most-specific matching config from an already-decoded list.
/// Used by the engine's hot path against its cached configs.
///
/// §6.2 `[MUST, v1.7]`: **the selection MUST NOT depend on enumeration
/// order.** `location_index.list` ordering is unspecified, so every key of
/// [`more_specific`] has to be decided before the incumbent is kept.
pub fn select_matching_config(
    configs: &[HistoryConfig],
    path: &str,
    local_peer_id: &str,
) -> Option<HistoryConfig> {
    let mut best: Option<(&HistoryConfig, (usize, usize), String)> = None;
    for cfg in configs {
        let canonical = canonicalize_pattern(&cfg.pattern, local_peer_id);
        if !matches_history_pattern(path, &canonical) {
            continue;
        }
        let key = pattern_specificity(&canonical);
        let wins = match &best {
            None => true,
            Some((best_cfg, best_key, best_pattern)) => more_specific(
                (key, &canonical, &cfg.name),
                (*best_key, best_pattern, &best_cfg.name),
            ),
        };
        if wins {
            best = Some((cfg, key, canonical));
        }
    }
    best.map(|(c, _, _)| c.clone())
}

/// Decode a history config entity's data.
fn decode_history_config(entity: &Entity, name: String) -> Option<HistoryConfig> {
    if entity.entity_type != entity_types::TYPE_HISTORY_CONFIG {
        return None;
    }

    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;

    let pattern = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("pattern"))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or("")
        .to_string();

    let enabled = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("enabled"))
        .and_then(|(_, v)| v.as_bool())
        .unwrap_or(false);

    let events = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("events"))
        .and_then(|(_, v)| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_text().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| {
            vec![
                "created".to_string(),
                "updated".to_string(),
                "deleted".to_string(),
            ]
        });

    let max_depth = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("max_depth"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok());

    Some(HistoryConfig {
        name,
        pattern,
        enabled,
        events,
        max_depth,
    })
}

/// The `{config_name}` of a `…/system/history/config/{config_name}` binding.
///
/// Read from the *binding path* rather than from the entity, because the
/// config entity carries no name field — the name IS the tree location, and
/// two configs with byte-identical data (same `pattern`, same settings) are
/// one content-addressed entity under two paths.
fn config_name_of(path: &str) -> String {
    path.rsplit('/').next().unwrap_or("").to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous reads and writes
    // (storage primitives the lock names; they stay).
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::{EmitContext, MemoryContentStore, MemoryLocationIndex};

    fn test_peer_id() -> String {
        "TestPeerABCDEFGH123456789ABCDEFGHJKLMNPQRSTUVW".to_string()
    }

    fn make_stores() -> (Arc<MemoryContentStore>, Arc<MemoryLocationIndex>) {
        (
            Arc::new(MemoryContentStore::new()),
            Arc::new(MemoryLocationIndex::new()),
        )
    }

    fn test_identity_hash() -> Hash {
        Hash::compute("system/peer", b"test-peer-identity")
    }

    fn make_engine(
        store: Arc<MemoryContentStore>,
        li: Arc<MemoryLocationIndex>,
    ) -> Arc<HistoryEngine> {
        Arc::new(HistoryEngine::new(
            store,
            entity_store::Unhooked::over(li),
            test_peer_id(),
            test_identity_hash(),
        ))
    }

    fn store_config(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        name: &str,
        pattern: &str,
        enabled: bool,
    ) {
        let peer_id = test_peer_id();
        let mut fields = vec![
            (entity_ecf::text("pattern"), entity_ecf::text(pattern)),
            (entity_ecf::text("enabled"), entity_ecf::bool_val(enabled)),
        ];
        // Default events
        fields.push((
            entity_ecf::text("events"),
            entity_ecf::Value::Array(vec![
                entity_ecf::text("created"),
                entity_ecf::text("updated"),
                entity_ecf::text("deleted"),
            ]),
        ));
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let entity = Entity::new(entity_types::TYPE_HISTORY_CONFIG, data).unwrap();
        let hash = store.put(entity).unwrap();
        li.set(
            &format!("/{}/system/history/config/{}", peer_id, name),
            hash,
        );
    }

    fn make_event(path: &str, change_type: ChangeType) -> TreeChangeEvent {
        let hash = Hash::compute("test", b"data");
        TreeChangeEvent {
            path: path.to_string(),
            hash,
            previous_hash: if change_type == ChangeType::Modified {
                Some(Hash::compute("test", b"old"))
            } else {
                None
            },
            new_hash: if change_type == ChangeType::Deleted {
                None
            } else {
                Some(hash)
            },
            change_type,
            context: Some(EmitContext {
                author: Some(Hash::compute("identity", b"alice")),
                capability: Some(Hash::compute("cap", b"token")),
                caller_capability: Some(Hash::compute("cap", b"token")),
                handler_pattern: Some(format!("/{}/system/tree", test_peer_id())),
                operation: Some("put".to_string()),
                request_id: Some("req-1".to_string()),
                chain_id: None,
                ..Default::default()
            }),
        }
    }

    // --- is_local_history_path ---

    #[test]
    fn test_local_history_path_detected() {
        let pid = test_peer_id();
        // Head pointer paths: engine writes these → must skip (recursion prevention)
        assert!(is_local_history_path(
            &format!("/{}/system/history/head/foo", pid),
            &pid
        ));
        assert!(is_local_history_path(
            &format!("/{}/system/history/head/app/data/x", pid),
            &pid
        ));
        // Config paths: written by handlers, not engine → should NOT be skipped
        // (config changes are operationally significant and should be recorded)
        assert!(!is_local_history_path(
            &format!("/{}/system/history/config/all", pid),
            &pid
        ));
    }

    #[test]
    fn test_non_history_path() {
        let pid = test_peer_id();
        assert!(!is_local_history_path(
            &format!("/{}/system/tree", pid),
            &pid
        ));
        assert!(!is_local_history_path("system/history/head/foo", &pid));
    }

    #[test]
    fn test_remote_history_path_not_excluded() {
        let pid = test_peer_id();
        assert!(!is_local_history_path(
            "/OtherPeer123456789012345678901234567890123456/system/history/head/foo",
            &pid
        ));
    }

    // --- canonicalize_pattern ---

    #[test]
    fn test_canonicalize_absolute() {
        let pid = test_peer_id();
        assert_eq!(
            canonicalize_pattern("/peerA/project/*", &pid),
            "/peerA/project/*"
        );
    }

    #[test]
    fn test_canonicalize_short_form() {
        let pid = test_peer_id();
        assert_eq!(
            canonicalize_pattern("project/*", &pid),
            format!("/{}/project/*", pid)
        );
    }

    #[test]
    fn test_canonicalize_peer_wildcard() {
        let pid = test_peer_id();
        assert_eq!(canonicalize_pattern("*/project/*", &pid), "*/project/*");
    }

    // --- pattern_specificity ---

    #[test]
    fn test_specificity_ordering() {
        // More literal segments = more specific
        assert!(
            pattern_specificity("/peer/project/readme") > pattern_specificity("/peer/project/*")
        );
        assert!(pattern_specificity("/peer/project/*") > pattern_specificity("*/project/*"));
        assert!(pattern_specificity("/peer/*") > pattern_specificity("*"));
    }

    /// `HIST-CONFIG-SPECIFICITY-1`, scoring half — **§6.2's own worked pair**,
    /// which is exactly the pair the previous scalar could not separate.
    ///
    /// `a/b/c/d` (4 literal, depth 4) against `a/*/c/*/e` (3 literal, depth
    /// 5); canonicalized, the shared peer segment makes them (5,5) and (4,6).
    /// Under the old *"2 points per literal segment, 1 per wildcard"* scalar
    /// **both score 10** and the winner was whichever `list` yielded first.
    /// Under the tuple the first wins on key 1 and nothing else is consulted.
    #[test]
    fn hist_config_specificity_1_two_key_order_separates_the_spec_pair() {
        let pid = test_peer_id();
        let a = canonicalize_pattern("a/b/c/d", &pid);
        let b = canonicalize_pattern("a/*/c/*/e", &pid);

        // The tuple ranks `a/b/c/d` first, on key 1.
        assert_eq!(pattern_specificity(&a), (5, 5));
        assert_eq!(pattern_specificity(&b), (4, 6));
        assert!(pattern_specificity(&a) > pattern_specificity(&b));

        // …and the scalar this replaced ties them. Recomputed here rather
        // than asserted in prose: if a future edit reintroduces any
        // literal-vs-depth weighting that ties, this line is what fails.
        let scalar = |p: &str| -> usize {
            p.split('/')
                .filter(|s| !s.is_empty())
                .map(|s| if s == "*" { 1 } else { 2 })
                .sum()
        };
        assert_eq!(
            scalar(&a),
            scalar(&b),
            "the pair the old scalar could not separate"
        );
    }

    /// `HIST-CONFIG-SPECIFICITY-1`, selection half — **written in both
    /// insertion orders**, since §6.2's `[MUST, v1.7]` is that the selection
    /// not depend on enumeration, and *"a peer that ties resolves by
    /// enumeration and will pass one order by luck."*
    ///
    /// The pair is chosen to tie on keys 1 **and** 2 so key 3 is the only
    /// thing deciding: `/{peer}/a/b/*` and `*/a/b/c` are each 3 literal
    /// segments at depth 4, and both match `/{peer}/a/b/c`. `*` (0x2A) sorts
    /// below `/` (0x2F), so `*/a/b/c` wins on key 3 — and it wins from either
    /// insertion order.
    ///
    /// *(§6.2's own worked pair cannot serve here: under §5.4 `a/*/c/*/e` is
    /// an **exact** pattern — the interior `*`s are literal bytes — so no
    /// path matches both it and `a/b/c/d`. The scoring half above gates that
    /// pair directly; this half gates the ordering property. Filed in
    /// `docs/SPEC-AMBIGUITIES.md`.)*
    #[test]
    fn hist_config_specificity_1_selection_is_independent_of_insertion_order() {
        let pid = test_peer_id();
        let path = format!("/{}/a/b/c", pid);

        let subtree = HistoryConfig {
            name: "z-subtree".into(),
            pattern: "a/b/*".into(),
            enabled: true,
            ..Default::default()
        };
        let peer_wildcard = HistoryConfig {
            name: "a-wildcard".into(),
            pattern: "*/a/b/c".into(),
            enabled: true,
            ..Default::default()
        };

        // Tie on keys 1-2 — otherwise this vector proves nothing about key 3.
        let k_subtree = pattern_specificity(&canonicalize_pattern(&subtree.pattern, &pid));
        let k_wildcard = pattern_specificity(&canonicalize_pattern(&peer_wildcard.pattern, &pid));
        assert_eq!(
            k_subtree, k_wildcard,
            "keys 1-2 must tie for key 3 to be under test"
        );

        for (label, configs) in [
            (
                "subtree first",
                vec![subtree.clone(), peer_wildcard.clone()],
            ),
            (
                "wildcard first",
                vec![peer_wildcard.clone(), subtree.clone()],
            ),
        ] {
            let picked = select_matching_config(&configs, &path, &pid).expect("a config matches");
            assert_eq!(picked.pattern, "*/a/b/c", "insertion order: {label}");
        }
    }

    /// Key 4 (ours, see [`more_specific`]): same canonical pattern under two
    /// `{name}`s is a keys-1-3 tie, and §6.2's MUST still binds.
    #[test]
    fn hist_config_same_pattern_two_names_resolves_by_name_not_enumeration() {
        let pid = test_peer_id();
        let path = format!("/{}/a/b/c", pid);
        let z = HistoryConfig {
            name: "z-cfg".into(),
            pattern: "a/b/*".into(),
            enabled: true,
            max_depth: Some(9),
            ..Default::default()
        };
        let a = HistoryConfig {
            name: "a-cfg".into(),
            pattern: "a/b/*".into(),
            enabled: true,
            max_depth: Some(1),
            ..Default::default()
        };
        for (label, configs) in [
            ("z first", vec![z.clone(), a.clone()]),
            ("a first", vec![a.clone(), z.clone()]),
        ] {
            let picked = select_matching_config(&configs, &path, &pid).expect("a config matches");
            assert_eq!(picked.name, "a-cfg", "insertion order: {label}");
        }
    }

    // --- matches_history_pattern ---

    #[test]
    fn test_matches_wildcard_all() {
        assert!(matches_history_pattern("/peer/any/path", "*"));
    }

    #[test]
    fn test_matches_subtree() {
        let pid = test_peer_id();
        let pattern = format!("/{}/project/*", pid);
        assert!(matches_history_pattern(
            &format!("/{}/project/readme", pid),
            &pattern
        ));
        assert!(!matches_history_pattern(
            &format!("/{}/other/file", pid),
            &pattern
        ));
        // Exact prefix without child should not match subtree
        assert!(!matches_history_pattern(
            &format!("/{}/project", pid),
            &pattern
        ));
    }

    #[test]
    fn test_matches_exact() {
        let pid = test_peer_id();
        let path = format!("/{}/project/readme", pid);
        assert!(matches_history_pattern(&path, &path));
        assert!(!matches_history_pattern(
            &format!("/{}/project/other", pid),
            &path
        ));
    }

    #[test]
    fn test_matches_peer_wildcard() {
        assert!(matches_history_pattern(
            "/peerA/project/readme",
            "*/project/*"
        ));
        assert!(matches_history_pattern(
            "/peerB/project/sub/file",
            "*/project/*"
        ));
        assert!(!matches_history_pattern(
            "/peerA/other/readme",
            "*/project/*"
        ));
    }

    // --- process_event integration ---

    #[tokio::test]
    async fn test_process_event_creates_transition() {
        let pid = test_peer_id();
        let (store, li) = make_stores();
        let engine = make_engine(store.clone(), li.clone());

        store_config(&*store, &*li, "all", "docs/*", true);

        let event = make_event(&format!("/{}/docs/readme", pid), ChangeType::Created);
        engine.process_event(&event).await;

        // Verify head pointer was created
        let head_path = format!("/{}/system/history/head/{}/docs/readme", pid, pid);
        assert!(li.get(&head_path).is_some(), "head pointer should exist");

        // Verify transition entity
        let head_hash = li.get(&head_path).unwrap();
        let transition = store.load(&head_hash).await.unwrap().unwrap();
        assert_eq!(
            transition.entity_type,
            entity_types::TYPE_HISTORY_TRANSITION
        );

        // Decode and verify fields
        let val: ciborium::Value = ciborium::from_reader(transition.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let event_field = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("event"))
            .unwrap()
            .1
            .as_text()
            .unwrap();
        assert_eq!(event_field, "created");
    }

    #[tokio::test]
    async fn test_recursion_prevention() {
        let pid = test_peer_id();
        let (store, li) = make_stores();
        let engine = make_engine(store.clone(), li.clone());

        store_config(&*store, &*li, "all", "*", true);

        // Event on a system/history/ path should be skipped
        let event = make_event(
            &format!("/{}/system/history/head/docs/readme", pid),
            ChangeType::Created,
        );
        engine.process_event(&event).await;

        // No head pointer for this path
        let head_path = format!(
            "/{}/system/history/head/{}/system/history/head/docs/readme",
            pid, pid
        );
        assert!(li.get(&head_path).is_none());
    }

    #[tokio::test]
    async fn test_transition_chaining() {
        let pid = test_peer_id();
        let (store, li) = make_stores();
        let engine = make_engine(store.clone(), li.clone());

        store_config(&*store, &*li, "all", "docs/*", true);

        let path = format!("/{}/docs/readme", pid);
        let head_path = format!("/{}/system/history/head/{}/docs/readme", pid, pid);

        // First event
        let event1 = make_event(&path, ChangeType::Created);
        engine.process_event(&event1).await;
        let first_hash = li.get(&head_path).unwrap();

        // Second event
        let event2 = make_event(&path, ChangeType::Modified);
        engine.process_event(&event2).await;
        let second_hash = li.get(&head_path).unwrap();

        assert_ne!(first_hash, second_hash, "head should update");

        // Verify chaining: second transition should have previous = first
        let second_transition = store.load(&second_hash).await.unwrap().unwrap();
        let val: ciborium::Value =
            ciborium::from_reader(second_transition.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let prev = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("previous"))
            .unwrap()
            .1
            .as_bytes()
            .unwrap();
        let prev_hash = Hash::from_bytes(prev).unwrap();
        assert_eq!(prev_hash, first_hash);
    }

    #[tokio::test]
    async fn test_event_type_filtering() {
        let pid = test_peer_id();
        let (store, li) = make_stores();
        let engine = make_engine(store.clone(), li.clone());

        // Config that only tracks "created" events
        let config_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("pattern"), entity_ecf::text("docs/*")),
            (entity_ecf::text("enabled"), entity_ecf::bool_val(true)),
            (
                entity_ecf::text("events"),
                entity_ecf::Value::Array(vec![entity_ecf::text("created")]),
            ),
        ]));
        let config_entity = Entity::new(entity_types::TYPE_HISTORY_CONFIG, config_data).unwrap();
        let config_hash = store.put(config_entity).unwrap();
        li.set(
            &format!("/{}/system/history/config/docs-created-only", pid),
            config_hash,
        );

        let path = format!("/{}/docs/readme", pid);
        let head_path = format!("/{}/system/history/head/{}/docs/readme", pid, pid);

        // Modified event should be skipped
        let event = make_event(&path, ChangeType::Modified);
        engine.process_event(&event).await;
        assert!(li.get(&head_path).is_none(), "modified should be filtered");

        // Created event should be recorded
        let event = make_event(&path, ChangeType::Created);
        engine.process_event(&event).await;
        assert!(li.get(&head_path).is_some(), "created should be recorded");
    }

    #[tokio::test]
    async fn test_no_config_no_recording() {
        let pid = test_peer_id();
        let (store, li) = make_stores();
        let engine = make_engine(store.clone(), li.clone());

        // No config stored — events should not be recorded
        let event = make_event(&format!("/{}/docs/readme", pid), ChangeType::Created);
        engine.process_event(&event).await;

        let head_path = format!("/{}/system/history/head/{}/docs/readme", pid, pid);
        assert!(li.get(&head_path).is_none());
    }

    #[tokio::test]
    async fn test_context_fields_preserved() {
        let pid = test_peer_id();
        let (store, li) = make_stores();
        let engine = make_engine(store.clone(), li.clone());

        store_config(&*store, &*li, "all", "docs/*", true);

        let author_hash = Hash::compute("identity", b"alice");
        let cap_hash = Hash::compute("cap", b"token");
        let handler_pattern = format!("/{}/system/tree", pid);

        let event = TreeChangeEvent {
            path: format!("/{}/docs/readme", pid),
            hash: Hash::compute("test", b"data"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"data")),
            change_type: ChangeType::Created,
            context: Some(EmitContext {
                author: Some(author_hash),
                capability: Some(cap_hash),
                caller_capability: Some(cap_hash),
                handler_pattern: Some(handler_pattern.clone()),
                operation: Some("put".to_string()),
                request_id: Some("req-42".to_string()),
                chain_id: None,
                ..Default::default()
            }),
        };
        engine.process_event(&event).await;

        let head_path = format!("/{}/system/history/head/{}/docs/readme", pid, pid);
        let head_hash = li.get(&head_path).unwrap();
        let transition = store.load(&head_hash).await.unwrap().unwrap();

        let val: ciborium::Value = ciborium::from_reader(transition.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();

        // Verify author
        let author_bytes = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("author"))
            .unwrap()
            .1
            .as_bytes()
            .unwrap();
        assert_eq!(Hash::from_bytes(author_bytes).unwrap(), author_hash);

        // Verify capability
        let cap_bytes = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("capability"))
            .unwrap()
            .1
            .as_bytes()
            .unwrap();
        assert_eq!(Hash::from_bytes(cap_bytes).unwrap(), cap_hash);

        // Verify handler
        let handler_val = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("handler"))
            .unwrap()
            .1
            .as_text()
            .unwrap();
        assert_eq!(handler_val, handler_pattern);

        // Verify operation
        let op_val = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("operation"))
            .unwrap()
            .1
            .as_text()
            .unwrap();
        assert_eq!(op_val, "put");
    }

    /// A peer's pipeline over `inner` with the recorder registered: the road
    /// a real write reaches the consumer by.
    fn recorder_over(
        store: Arc<dyn ContentStore>,
        inner: Arc<dyn LocationIndex>,
    ) -> Arc<entity_store::NotifyingLocationIndex> {
        let index = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner,
            Arc::new(|_| {}),
        ));
        index.register_hook(Arc::new(HistoryEngine::new(
            store,
            index.clone(),
            test_peer_id(),
            test_identity_hash(),
        )));
        index
    }

    fn errored(cascade: &entity_store::CascadeResult) -> Vec<(String, u32, String)> {
        cascade
            .consumers_errored
            .iter()
            .map(|h| (h.consumer_name.clone(), h.error_code, h.wire_code.clone()))
            .collect()
    }

    /// An index whose FIRST waiting read of `path` fails, as a medium that
    /// cannot answer once does; every other read answers. The recorder's head
    /// read is that first read — the head write's own read, after it, answers,
    /// so the write is not refused for the recorder's sake.
    struct FailsFirstLookup {
        inner: MemoryLocationIndex,
        path: String,
        failed: std::sync::atomic::AtomicBool,
        /// The synchronous read of `path` fails first too (answers none), as
        /// the synchronous road read a failure.
        fails_get: bool,
    }

    impl LocationIndex for FailsFirstLookup {
        fn set(&self, path: &str, hash: Hash) {
            self.inner.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            if self.fails_get
                && path == self.path
                && !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return None;
            }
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
            if path == self.path && !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return entity_store::index_ready(Err(entity_store::StoreError::Internal(
                    "the head could not be read (a test double)".into(),
                )));
            }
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
    }

    /// ⛔ **An awaited write whose history head cannot be READ halts the
    /// recorder `(500, storage_error)` and leaves the head where it was**
    /// (step 4). Before: the failed read was *no head*, and the next
    /// transition was bound with no `previous` over the existing head — the
    /// history before it cut off. Control: the same write over a readable
    /// index records a transition linked to the prior head.
    #[tokio::test]
    async fn an_unreadable_history_head_halts_and_keeps_the_chain() {
        use entity_store::WritePipeline;
        let pid = test_peer_id();
        let path = format!("/{pid}/docs/readme");
        let head = format!("/{pid}/system/history/head{path}");
        let prior = Hash::compute("t", b"the prior transition");
        for unreadable in [false, true] {
            let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let inner: Arc<dyn LocationIndex> = Arc::new(FailsFirstLookup {
                inner: MemoryLocationIndex::new(),
                path: head.clone(),
                failed: std::sync::atomic::AtomicBool::new(!unreadable),
                fails_get: false,
            });
            store_config(&*store, &*inner, "all", "docs/*", true);
            inner.set(&head, prior);
            let index = recorder_over(store.clone(), inner.clone());
            let cascade = index
                .set_async(&path, Hash::compute("t", b"x"), ExecutionContext::default())
                .await;
            assert!(
                cascade.binding_committed,
                "a halt never reverses the binding"
            );
            if !unreadable {
                assert!(cascade.is_complete(), "control: {cascade:?}");
                let now = inner.get(&head).unwrap();
                assert_ne!(now, prior, "control: a transition was recorded");
                let t = store.load(&now).await.unwrap().unwrap();
                let val: ciborium::Value = ciborium::from_reader(t.data.as_slice()).unwrap();
                let previous = val
                    .as_map()
                    .unwrap()
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("previous"))
                    .map(|(_, v)| v.as_bytes().unwrap().to_vec());
                assert_eq!(previous, Some(prior.to_bytes().to_vec()), "control: linked");
                continue;
            }
            assert_eq!(
                errored(&cascade),
                vec![(RECORDER.to_string(), 500, "storage_error".to_string())],
                "an unreadable head must halt, not start a new chain"
            );
            assert_eq!(inner.get(&head), Some(prior), "the head was rebound");
        }
    }

    /// ⛔ **The broadcast road (`process_event`) is the awaited recorder: over
    /// a head this peer cannot read it records nothing and the head is kept**
    /// (step 5 (c)). Before: it ran the synchronous recorder, which read the
    /// failed head as none and bound a transition with no `previous` over
    /// it. Control: a readable head is linked.
    #[tokio::test]
    async fn the_broadcast_road_over_an_unreadable_head_keeps_the_chain() {
        let pid = test_peer_id();
        let path = format!("/{pid}/docs/readme");
        let head = format!("/{pid}/system/history/head{path}");
        let prior = Hash::compute("t", b"the prior transition");
        for unreadable in [false, true] {
            let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let inner: Arc<dyn LocationIndex> = Arc::new(FailsFirstLookup {
                inner: MemoryLocationIndex::new(),
                path: head.clone(),
                failed: std::sync::atomic::AtomicBool::new(!unreadable),
                fails_get: true,
            });
            store_config(&*store, &*inner, "all", "docs/*", true);
            inner.set(&head, prior);
            let engine = HistoryEngine::new(
                store.clone(),
                entity_store::Unhooked::over(inner.clone()),
                pid.clone(),
                test_identity_hash(),
            );
            engine
                .process_event(&make_event(&path, ChangeType::Modified))
                .await;
            if !unreadable {
                let now = inner.get(&head).unwrap();
                assert_ne!(now, prior, "control: a transition was recorded");
                let t = store.load(&now).await.unwrap().unwrap();
                let val: ciborium::Value = ciborium::from_reader(t.data.as_slice()).unwrap();
                let previous = val
                    .as_map()
                    .unwrap()
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("previous"))
                    .map(|(_, v)| v.as_bytes().unwrap().to_vec());
                assert_eq!(previous, Some(prior.to_bytes().to_vec()), "control: linked");
                continue;
            }
            assert_eq!(
                inner.get(&head),
                Some(prior),
                "an unreadable head started a new chain over the old one"
            );
        }
    }

    /// ⛔ **A history config this peer could not READ halts the recorder**,
    /// never a config set missing one (step 4): read as absent, the write was
    /// recorded under a less specific config, or — the only one — not at all.
    #[tokio::test]
    async fn an_unreadable_history_config_halts_the_recorder() {
        use entity_store::WritePipeline;
        let pid = test_peer_id();
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        store_config(&*store, &*inner, "all", "docs/*", true);
        let config = inner
            .get(&format!("/{pid}/system/history/config/all"))
            .unwrap();
        cold.make_unreadable(config);
        let index = recorder_over(store, inner.clone());
        let path = format!("/{pid}/docs/readme");
        let cascade = index
            .set_async(&path, Hash::compute("t", b"x"), ExecutionContext::default())
            .await;
        assert_eq!(
            errored(&cascade),
            vec![(RECORDER.to_string(), 500, "storage_error".to_string())],
            "an unreadable config was read as no config"
        );
        assert!(inner
            .get(&format!("/{pid}/system/history/head{path}"))
            .is_none());
    }
}

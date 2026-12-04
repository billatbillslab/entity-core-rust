//! Clock engine — advances clock state on tree writes.
//!
//! Listens on a broadcast channel for tree change events and advances
//! the clock for non-clock paths per spec §4.2.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    ClockHlc, ClockLogical, ClockState, ContentStore, ExecutionContext, PipelineFuture,
    SyncTreeHook, TreeChangeEvent,
};

use crate::{
    decode_counter, decode_hlc, decode_vector_entries, read_config, system_clock_ms, ClockConfig,
};

// Platform-aware task spawning: tokio::spawn on native, wasm_bindgen_futures::spawn_local on WASM.
// On native, the start() method uses tokio::spawn directly for JoinHandle return type,
// so this function is only called from the WASM cfg path.
#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
fn spawn_task<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    tokio::spawn(f);
}
#[cfg(target_arch = "wasm32")]
fn spawn_task<F: std::future::Future<Output = ()> + 'static>(f: F) {
    wasm_bindgen_futures::spawn_local(f);
}

// ---------------------------------------------------------------------------
// Constants (§8)
// ---------------------------------------------------------------------------

/// Default clock mode when no configuration is present.
pub const DEFAULT_CLOCK_MODE: &str = "wall";

/// Default tick interval in milliseconds.
pub const DEFAULT_TICK_INTERVAL_MS: u64 = 1000;

/// Maximum entries in a vector clock before eviction.
pub const MAX_VECTOR_ENTRIES: usize = 1024;

/// Maximum allowed HLC physical drift from wall clock (ms).
pub const MAX_HLC_DRIFT_MS: u64 = 60000;

// ---------------------------------------------------------------------------
// ClockEngine
// ---------------------------------------------------------------------------

/// The clock engine that advances clock state on tree writes.
pub struct ClockEngine {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    local_peer_id: Hash,
    local_peer_id_str: String,
    /// Pre-computed self-guard prefix to avoid format! allocation per event.
    clock_path_prefix: String,
    /// Pre-computed config path `/{peer_id}/system/clock/config` for cache
    /// invalidation.
    clock_config_path: String,
    /// Cached config. Populated lazily; refreshed when an event arrives at
    /// `clock_config_path`. Replaces the per-put `read_config()` index lookups
    /// (previously called twice per `on_tree_change`).
    cached_config: RwLock<Option<ClockConfig>>,
}

impl ClockEngine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: Hash,
        local_peer_id_str: String,
    ) -> Self {
        let clock_path_prefix = format!("/{}/system/clock/", &local_peer_id_str);
        let clock_config_path = format!("/{}/system/clock/config", &local_peer_id_str);
        Self {
            content_store,
            location_index,
            local_peer_id,
            local_peer_id_str,
            clock_path_prefix,
            clock_config_path,
            cached_config: RwLock::new(None),
        }
    }

    /// Read-through cache for the clock config.
    fn cached_config(&self) -> ClockConfig {
        if let Some(ref cached) = *self.cached_config.read().unwrap() {
            return cached.clone();
        }
        let loaded = read_config(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.local_peer_id_str,
        );
        *self.cached_config.write().unwrap() = Some(loaded.clone());
        loaded
    }

    fn invalidate_config_cache(&self) {
        *self.cached_config.write().unwrap() = None;
    }

    /// Start the event processing loop in a background task.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start(
        self: &Arc<Self>,
        mut events_rx: tokio::sync::broadcast::Receiver<TreeChangeEvent>,
    ) -> tokio::task::JoinHandle<()> {
        let engine = self.clone();
        tokio::spawn(async move {
            loop {
                match events_rx.recv().await {
                    Ok(event) => {
                        engine.process_event(&event).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("clock engine lagged, missed {} events", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        tracing::info!("clock engine: event channel closed");
                        break;
                    }
                }
            }
        })
    }

    /// Start the event processing loop in a background task (WASM).
    #[cfg(target_arch = "wasm32")]
    pub fn start(
        self: &Arc<Self>,
        mut events_rx: tokio::sync::broadcast::Receiver<TreeChangeEvent>,
    ) {
        let engine = self.clone();
        spawn_task(async move {
            loop {
                match events_rx.recv().await {
                    Ok(event) => {
                        engine.process_event(&event).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!("clock engine lagged, missed {} events", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        tracing::info!("clock engine: event channel closed");
                        break;
                    }
                }
            }
        });
    }

    /// Process a single tree change event (legacy broadcast path): the
    /// awaited advance, with a fresh context. ⛔ A state that could not be
    /// read halts the advance (logged; this road has no caller to answer),
    /// never a clock restarted from zero.
    async fn process_event(&self, event: &TreeChangeEvent) {
        tracing::trace!(path = %event.path, "clock engine: event");
        if let Err(halt) = self
            .on_tree_change_async(event, &mut ExecutionContext::default())
            .await
        {
            tracing::error!(
                path = %event.path,
                code = %halt.wire_code,
                "clock engine: the advance halted: {}",
                halt.error_message
            );
        }
    }
}

// ---------------------------------------------------------------------------
// SyncTreeHook — synchronous emit consumer (SYSTEM-COMPOSITION §2.2, position 2+3)
// ---------------------------------------------------------------------------

impl SyncTreeHook for ClockEngine {
    // step 5 deletes: the synchronous form, for the synchronous write road.
    // ⚠ Its reads cannot fail, so a state that fails to read restarts from
    // zero on this road only; the awaited form halts.
    #[allow(clippy::disallowed_methods)]
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        ctx: &mut ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        if !self.advances_on(event) {
            return Ok(());
        }
        let config = self.cached_config();
        let stored = self.read_stored(&config);
        let advanced = self.advance(&config, &stored);
        for (path, data) in &advanced.writes {
            let Some(entity) = state_entity(path, data.clone()) else {
                continue;
            };
            match self.content_store.put(entity) {
                Ok(hash) => {
                    let _cascade = self
                        .location_index
                        .set_with_context(path, hash, ctx.clone());
                }
                Err(e) => tracing::error!(path = %path, "failed to store clock state: {}", e),
            }
        }
        ctx.clock = Some(clock_state(&config, &advanced.state));
        Ok(())
    }

    /// ⛔ **A clock state this peer could not READ halts the cascade `500
    /// storage_error`; it is never read as no state.** Read as none, an
    /// unreadable counter restarted the clock from zero and the next advance
    /// WROTE that regression over the stored state — a clock answered
    /// backwards, then made so. The binding that fired the advance stays (a
    /// halt never reverses one); the clock state is left as it was.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            if !self.advances_on(event) {
                return Ok(());
            }
            let config = self
                .loaded_config()
                .await
                .map_err(|e| storage_halt(&e, "the clock config could not be read"))?;
            let stored = self
                .load_stored(&config)
                .await
                .map_err(|e| storage_halt(&e, "the clock state could not be read"))?;
            let advanced = self.advance(&config, &stored);
            for (path, data) in &advanced.writes {
                let Some(entity) = state_entity(path, data.clone()) else {
                    continue;
                };
                let hash = self
                    .content_store
                    .put(entity)
                    .map_err(|e| storage_halt(&e, &format!("{path} could not be stored")))?;
                let cascade = self.location_index.set_async(path, hash, ctx.clone()).await;
                if !cascade.binding_committed {
                    return Err(refused_halt(&cascade, path));
                }
            }
            ctx.clock = Some(clock_state(&config, &advanced.state));
            Ok(())
        })
    }

    fn name(&self) -> &str {
        CONSUMER_NAME
    }

    fn handler_pattern(&self) -> &str {
        "system/clock"
    }
}

/// This consumer's name (§4.4), on every halt it reports.
const CONSUMER_NAME: &str = "clock/advance";

/// A store failure inside the advance: an ERRORED halt, so the write that
/// fired it answers `207` naming this consumer, never `Ok`.
fn storage_halt(e: &entity_store::StoreError, what: &str) -> entity_store::CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    entity_store::CascadeHalt {
        consumer_name: CONSUMER_NAME.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: format!("{what}: {e}"),
        is_error: true,
    }
}

/// A clock-state write the pipeline refused before it bound: the clock did not
/// advance, so the halt carries the refusal's own pair.
fn refused_halt(cascade: &entity_store::CascadeResult, path: &str) -> entity_store::CascadeHalt {
    let refusal = cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first());
    entity_store::CascadeHalt {
        consumer_name: CONSUMER_NAME.to_string(),
        error_code: refusal.map_or(entity_handler::STATUS_INTERNAL_ERROR, |h| h.error_code),
        wire_code: refusal.map_or("storage_error".to_string(), |h| h.wire_code.clone()),
        error_message: format!(
            "the clock state at {path} did not bind: {}",
            refusal.map_or("refused", |h| h.error_message.as_str())
        ),
        is_error: true,
    }
}

/// The stored clock state an advance starts from — only what the mode uses is
/// read; the rest is its zero.
struct Stored {
    logical: u64,
    vector: HashMap<String, u64>,
    hlc: HlcValue,
}

/// What one advance writes, and the state it leaves.
struct Advanced {
    writes: Vec<(String, Vec<u8>)>,
    state: Stored,
}

/// Which stored states `config`'s mode reads and advances (§4.2): every mode
/// but `wall` counts, `vector` and `hlc` keep their own state besides.
fn reads_logical(config: &ClockConfig) -> bool {
    config.mode != "wall"
}

impl ClockEngine {
    /// §4.3: a write under `/{peer}/system/clock/` (our own state writes
    /// included) does not advance the clock. The config path lives there
    /// too, and a write to it invalidates the cached config.
    fn advances_on(&self, event: &TreeChangeEvent) -> bool {
        if event.path == self.clock_config_path {
            self.invalidate_config_cache();
            return false;
        }
        !event.path.starts_with(&self.clock_path_prefix)
    }

    /// [`Self::cached_config`] through the reads that wait and fail: a config
    /// that could not be read is `Err`, never the default mode.
    async fn loaded_config(&self) -> Result<ClockConfig, entity_store::StoreError> {
        if let Some(ref cached) = *self.cached_config.read().unwrap() {
            return Ok(cached.clone());
        }
        let loaded = crate::load_config(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.local_peer_id_str,
        )
        .await?;
        *self.cached_config.write().unwrap() = Some(loaded.clone());
        Ok(loaded)
    }

    /// ⛔ **ONE advance, both roads** (§4.2): the decision from what was read.
    /// The two forms differ only in how they read and write.
    fn advance(&self, config: &ClockConfig, stored: &Stored) -> Advanced {
        let mut writes = Vec::new();
        let mut state = Stored {
            logical: stored.logical,
            vector: stored.vector.clone(),
            hlc: HlcValue {
                physical: stored.hlc.physical,
                logical: stored.hlc.logical,
                peer: stored.hlc.peer,
            },
        };
        if !reads_logical(config) {
            return Advanced { writes, state };
        }
        state.logical = stored.logical + 1;
        writes.push((self.state_path("logical"), logical_data(state.logical)));

        if config.mode == "vector" {
            state
                .vector
                .insert(self.local_peer_id.to_string(), state.logical);
            evict_oldest(&mut state.vector);
            writes.push((self.state_path("vector"), vector_data(&state.vector)));
        }

        if config.mode == "hlc" {
            state.hlc = hlc_local_event(&stored.hlc, &self.local_peer_id);
            writes.push((self.state_path("hlc"), hlc_data(&state.hlc)));
        }
        Advanced { writes, state }
    }

    fn state_path(&self, which: &str) -> String {
        format!("/{}/system/clock/{which}", self.local_peer_id_str)
    }

    fn zero_hlc(&self) -> HlcValue {
        HlcValue {
            physical: 0,
            logical: 0,
            peer: self.local_peer_id,
        }
    }

    /// The stored state `config`'s mode advances from, through the synchronous
    /// reads. Step 5 deletes it with the synchronous road.
    fn read_stored(&self, config: &ClockConfig) -> Stored {
        Stored {
            logical: if reads_logical(config) {
                self.read_logical_counter()
            } else {
                0
            },
            vector: if config.mode == "vector" {
                self.read_vector_entries()
            } else {
                HashMap::new()
            },
            hlc: if config.mode == "hlc" {
                self.read_hlc()
            } else {
                self.zero_hlc()
            },
        }
    }

    /// [`Self::read_stored`] through the reads that wait and fail: a state
    /// that could not be read is `Err`, never its zero.
    async fn load_stored(&self, config: &ClockConfig) -> Result<Stored, entity_store::StoreError> {
        let store = self.content_store.as_ref();
        let index: &dyn entity_store::LocationIndex = self.location_index.as_ref();
        let peer = &self.local_peer_id_str;
        Ok(Stored {
            logical: if reads_logical(config) {
                crate::read_logical_counter(store, index, peer).await?
            } else {
                0
            },
            vector: if config.mode == "vector" {
                crate::read_vector_entries(store, index, peer).await?
            } else {
                HashMap::new()
            },
            hlc: if config.mode == "hlc" {
                match index.lookup(&self.state_path("hlc")).await? {
                    None => self.zero_hlc(),
                    Some(hash) => match store.load(&hash).await? {
                        None => self.zero_hlc(),
                        Some(entity) => self.hlc_from(&entity.data),
                    },
                }
            } else {
                self.zero_hlc()
            },
        })
    }

    fn hlc_from(&self, data: &[u8]) -> HlcValue {
        match decode_hlc(data) {
            Some(hlc) => HlcValue {
                physical: hlc.physical,
                logical: hlc.logical,
                peer: hlc.peer,
            },
            None => self.zero_hlc(),
        }
    }

    // step 5 deletes: the synchronous read, for the synchronous write road.
    // ⚠ A state that fails to read restarts from zero on that road.
    #[allow(clippy::disallowed_methods)]
    fn read_logical_counter(&self) -> u64 {
        let Some(hash) = self.location_index.get(&self.state_path("logical")) else {
            return 0;
        };
        let Some(entity) = self.content_store.get(&hash) else {
            return 0;
        };
        decode_counter(&entity.data).unwrap_or(0)
    }

    // step 5 deletes: the synchronous read, for the synchronous write road.
    // ⚠ A state that fails to read restarts from zero on that road.
    #[allow(clippy::disallowed_methods)]
    fn read_vector_entries(&self) -> HashMap<String, u64> {
        let Some(hash) = self.location_index.get(&self.state_path("vector")) else {
            return HashMap::new();
        };
        let Some(entity) = self.content_store.get(&hash) else {
            return HashMap::new();
        };
        decode_vector_entries(&entity.data).unwrap_or_default()
    }

    // step 5 deletes: the synchronous read, for the synchronous write road.
    // ⚠ A state that fails to read restarts from zero on that road.
    #[allow(clippy::disallowed_methods)]
    fn read_hlc(&self) -> HlcValue {
        let Some(hash) = self.location_index.get(&self.state_path("hlc")) else {
            return self.zero_hlc();
        };
        let Some(entity) = self.content_store.get(&hash) else {
            return self.zero_hlc();
        };
        self.hlc_from(&entity.data)
    }
}

/// The structured clock state for the execution context (F6), from the state
/// an advance left.
fn clock_state(config: &ClockConfig, stored: &Stored) -> ClockState {
    let mut state = ClockState {
        mode: config.mode.clone(),
        timestamp: None,
        logical: None,
        vector: None,
        hlc: None,
    };
    if config.mode == "wall" || config.wall_clock {
        state.timestamp = Some(system_clock_ms());
    }
    if config.mode == "logical" || config.mode == "vector" || config.mode == "hlc" {
        state.logical = Some(ClockLogical {
            counter: stored.logical,
        });
    }
    if config.mode == "vector" {
        state.vector = Some(stored.vector.clone());
    }
    if config.mode == "hlc" {
        state.hlc = Some(ClockHlc {
            physical: stored.hlc.physical,
            logical: stored.hlc.logical,
            peer: stored.hlc.peer,
        });
    }
    state
}

/// Evict the oldest entries past [`MAX_VECTOR_ENTRIES`] (§7.3).
fn evict_oldest(entries: &mut HashMap<String, u64>) {
    while entries.len() > MAX_VECTOR_ENTRIES {
        let Some(min_key) = entries
            .iter()
            .min_by_key(|(_, v)| *v)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        entries.remove(&min_key);
    }
}

fn state_entity(path: &str, data: Vec<u8>) -> Option<Entity> {
    match Entity::new(path, data) {
        Ok(e) => Some(e),
        Err(e) => {
            tracing::error!(path = %path, "failed to create clock state entity: {}", e);
            None
        }
    }
}

fn logical_data(counter: u64) -> Vec<u8> {
    entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("counter"),
        entity_ecf::integer(counter as i64),
    )]))
}

fn vector_data(entries: &HashMap<String, u64>) -> Vec<u8> {
    let entry_pairs: Vec<_> = entries
        .iter()
        .map(|(k, v)| (entity_ecf::text(k), entity_ecf::integer(*v as i64)))
        .collect();
    entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("entries"),
        entity_ecf::Value::Map(entry_pairs),
    )]))
}

fn hlc_data(hlc: &HlcValue) -> Vec<u8> {
    entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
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
    ]))
}

// ---------------------------------------------------------------------------
// HLC algorithm (§6.2)
// ---------------------------------------------------------------------------

struct HlcValue {
    physical: u64,
    logical: u64,
    peer: Hash,
}

/// §6.2: HLC local event — advance for a local tree write.
fn hlc_local_event(current: &HlcValue, local_peer_id: &Hash) -> HlcValue {
    let wall = system_clock_ms();
    let new_physical = wall.max(current.physical);

    let new_logical = if new_physical == current.physical {
        current.logical + 1
    } else {
        0 // physical advanced — reset logical
    };

    HlcValue {
        physical: new_physical,
        logical: new_logical,
        peer: *local_peer_id,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::LocationIndex;
    use entity_store::{ChangeType, MemoryContentStore, MemoryLocationIndex, WritePipeline};

    fn test_peer_id_str() -> String {
        "peer1abc".to_string()
    }

    fn make_engine() -> (
        Arc<ClockEngine>,
        Arc<dyn ContentStore>,
        Arc<dyn LocationIndex>,
    ) {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let peer_id = Hash::compute("test", b"local-peer");
        let peer_id_str = test_peer_id_str();
        let engine = Arc::new(ClockEngine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            peer_id,
            peer_id_str,
        ));
        (engine, store, index)
    }

    fn store_config(store: &Arc<dyn ContentStore>, index: &Arc<dyn LocationIndex>, mode: &str) {
        let peer_id = test_peer_id_str();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("mode"), entity_ecf::text(mode)),
            (entity_ecf::text("wall_clock"), entity_ecf::bool_val(true)),
        ]));
        let path = format!("/{}/system/clock/config", peer_id);
        let entity = Entity::new(&path, data).unwrap();
        let hash = store.put(entity).unwrap();
        index.set(&path, hash);
    }

    /// The stored clock state, through the reads that wait and fail.
    impl ClockEngine {
        async fn logical_now(&self) -> u64 {
            crate::read_logical_counter(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &self.local_peer_id_str,
            )
            .await
            .unwrap()
        }
        async fn vector_now(&self) -> HashMap<String, u64> {
            crate::read_vector_entries(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &self.local_peer_id_str,
            )
            .await
            .unwrap()
        }
        async fn hlc_now(&self) -> HlcValue {
            let config = ClockConfig {
                mode: "hlc".to_string(),
                wall_clock: true,
            };
            self.load_stored(&config).await.unwrap().hlc
        }
    }

    fn make_event(path: &str) -> TreeChangeEvent {
        TreeChangeEvent {
            path: path.to_string(),
            hash: Hash::compute("test", b"data"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"data")),
            change_type: ChangeType::Created,
            context: None,
        }
    }

    #[tokio::test]
    async fn test_advance_logical() {
        let (engine, store, index) = make_engine();
        store_config(&store, &index, "logical");

        // First event: counter should go from 0 to 1
        engine.process_event(&make_event("app/data")).await;
        let counter = engine.logical_now().await;
        assert_eq!(counter, 1);

        // Second event: counter should increment to 2
        engine.process_event(&make_event("app/other")).await;
        let counter = engine.logical_now().await;
        assert_eq!(counter, 2);
    }

    #[tokio::test]
    async fn test_advance_vector() {
        let (engine, store, index) = make_engine();
        store_config(&store, &index, "vector");

        engine.process_event(&make_event("app/data")).await;

        let entries = engine.vector_now().await;
        let peer_key = engine.local_peer_id.to_string();
        assert_eq!(*entries.get(&peer_key).unwrap(), 1);

        // Second event: local peer entry should increment
        engine.process_event(&make_event("app/more")).await;
        let entries = engine.vector_now().await;
        assert_eq!(*entries.get(&peer_key).unwrap(), 2);
    }

    #[tokio::test]
    async fn test_advance_hlc() {
        let (engine, store, index) = make_engine();
        store_config(&store, &index, "hlc");

        engine.process_event(&make_event("app/data")).await;

        let hlc = engine.hlc_now().await;
        assert!(hlc.physical > 0);
        assert_eq!(hlc.peer, engine.local_peer_id);
    }

    #[tokio::test]
    async fn test_skip_clock_paths() {
        let (engine, store, index) = make_engine();
        store_config(&store, &index, "logical");
        let peer_id = test_peer_id_str();

        // Write to a clock path should NOT advance the clock
        engine
            .process_event(&make_event(&format!("/{}/system/clock/config", peer_id)))
            .await;
        let counter = engine.logical_now().await;
        assert_eq!(counter, 0);

        engine
            .process_event(&make_event(&format!("/{}/system/clock/logical", peer_id)))
            .await;
        let counter = engine.logical_now().await;
        assert_eq!(counter, 0);

        // Non-clock path should advance
        engine.process_event(&make_event("app/data")).await;
        let counter = engine.logical_now().await;
        assert_eq!(counter, 1);
    }

    #[tokio::test]
    async fn test_wall_mode_no_state() {
        let (engine, store, index) = make_engine();
        store_config(&store, &index, "wall");
        let peer_id = test_peer_id_str();

        // Wall mode doesn't store any persistent state
        engine.process_event(&make_event("app/data")).await;
        assert!(index
            .get(&format!("/{}/system/clock/logical", peer_id))
            .is_none());
    }

    #[tokio::test]
    async fn test_hlc_drift_bound() {
        let (engine, store, index) = make_engine();
        store_config(&store, &index, "hlc");
        let peer_id = test_peer_id_str();

        // Store an HLC with a far-future physical time
        let far_future = system_clock_ms() + MAX_HLC_DRIFT_MS + 100_000;
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("logical"), entity_ecf::integer(5)),
            (
                entity_ecf::text("peer"),
                entity_ecf::Value::Bytes(engine.local_peer_id.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("physical"),
                entity_ecf::integer(far_future as i64),
            ),
        ]));
        let path = format!("/{}/system/clock/hlc", peer_id);
        let entity = Entity::new(&path, data).unwrap();
        let hash = store.put(entity).unwrap();
        index.set(&path, hash);

        // Advance: physical should be max(wall, current.physical) = far_future
        // But logical should increment (same physical)
        engine.process_event(&make_event("app/data")).await;
        let hlc = engine.hlc_now().await;
        // Physical stays at far_future (it's already > wall clock)
        assert_eq!(hlc.physical, far_future);
        // Logical increments since physical didn't advance
        assert_eq!(hlc.logical, 6);
    }

    #[test]
    fn test_hlc_local_event_physical_advances() {
        let peer = Hash::compute("test", b"peer");
        // Current HLC is in the past
        let current = HlcValue {
            physical: 1000,
            logical: 5,
            peer,
        };
        let result = hlc_local_event(&current, &peer);
        // Wall clock is definitely > 1000, so physical should advance
        assert!(result.physical > 1000);
        // Logical resets to 0 when physical advances
        assert_eq!(result.logical, 0);
    }

    #[test]
    fn test_hlc_local_event_same_physical() {
        let peer = Hash::compute("test", b"peer");
        // Set physical to far future so wall clock won't exceed it
        let far_future = system_clock_ms() + 1_000_000;
        let current = HlcValue {
            physical: far_future,
            logical: 10,
            peer,
        };
        let result = hlc_local_event(&current, &peer);
        assert_eq!(result.physical, far_future);
        assert_eq!(result.logical, 11);
    }

    /// A peer's pipeline over `store` with the clock engine registered, and
    /// the engine: the road a real write reaches the consumer by.
    fn pipeline_with_engine(
        store: Arc<dyn ContentStore>,
    ) -> (Arc<entity_store::NotifyingLocationIndex>, Arc<ClockEngine>) {
        let index = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(ClockEngine::new(
            store,
            index.clone(),
            Hash::compute("test", b"local-peer"),
            PEER.to_string(),
        ));
        index.register_hook(engine.clone());
        (index, engine)
    }

    /// A peer id a real pipeline accepts as a path's first segment.
    const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn config_at(store: &Arc<dyn ContentStore>, index: &Arc<dyn LocationIndex>, mode: &str) {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("mode"), entity_ecf::text(mode)),
            (entity_ecf::text("wall_clock"), entity_ecf::bool_val(true)),
        ]));
        let path = format!("/{PEER}/system/clock/config");
        let hash = store.put(Entity::new(&path, data).unwrap()).unwrap();
        index.set(&path, hash);
    }

    fn logical_path() -> String {
        format!("/{PEER}/system/clock/logical")
    }

    /// ⛔ **An awaited write over an unreadable clock counter halts the
    /// cascade `500 storage_error`, and the counter is NOT rewritten from
    /// zero** (step 4). Before: the engine read the unreadable counter as
    /// none, restarted at zero and bound `counter: 1` over the stored 7.
    /// Driven through a real `NotifyingLocationIndex` write, so the row sees
    /// the call site, not the read.
    #[tokio::test]
    async fn an_awaited_write_over_an_unreadable_counter_halts_and_keeps_the_counter() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let (index, engine) = pipeline_with_engine(store.clone());
        let as_index: Arc<dyn LocationIndex> = index.clone();
        config_at(&store, &as_index, "logical");
        let seven = store
            .put(Entity::new(&logical_path(), logical_data(7)).unwrap())
            .unwrap();
        index.set(&logical_path(), seven);

        // Control: a readable counter advances 7 → 8 on an awaited write.
        let first = index
            .set_async(
                &format!("/{PEER}/app/a"),
                Hash::compute("t", b"a"),
                ExecutionContext::default(),
            )
            .await;
        assert!(first.is_complete(), "control: {first:?}");
        assert_eq!(engine.logical_now().await, 8, "control: the clock advanced");

        let eight = index.get(&logical_path()).unwrap();
        cold.make_unreadable(eight);
        let second = index
            .set_async(
                &format!("/{PEER}/app/b"),
                Hash::compute("t", b"b"),
                ExecutionContext::default(),
            )
            .await;
        assert!(
            second.binding_committed,
            "a halt never reverses the binding"
        );
        let errored: Vec<_> = second
            .consumers_errored
            .iter()
            .map(|h| (h.consumer_name.as_str(), h.error_code, h.wire_code.as_str()))
            .collect();
        assert_eq!(
            errored,
            vec![("clock/advance", 500, "storage_error")],
            "an unreadable counter must halt the advance, not restart it"
        );
        assert_eq!(
            index.get(&logical_path()),
            Some(eight),
            "the counter was rewritten from zero"
        );
    }

    /// ⛔ **The broadcast road (`process_event`) is the awaited advance: over a
    /// counter this peer cannot read it halts, and the counter is kept**
    /// (step 5 (c)). Before: it ran the synchronous form, which read the
    /// unreadable counter as none and bound `counter: 1` over the stored 8.
    #[tokio::test]
    async fn the_broadcast_road_over_an_unreadable_counter_keeps_the_counter() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = ClockEngine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            Hash::compute("test", b"local-peer"),
            test_peer_id_str(),
        );
        store_config(&store, &index, "logical");
        let path = format!("/{}/system/clock/logical", test_peer_id_str());
        let seven = store
            .put(Entity::new(&path, logical_data(7)).unwrap())
            .unwrap();
        index.set(&path, seven);

        // Control: a readable counter advances 7 → 8.
        engine.process_event(&make_event("app/a")).await;
        assert_eq!(engine.logical_now().await, 8, "control: the clock advanced");

        let eight = index.get(&path).unwrap();
        cold.make_unreadable(eight);
        engine.process_event(&make_event("app/b")).await;
        assert_eq!(
            index.get(&path),
            Some(eight),
            "an unreadable counter was restarted from zero"
        );
    }

    /// The awaited form advances as the synchronous one does, in every mode,
    /// and publishes the state it left on the context.
    #[tokio::test]
    async fn the_awaited_advance_is_the_synchronous_advance() {
        for mode in ["logical", "vector", "hlc"] {
            let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let (index, engine) = pipeline_with_engine(store.clone());
            let as_index: Arc<dyn LocationIndex> = index.clone();
            config_at(&store, &as_index, mode);
            let _ = index
                .set_async(
                    &format!("/{PEER}/app/a"),
                    Hash::compute("t", b"a"),
                    ExecutionContext::default(),
                )
                .await;
            index.set(&format!("/{PEER}/app/b"), Hash::compute("t", b"b"));
            assert_eq!(engine.read_logical_counter(), 2, "{mode}: one per road");
            if mode == "vector" {
                let peer_key = engine.local_peer_id.to_string();
                assert_eq!(engine.read_vector_entries().get(&peer_key), Some(&2));
            }
            if mode == "hlc" {
                assert!(engine.read_hlc().physical > 0, "{mode}");
            }
        }
    }
}

//! `local/files` handler — read, write, list, delete, watch.
//!
//! Spec: DOMAIN-LOCAL-FILES v1.2 §3–§4.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::EntityUri;
use entity_handler::{
    error_entity, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
};
use entity_store::{ContentStore, LocationIndex, StoreError, WritePipeline};

use crate::config::RootMapping;
use crate::operations::{handle_delete, handle_list, handle_read, handle_watch, handle_write};
use crate::types::RootConfigData;

pub use crate::types::HANDLER_PATTERN;
pub(crate) const CONFIG_PATH_PREFIX: &str = "system/config/local/files/";

/// `local/files` handler. Owns the in-memory `RootMapping` map and a
/// reference to the watcher registry. The handler is constructed once
/// and registered at peer build; roots are loaded from configs in the
/// tree (`Load`) or added imperatively (`add_root`).
pub struct LocalFilesHandler {
    pub(crate) qualified_pattern: String,
    pub(crate) local_peer_id: String,
    pub(crate) content_store: Arc<dyn ContentStore>,
    pub(crate) location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler writes through ([`Self::with_pipeline`]).
    /// `None` only for a handler built with [`Self::new`] alone, which writes
    /// through the synchronous writes until step 5 deletes them.
    pub(crate) pipeline: Option<Arc<dyn WritePipeline>>,
    pub(crate) roots: Arc<RwLock<HashMap<String, RootMapping>>>,
    pub(crate) watchers: Arc<RwLock<HashMap<String, crate::watcher::Watcher>>>,
    /// v1.3 §10.2 L7 stat-cache — shared between reverse-write
    /// circuit breaker and watcher fast-path. Single cache per handler
    /// instance so a watcher-driven cache entry suppresses the
    /// reverse-write rechunk on the loop-back path and vice versa.
    pub(crate) stat_cache: Arc<crate::stat_cache::StatCache>,
}

impl LocalFilesHandler {
    pub fn new(
        local_peer_id: impl Into<String>,
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
    ) -> Self {
        let pid = local_peer_id.into();
        let qualified = format!("/{}/{}", pid, HANDLER_PATTERN);
        Self {
            qualified_pattern: qualified,
            local_peer_id: pid,
            content_store,
            location_index,
            pipeline: None,
            roots: Arc::new(RwLock::new(HashMap::new())),
            watchers: Arc::new(RwLock::new(HashMap::new())),
            stat_cache: Arc::new(crate::stat_cache::StatCache::new()),
        }
    }

    /// ⭐ Write through the awaited write pipeline (PLAN-2026-11-18-a step 4):
    /// the handler's binds and unbinds, and the watcher's flushes. A write
    /// that does not land answers its refusal's own pair, never a result
    /// naming a path nothing is bound at. The pipeline is also the index
    /// this handler reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.location_index = pipeline.clone();
        self.pipeline = Some(pipeline);
        self
    }

    /// Where this handler's tree writes go.
    pub(crate) fn writes(&self) -> crate::writes::TreeWrites {
        crate::writes::TreeWrites {
            index: self.location_index.clone(),
            pipeline: self.pipeline.clone(),
        }
    }

    /// [`Self::add_root`] through the awaited write: `Err` when the config
    /// entity was not stored or its binding did not land (the mapping is
    /// then not added, so the in-memory roots never name a config the tree
    /// does not hold).
    pub async fn add_root_async(&self, name: &str, cfg: RootConfigData) -> Result<(), String> {
        let previous = self.insert_root(name, &cfg)?;
        let persisted = async {
            let entity = cfg.to_entity()?;
            let hash = self
                .content_store
                .put(entity)
                .map_err(|e| format!("store config entity: {e}"))?;
            let path = format!("/{}/{}{}", self.local_peer_id, CONFIG_PATH_PREFIX, name);
            self.writes().bind(&path, hash).await.map_err(|cascade| {
                let why = cascade
                    .consumers_halted
                    .first()
                    .or(cascade.consumers_errored.first())
                    .map(|h| format!("{} ({})", h.error_message, h.wire_code))
                    .unwrap_or_else(|| "refused".to_string());
                format!("bind config entity at {path}: {why}")
            })
        }
        .await;
        if persisted.is_err() {
            // The tree does not hold this config: the roots go back to what
            // they were, so a restart and this session agree.
            let mut roots = self.roots.write().unwrap();
            match previous {
                Some(previous) => roots.insert(name.to_string(), previous),
                None => roots.remove(name),
            };
        }
        persisted
    }

    /// Insert the mapping `cfg` describes, refused when its prefix overlaps
    /// another root's; the mapping it replaced, if any. Shared by both
    /// `add_root` forms.
    fn insert_root(&self, name: &str, cfg: &RootConfigData) -> Result<Option<RootMapping>, String> {
        let mapping = RootMapping::from_config(name.to_string(), cfg)?;
        let mut roots = self.roots.write().unwrap();
        for (_, existing) in roots.iter() {
            if existing.name == name {
                continue;
            }
            if mapping.prefix.starts_with(&existing.prefix)
                || existing.prefix.starts_with(&mapping.prefix)
            {
                return Err(format!(
                    "prefix {:?} overlaps with existing root {:?} ({:?})",
                    mapping.prefix, existing.name, existing.prefix
                ));
            }
        }
        Ok(roots.insert(name.to_string(), mapping))
    }

    /// Add a root mapping, persisting the config entity at
    /// `/{peer_id}/system/config/local/files/{name}`. Rejects overlapping
    /// prefixes.
    ///
    /// step 5 deletes: the synchronous form, whose binding reports nothing;
    /// [`Self::add_root_async`] is the awaited one.
    #[allow(clippy::disallowed_methods)]
    pub fn add_root(&self, name: &str, cfg: RootConfigData) -> Result<(), String> {
        self.insert_root(name, &cfg)?;

        let entity = cfg.to_entity()?;
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| format!("store config entity: {e}"))?;
        let path = format!("/{}/{}{}", self.local_peer_id, CONFIG_PATH_PREFIX, name);
        self.location_index.set(&path, hash);
        Ok(())
    }

    /// Start the filesystem watcher for `root_name`. Idempotent — replaces
    /// any existing watcher for that name. Returns Err if the root is not
    /// registered. Public so peer startup (after `load`) can wire watchers
    /// for rehydrated roots without dispatching an `EXECUTE local/files
    /// watch` (v1.3 §10.2 auto-start SHOULD).
    pub fn start_watcher(&self, root_name: &str, debounce_ms: u64) -> Result<(), String> {
        let root = self
            .roots
            .read()
            .unwrap()
            .get(root_name)
            .cloned()
            .ok_or_else(|| format!("root {root_name:?} not registered"))?;
        let watcher = crate::watcher::Watcher::start_writes(
            root,
            debounce_ms,
            self.content_store.clone(),
            self.writes(),
            self.local_peer_id.clone(),
            self.stat_cache.clone(),
        )
        .map_err(|e| format!("start watcher: {e}"))?;
        let mut ws = self.watchers.write().unwrap();
        if let Some(old) = ws.remove(root_name) {
            old.stop();
        }
        ws.insert(root_name.to_string(), watcher);
        Ok(())
    }

    /// Rebuild root-mapping in-memory state from tree configs at
    /// `system/config/local/files/*`. Idempotent. Called once at peer
    /// startup after the content store and location index are populated
    /// (`GUIDE-RESTART-AND-PERSISTENCE.md` §3 RE-1).
    ///
    /// **v1.3 §10.2 auto-start SHOULD**: after rehydrating roots,
    /// auto-start a watcher for each one (default debounce). Without
    /// this, persisted roots are visible to read/write/list/delete but
    /// disk→tree edits never propagate — a silent-failure mode for sync
    /// deployments that the v1.3 §10.1 conditional-MUST closes on
    /// freshly-registered roots but not on rehydrated ones. Watcher
    /// startup failures are logged-not-fatal: the root mapping itself
    /// loaded fine, only the observability path is degraded.
    //
    // step 5: called once from the synchronous peer startup (`PeerBuilder::
    // build`), so its reads are the synchronous ones and it FAILS OPEN: a root
    // config whose body cannot be read is skipped (that root is not served,
    // with no error). [`Self::load_async`] is the honest form, for a startup
    // that can wait.
    #[allow(clippy::disallowed_methods)]
    pub fn load(&self) {
        let prefix = format!("/{}/{}", self.local_peer_id, CONFIG_PATH_PREFIX);
        let mut loaded = 0;
        for entry in self.location_index.list(&prefix) {
            let ent = self.content_store.get(&entry.hash);
            loaded += self.rehydrate(&prefix, &entry.path, ent.as_ref());
        }
        self.after_load(loaded);
    }

    /// [`Self::load`] through the reads that wait and fail. ⛔ **`Err` when the
    /// config listing or a config body could not be read** — never a root
    /// silently not served (§6.7.6: a failed read is not absence). The roots
    /// read before the failure stay loaded; the caller refuses the startup or
    /// retries.
    pub async fn load_async(&self) -> Result<usize, StoreError> {
        let prefix = format!("/{}/{}", self.local_peer_id, CONFIG_PATH_PREFIX);
        let mut loaded = 0;
        for entry in entity_store::scan_all(self.location_index.as_ref(), &prefix).await? {
            if config_name(&prefix, &entry.path).is_none() {
                continue;
            }
            let ent = self.content_store.load(&entry.hash).await?;
            loaded += self.rehydrate(&prefix, &entry.path, ent.as_ref());
        }
        self.after_load(loaded);
        Ok(loaded)
    }

    /// One config binding at `path`, read as `ent`: the root it rehydrates
    /// (1) or nothing (0). The one decision both `load` forms make.
    fn rehydrate(&self, prefix: &str, path: &str, ent: Option<&entity_entity::Entity>) -> usize {
        let Some(rel) = config_name(prefix, path) else {
            return 0;
        };
        let Some(ent) = ent else {
            return 0;
        };
        if ent.entity_type != crate::types::TYPE_ROOT_CONFIG {
            return 0;
        }
        let cfg = match RootConfigData::from_entity(ent) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(name = rel, error = %e, "skip malformed root config");
                return 0;
            }
        };
        let mapping = match RootMapping::from_config(rel.to_string(), &cfg) {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(name = rel, error = %e, "skip root");
                return 0;
            }
        };
        self.roots.write().unwrap().insert(rel.to_string(), mapping);
        1
    }

    fn after_load(&self, loaded: usize) {
        if loaded > 0 {
            tracing::info!(loaded, "local-files: rehydrated roots from tree");
            // v1.3 §10.2 auto-start SHOULD. Snapshot names then start
            // watchers — start_watcher takes its own lock.
            let names: Vec<String> = self.roots.read().unwrap().keys().cloned().collect();
            for name in names {
                match self.start_watcher(&name, 2000) {
                    Ok(()) => tracing::info!(root = name, "watcher auto-started"),
                    Err(e) => tracing::warn!(root = name, error = %e, "watcher auto-start failed"),
                }
            }
        }
    }

    /// Look up the root mapping that owns `bare_tree_path` — longest-prefix
    /// match across the configured roots.
    pub(crate) fn find_root_mapping(&self, bare_tree_path: &str) -> Option<RootMapping> {
        let roots = self.roots.read().unwrap();
        let mut best: Option<&RootMapping> = None;
        for (_, m) in roots.iter() {
            if bare_tree_path.starts_with(&m.prefix)
                && best.is_none_or(|b| m.prefix.len() > b.prefix.len())
            {
                best = Some(m);
            }
        }
        best.cloned()
    }

    pub(crate) fn qualified(&self, bare_path: &str) -> String {
        format!("/{}/{}", self.local_peer_id, bare_path)
    }
}

/// The root name a binding under the config prefix names, or `None` for the
/// watcher-config subnamespace (`system/config/local/files/watch/*`).
fn config_name<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
    let rel = path.strip_prefix(prefix)?;
    (!rel.is_empty() && !rel.contains('/')).then_some(rel)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for LocalFilesHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "read" => Ok(handle_read(self, ctx).await),
            "write" => Ok(handle_write(self, ctx).await),
            "list" => Ok(handle_list(self, ctx).await),
            "delete" => Ok(handle_delete(self, ctx).await),
            "watch" => Ok(handle_watch(self, ctx).await),
            other => Ok(unsupported_operation(&format!(
                "local/files does not support {other}"
            ))),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "local-files"
    }

    fn operations(&self) -> &[&str] {
        &["read", "write", "list", "delete", "watch"]
    }

    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        // §3.1: four grants — tree get/put on local/files/*, subscription
        // subscribe/unsubscribe, content ingest/get, tree put on
        // system/content/descriptor/* (gated per-root by publish_descriptors).
        Some(vec![
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["local/files/*".into()]),
                operations: IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/subscription".into()]),
                resources: PathScope::new(vec!["local/files/*".into()]),
                operations: IdScope::new(vec!["subscribe".into(), "unsubscribe".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/content".into()]),
                resources: PathScope::new(vec!["system/content".into()]),
                operations: IdScope::new(vec!["ingest".into(), "get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["system/content/descriptor/*".into()]),
                operations: IdScope::new(vec!["put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ])
    }
}

// ---------------------------------------------------------------------------
// Shared response helpers
// ---------------------------------------------------------------------------

pub(crate) fn bad_request(code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(STATUS_BAD_REQUEST, error_entity(code, message))
}

/// §3.3's 501 row (0.8.2.7): a handler IS registered at the path and does not
/// implement the named operation. Takes no `code` — the default is mandatory
/// for the generic case and the unit of conformance is the code SLOT, so there
/// is exactly one spelling and a caller cannot supply a synonym.
pub(crate) fn unsupported_operation(message: &str) -> HandlerResult {
    HandlerResult::error(
        STATUS_NOT_SUPPORTED,
        error_entity("unsupported_operation", message),
    )
}

pub(crate) fn not_found(code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(STATUS_NOT_FOUND, error_entity(code, message))
}

pub(crate) fn forbidden(code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(STATUS_FORBIDDEN, error_entity(code, message))
}

/// Extract the bare (peer-stripped) target tree path from the handler
/// context's `resource_target`. Returns `Err` when no resource is set.
// result_large_err: the Err IS the ready-to-return HandlerResult (an
// Entity-carrying 4xx) — boxing it would churn every `?` call site.
#[allow(clippy::result_large_err)]
pub(crate) fn resource_bare_path(
    ctx: &HandlerContext,
    local_peer_id: &str,
) -> Result<String, HandlerResult> {
    // §3.3 + §5.2's subject rule (0.8.2.20). `targets.first()` was the
    // `F68`/`CP-12a` bypass at this handler: a caller-excluded target is
    // skipped by `check_resource_scope` and then read here.
    let target = entity_handler::require_single_resource_path(
        ctx.resource_target.as_ref(),
        local_peer_id,
        "system/local-files (the file path)",
    )?;
    Ok(EntityUri::strip_peer_prefix(&target).to_string())
}

//! Incremental trie root tracker — EXTENSION-TREE §3.4.
//!
//! A synchronous emit pathway consumer (SYSTEM-COMPOSITION §2.2, position 6)
//! that maintains trie root hashes for configured prefixes. For each enabled
//! `system/tree/tracking-config` entity, the tracker reflects every tree
//! mutation under the config's prefix into a stored trie, writing the current
//! root hash to `system/tree/root/{prefix}`.
//!
//! Self-guard: mutations at or under `system/tree/root` are ignored to prevent
//! recursive updates when the tracker itself writes root hashes.
//!
//! Feedback-loop guard: writes tagged with a handler pattern whose output
//! *describes* trie state rather than contributing content (the published-root
//! publisher, the history transition recorder) are ignored too — see
//! [`is_feedback_loop_handler`].
//!
//! Config hot-reload: writes to `system/tree/tracking-config/*` trigger an
//! initial build (or clear) for the affected prefix.

use std::sync::{Arc, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, ExecutionContext, SyncTreeHook, TreeChangeEvent, WritePipeline};

use crate::trie;

/// A decoded `system/tree/tracking-config` entry.
#[derive(Debug, Clone)]
struct TrackingConfig {
    /// Bare prefix (relative to the peer), MUST end with `/`. The value `"/"`
    /// designates the universal tree root (EXTENSION-TREE §3.4.1a).
    prefix: String,
    enabled: bool,
}

/// `handler_pattern` tag the published-root publisher stamps on its own tree
/// writes so this tracker can skip them ([`is_feedback_loop_handler`]).
///
/// The publisher binds its manifest at `system/peer/published-root` and its
/// signature at `system/signature/{hex}` — both inside a `system/`-or-universal
/// tracked prefix. Untagged, the publisher's own write advances the trie root,
/// which fires the publisher again; Go measured that runaway at ~55 publishes/s
/// with no external traffic.
pub const PUBLISHED_ROOT_HANDLER_PATTERN: &str = "system/peer/published-root";

/// Bound on [`RootTrackerEngine::apply_event`]'s CAS-retry loop.
///
/// Each losing attempt means another thread's cascade advanced this prefix's
/// root in between our read and our write, so the bound is really a bound on
/// simultaneous writers to one prefix; realistic contention resolves in one or
/// two attempts. Exhaustion is NOT a silent give-up — it halts the cascade, so
/// the writer learns its write is not in the root instead of the peer serving a
/// root that quietly lost it.
const MAX_ROOT_CAS_RETRIES: usize = 64;

/// Does `pattern` name a sync-hook consumer whose writes inside a tracked
/// prefix would loop the trie-root → consumer → trie-root cycle?
///
/// The set is intentionally narrow: only consumers whose output *describes*
/// trie state (published-root manifests + signatures, history transitions)
/// belong here, never consumers that contribute user content. Two concrete
/// cycles it breaks, both of which only reach far enough to bite once a
/// tracked prefix is wide enough to contain `system/` (the universal prefix
/// `"/"` always is):
///
/// - publisher writes published-root → trie root advances → publisher fires
///   again (needs no history at all);
/// - tracker writes the tracked root → history records that write under
///   `system/history/` → trie root advances → history records that … (runs
///   with no publisher in the picture).
///
/// Matches `entity-core-go`'s `isFeedbackLoopHandler` (`core/tree/root_tracker.go`).
pub fn is_feedback_loop_handler(pattern: &str) -> bool {
    matches!(pattern, PUBLISHED_ROOT_HANDLER_PATTERN | "system/history")
}

/// A configured prefix resolved to absolute (`ENTITY-CORE-PROTOCOL` §5.4,
/// REVISION §1's *Prefix convention*): a peer-relative `project/` means
/// `/{local}/project/`; an absolute prefix is itself, in whatever namespace it
/// names. `"/"` is the universal tree — every namespace this peer holds.
pub fn absolute_prefix(prefix: &str, local_peer_id: &str) -> String {
    if prefix.starts_with('/') {
        prefix.to_string()
    } else {
        format!("/{}/{}", local_peer_id, prefix)
    }
}

/// `normalize_prefix_key(prefix)` (REVISION 3.17 DRAFT 3 H-5 rule 3, defined in
/// `EXTENSION-TREE` §3.4.1): resolve to absolute, **then** strip the leading and
/// trailing `/`. `"project/"` → `"{local}/project"`; `"/{X}/data/"` →
/// `"{X}/data"`; `"/"` → `""`.
///
/// ⛔ **Keyed by the ABSOLUTE prefix, never as written.** Stripping first put a
/// peer-relative `{X}/data/` (= `/{local}/{X}/data/`) and an absolute
/// `/{X}/data/` at one storage path (cut B B-4). This is the one statement of
/// the key: the tracker, the revision engine and `tree:snapshot`'s tracked-root
/// lookup all call it.
pub fn normalize_prefix_key(prefix: &str, local_peer_id: &str) -> String {
    absolute_prefix(prefix, local_peer_id)
        .trim_matches('/')
        .to_string()
}

/// §3.4.1's storage path for a tracked prefix: `system/tree/root/{P}` in this
/// peer's namespace, `P` = [`normalize_prefix_key`], and the un-suffixed
/// `system/tree/root` for `"/"`.
pub fn root_storage_path(prefix: &str, local_peer_id: &str) -> String {
    let key = normalize_prefix_key(prefix, local_peer_id);
    if key.is_empty() {
        format!("/{}/system/tree/root", local_peer_id)
    } else {
        format!("/{}/system/tree/root/{}", local_peer_id, key)
    }
}

/// §3.4.1a / H-5 rule 4: a tracked prefix ends with `/` (`"/"` included), so
/// `/{p}` and `/{p}/` never both name a tracked root. Checked where a prefix is
/// configured — `tree:put` of a tracking-config, REVISION's `config` — and
/// refused there with `400 invalid_params`.
pub fn valid_tracking_prefix(prefix: &str) -> bool {
    prefix.ends_with('/')
}

/// Build a `system/tree/tracking-config` entity for `prefix` (which MUST end
/// with `/`; `"/"` is the universal tree root per §3.4.1a).
pub fn tracking_config_entity(prefix: &str, enabled: bool) -> Option<Entity> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("enabled"), entity_ecf::bool_val(enabled)),
        (entity_ecf::text("prefix"), entity_ecf::text(prefix)),
    ]));
    Entity::new("system/tree/tracking-config", data).ok()
}

/// ⛔ **The roots this peer's tracker COMPUTED, per storage path** (arch `-24-c`
/// G-24a-2: *"a peer signs, serves under closure, or builds on as its own root
/// only a root it computed"*).
///
/// `system/tree/root/{P}` is a tree path like any other, and whoever holds `put`
/// over it may bind there. A binding the tracker did not write is data from its
/// writer: the publisher must not sign it, the tracker must not build on it, and
/// a consumer reading the path for "this peer's root" must not take it. Every
/// one of them asks this, so the question is stated once.
///
/// ⚠ **Keyed by STORAGE path** (`root_storage_path`), never by a prefix's
/// spelling: `system/` and `/{peer}/system/` share one path, and keyed by
/// spelling each one's write would read as foreign to the other (go `629c713a`).
///
/// ⚠ **A small window, not one value**: concurrent writes each compute a root,
/// and one that loses its CAS is still one this peer computed; a later event
/// for it must not read as foreign and trigger a repair.
#[derive(Debug, Default)]
pub struct OwnRoots {
    by_path: std::sync::Mutex<std::collections::HashMap<String, std::collections::VecDeque<Hash>>>,
}

impl OwnRoots {
    const WINDOW: usize = 16;

    /// Record `root` as computed here for `storage_path`, BEFORE it is bound: a
    /// consumer fires inside the write's cascade, before the write returns.
    pub fn note(&self, storage_path: &str, root: Hash) {
        let mut by_path = self.by_path.lock().unwrap();
        let roots = by_path.entry(storage_path.to_string()).or_default();
        if roots.contains(&root) {
            return;
        }
        if roots.len() == Self::WINDOW {
            roots.pop_front();
        }
        roots.push_back(root);
    }

    /// Did this peer's tracker compute `root` for `storage_path`?
    pub fn holds(&self, storage_path: &str, root: &Hash) -> bool {
        self.by_path
            .lock()
            .unwrap()
            .get(storage_path)
            .is_some_and(|roots| roots.contains(root))
    }

    /// `bound` at `storage_path`, if it is a root this peer computed.
    pub fn own(&self, storage_path: &str, bound: Option<Hash>) -> Option<Hash> {
        bound.filter(|h| self.holds(storage_path, h))
    }
}

pub struct RootTrackerEngine {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn WritePipeline>,
    local_peer_id: String,
    /// Pre-computed prefix `/{peer_id}/system/tree/root/` for the self-guard
    /// check and for writing root entries.
    root_path_prefix: String,
    /// Pre-computed `/{peer_id}/system/tree/root` — the §3.4.1 storage path for
    /// the universal prefix, and the exact-match half of the self-guard (it has
    /// no trailing `/`, so `root_path_prefix` alone would not catch it).
    root_path_exact: String,
    /// Pre-computed prefix `/{peer_id}/system/tree/tracking-config/` for
    /// the config-change branch.
    config_path_prefix: String,
    /// Cached enabled configs. Refreshed at bootstrap and on every event under
    /// `config_path_prefix`. The per-put hot path reads this cache instead of
    /// scanning + decoding the location index on every tree mutation.
    cached_configs: RwLock<Vec<TrackingConfig>>,
    own: Arc<OwnRoots>,
}

impl RootTrackerEngine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let root_path_exact = format!("/{}/system/tree/root", &local_peer_id);
        let root_path_prefix = format!("{}/", &root_path_exact);
        let config_path_prefix = format!("/{}/system/tree/tracking-config/", &local_peer_id);
        Self {
            content_store,
            location_index,
            local_peer_id,
            root_path_prefix,
            root_path_exact,
            config_path_prefix,
            cached_configs: RwLock::new(Vec::new()),
            own: Arc::new(OwnRoots::default()),
        }
    }

    /// Record what this tracker computes in `own`, shared with the consumers
    /// that must take only a root this peer computed (the publisher, revision
    /// auto-versioning, the snapshot fast path).
    pub fn with_own_roots(mut self, own: Arc<OwnRoots>) -> Self {
        self.own = own;
        self
    }

    /// The record of what this tracker computed.
    pub fn own_roots(&self) -> Arc<OwnRoots> {
        self.own.clone()
    }

    /// Did this tracker compute `root` for `bare_prefix`?
    pub fn wrote(&self, bare_prefix: &str, root: &Hash) -> bool {
        self.own.holds(&self.qualified_root_path(bare_prefix), root)
    }

    /// The tracked root for `bare_prefix` **only if this tracker computed it**:
    /// a binding someone else wrote there is `None`, never this peer's root.
    pub async fn own_root_async(
        &self,
        bare_prefix: &str,
    ) -> Result<Option<Hash>, entity_store::StoreError> {
        let path = self.qualified_root_path(bare_prefix);
        Ok(self
            .own
            .own(&path, self.location_index.lookup(&path).await?))
    }

    /// Scan existing tracking configs and rebuild tries for all enabled
    /// prefixes. Called once at peer startup.
    ///
    /// Through reads that wait and fail and writes that
    /// wait. ⛔ **`Err` when a config or the index could not be read**: a config
    /// skipped as unreadable leaves its prefix untracked with nothing said.
    pub async fn bootstrap_async(&self) -> Result<(), entity_store::StoreError> {
        let configs = self.load_all_configs_async().await?;
        tracing::info!(
            peer_id = %self.local_peer_id,
            configs = configs.len(),
            "[root-tracker] bootstrap"
        );
        for cfg in &configs {
            if cfg.enabled {
                self.rebuild_prefix_async(&cfg.prefix)
                    .await
                    .map_err(TrackError::into_store_error)?;
            }
        }
        *self.cached_configs.write().unwrap() = configs;
        Ok(())
    }

    /// Through `scan_all` and `load`: a config the
    /// index lists and the store cannot read is `Err`, never skipped. A body
    /// not held is skipped, as the synchronous form skips it.
    async fn load_all_configs_async(
        &self,
    ) -> Result<Vec<TrackingConfig>, entity_store::StoreError> {
        let entries =
            entity_store::scan_all(self.location_index.as_ref(), &self.config_path_prefix).await?;
        let mut configs = Vec::new();
        for e in entries {
            if let Some(entity) = self.content_store.load(&e.hash).await? {
                configs.extend(decode_tracking_config(&entity));
            }
        }
        Ok(configs)
    }

    /// The storage path for `prefix`'s tracked root ([`root_storage_path`]).
    pub fn qualified_root_path(&self, prefix: &str) -> String {
        root_storage_path(prefix, &self.local_peer_id)
    }

    /// The absolute prefix events under `prefix` are matched against and trie
    /// keys are relative to ([`absolute_prefix`]). Always ends with `/`, which
    /// §3.3a requires.
    ///
    /// **This is EXTENSION-TREE §3.3's `absolute_prefix`** — the operand trie
    /// keys are relative to, and therefore exactly what a published root must
    /// declare in its §3.3a `prefix` field. It is public for that one caller:
    /// a publisher that derived the declaration any other way could drift from
    /// the trim actually applied.
    ///
    /// ⛔ **`"/"` is the universal tree** (§3.3; REVISION 3.17 DRAFT 3 H-5/H-6):
    /// the trim is a no-op, every namespace this peer holds is tracked, and
    /// keys stay fully qualified (`{peer}/system/…`). Until cut B this tracker
    /// read `"/"` as `/{local}/` — keys peer-stripped, foreign namespaces
    /// untracked — and stored it at the universal path anyway, so the key space
    /// and the storage key named two different prefixes. The peer-subtree shape
    /// is spelled `/{local}/`, and is stored at `system/tree/root/{local}`.
    pub fn qualified_bare_prefix(&self, prefix: &str) -> String {
        absolute_prefix(prefix, &self.local_peer_id)
    }

    /// Read the currently tracked root hash for a prefix, if any.
    ///
    /// The binding at `system/tree/root/{prefix}` points directly at the
    /// root trie node's content hash — no wrapper entity
    /// (EXTENSION-TREE §3.4.1 + TREE-ROOT-PATH-AMBIGUITY.md direct-binding).
    ///
    /// Through the index read that waits and fails:
    /// `Err` is never *no root tracked*.
    pub async fn tracked_root_async(
        &self,
        bare_prefix: &str,
    ) -> Result<Option<Hash>, entity_store::StoreError> {
        self.location_index
            .lookup(&self.qualified_root_path(bare_prefix))
            .await
    }

    /// Is `path` one of this tracker's own output bindings? Both the
    /// un-suffixed universal path and the `{prefix}`-suffixed ones.
    fn is_self_path(&self, path: &str) -> bool {
        path == self.root_path_exact || path.starts_with(&self.root_path_prefix)
    }

    /// The events this tracker never reflects: its own output, and writes of a
    /// feedback-loop handler (one rule, both forms).
    fn skips(&self, event: &TreeChangeEvent) -> bool {
        if self.is_self_path(&event.path) {
            return true;
        }
        // Break the feedback cycles a wide tracked prefix opens up: a consumer
        // that writes *about* the tree from inside the tracked prefix would
        // otherwise advance the root and re-trigger itself. See
        // `is_feedback_loop_handler`.
        event
            .context
            .as_ref()
            .and_then(|c| c.handler_pattern.as_deref())
            .is_some_and(is_feedback_loop_handler)
    }

    /// The enabled configs the hot path reflects, from the cache. Scoped so
    /// the read lock is not held while a write re-enters this hook.
    fn enabled_configs(&self) -> Vec<TrackingConfig> {
        self.cached_configs
            .read()
            .unwrap()
            .iter()
            .filter(|c| c.enabled)
            .cloned()
            .collect()
    }

    /// Bind the trie root hash directly at `system/tree/root/{prefix}`.
    /// No wrapper: the binding is the trie root node's content hash.
    ///
    /// Through the awaited write. ⛔ **A root
    /// write the pipeline refused is `Err`**: the tracked root would otherwise
    /// silently stay behind the index. A halt of the root write's own chain is
    /// that write's, and is not this tracker's answer.
    async fn store_tracked_root_async(
        &self,
        bare_prefix: &str,
        root_hash: Hash,
        ctx: &ExecutionContext,
    ) -> Result<(), TrackError> {
        let path = self.qualified_root_path(bare_prefix);
        self.own.note(&path, root_hash);
        let cascade = self
            .location_index
            .set_async(&path, root_hash, ctx.clone())
            .await;
        TrackError::unless_committed(cascade)
    }

    /// Through the awaited write; a refused
    /// unbind is `Err`, as [`Self::store_tracked_root_async`] says why.
    async fn remove_tracked_root_async(
        &self,
        bare_prefix: &str,
        ctx: &ExecutionContext,
    ) -> Result<(), TrackError> {
        let path = self.qualified_root_path(bare_prefix);
        let (_, cascade) = self.location_index.remove_async(&path, ctx.clone()).await;
        TrackError::unless_committed(cascade)
    }

    /// The bindings a full rebuild of `qualified` indexes, relative to it,
    /// without the tracker's own output paths (circular inclusion).
    fn bindings_under(
        &self,
        qualified: &str,
        entries: Vec<entity_store::LocationEntry>,
    ) -> std::collections::BTreeMap<String, Hash> {
        let mut bindings = std::collections::BTreeMap::new();
        for e in entries {
            if self.is_self_path(&e.path) {
                continue;
            }
            bindings.insert(e.path[qualified.len()..].to_string(), e.hash);
        }
        bindings
    }

    /// Full rebuild of the trie for `bare_prefix` from the current bindings
    /// in the location index. Used on config creation and startup discovery.
    ///
    /// Through `scan_all` and the awaited write: an
    /// index that could not be listed to the end is `Err`, never a rebuild
    /// over the part that was read.
    ///
    /// The root binds with no context, as the synchronous rebuild's plain
    /// `set` binds it, inside a cascade or not.
    /// The root of `bare_prefix` built from the live tree, with `event` applied
    /// on top so the answer does not depend on whether its binding is visible
    /// to the scan yet. `None` when the trie cannot be built.
    async fn rebuilt_root_async(
        &self,
        bare_prefix: &str,
        event: &TreeChangeEvent,
    ) -> Result<Option<Hash>, TrackError> {
        let qualified = self.qualified_bare_prefix(bare_prefix);
        let entries = entity_store::scan_all(self.location_index.as_ref(), &qualified)
            .await
            .map_err(TrackError::Storage)?;
        let mut bindings = self.bindings_under(&qualified, entries);
        if let Some(rel) = self.relative_key(bare_prefix, event) {
            match event.new_hash {
                Some(h) => bindings.insert(rel.to_string(), h),
                None => bindings.remove(rel),
            };
        }
        match trie::build_trie(self.content_store.as_ref(), &bindings) {
            Ok(root) => Ok(Some(root)),
            Err(e) => {
                tracing::warn!(prefix = %bare_prefix, error = %e, "[root-tracker] build_trie failed");
                Ok(None)
            }
        }
    }

    async fn rebuild_prefix_async(&self, bare_prefix: &str) -> Result<(), TrackError> {
        let qualified = self.qualified_bare_prefix(bare_prefix);
        let entries = entity_store::scan_all(self.location_index.as_ref(), &qualified)
            .await
            .map_err(TrackError::Storage)?;
        let bindings = self.bindings_under(&qualified, entries);
        match trie::build_trie(self.content_store.as_ref(), &bindings) {
            Ok(root) => {
                tracing::info!(
                    prefix = %bare_prefix,
                    root = %root,
                    bindings = bindings.len(),
                    "[root-tracker] rebuild"
                );
                self.store_tracked_root_async(bare_prefix, root, &ExecutionContext::default())
                    .await
            }
            Err(e) => {
                tracing::warn!(prefix = %bare_prefix, error = %e, "[root-tracker] build_trie failed");
                Ok(())
            }
        }
    }

    /// The trie key `event` moves under `bare_prefix`, or `None` when the
    /// event is not under it.
    fn relative_key<'e>(&self, bare_prefix: &str, event: &'e TreeChangeEvent) -> Option<&'e str> {
        let qualified = self.qualified_bare_prefix(bare_prefix);
        event.path.strip_prefix(qualified.as_str())
    }

    /// The root after `event`, from the root node it starts from.
    ///
    /// With every sub-node the edit descends into read
    /// through `load` (it waits for a node not in memory). ⛔ **A sub-node
    /// that could not be read is `Storage`**, never a branch dropped or the
    /// update refused as a lost race.
    async fn next_root_async(
        &self,
        root: &trie::SnapshotNodeData,
        rel: &str,
        event: &TreeChangeEvent,
    ) -> Result<Hash, TrackError> {
        let store = self.content_store.as_ref();
        let edited = match event.new_hash {
            Some(new) => trie::trie_put_onto_async(store, root, rel, new).await,
            None => trie::trie_remove_onto_async(store, root, rel).await,
        };
        edited.map_err(|e| match e {
            trie::TrieEditError::Storage(e) => TrackError::Storage(e),
            trie::TrieEditError::Failed(m) => TrackError::Lost(m),
        })
    }

    /// Incrementally apply a single tree-change event to the trie for
    /// `bare_prefix`. Returns silently when the event's path is not under
    /// the prefix.
    ///
    /// **The read-modify-write is CAS-guarded, and it has to be.** Phase-1
    /// consumers do NOT run under any cross-thread lock: the pipeline mutates
    /// the inner index and then runs its consumers with nothing held,
    /// so two threads writing two different paths under one tracked prefix run
    /// two cascades — and therefore two copies of this function — in parallel.
    /// Read-`trie_put`-store with a plain `set` is then a textbook lost update:
    /// both threads read root `R0`, both compute `R0 + their own path`, and the
    /// later store silently drops the earlier one's binding. It is **terminal**,
    /// because the live index keeps both paths while the tracked root keeps one
    /// and nothing re-derives the root from the index afterwards — which makes it
    /// data loss in every downstream consumer of the root (the version a write
    /// gets captured in, the published root a follower syncs from).
    ///
    /// `trie_put_with`/`trie_remove_with` are pure functions of `(root, rel, hash)`, so a
    /// CAS miss is repaired by re-reading and recomputing; the retry converges
    /// because each attempt observes a strictly newer root. EXTENSION-REVISION
    /// §6.1 "Contention handling" names CAS+retry as a conformant mechanism.
    /// Exhaustion is reported to the caller rather than swallowed — see
    /// [`Self::on_tree_change_async`].
    ///
    /// Through reads that wait and fail and the awaited
    /// CAS writes. ⛔ **The tracked root and its root node are read through
    /// `lookup` and `load`**: either failing is `Err`, never *no root* — read as
    /// absent, the next root would hold this one binding and drop every other.
    async fn apply_event_async(
        &self,
        bare_prefix: &str,
        event: &TreeChangeEvent,
        ctx: &ExecutionContext,
    ) -> Result<(), TrackError> {
        let Some(rel) = self.relative_key(bare_prefix, event) else {
            return Ok(());
        };
        let path = self.qualified_root_path(bare_prefix);

        for _ in 0..MAX_ROOT_CAS_RETRIES {
            let current_root = self
                .location_index
                .lookup(&path)
                .await
                .map_err(TrackError::Storage)?;
            // ⛔ **Build only on a root this tracker computed** (G-24a-2). The
            // base used to be whatever the path bound, so a `put`-holder's node
            // there became the base of every later root, its entries carried
            // into each one the publisher signed. A base this tracker did not
            // write — or none, after a foreign delete — is replaced by a full
            // rebuild from the live tree.
            let trusted = current_root.is_some_and(|h| self.own.holds(&path, &h));
            let new_root = if trusted {
                let root_node =
                    trie::load_root_node_async(self.content_store.as_ref(), current_root)
                        .await
                        .map_err(TrackError::Storage)?;
                self.next_root_async(&root_node, rel, event).await?
            } else {
                tracing::warn!(
                    path = %path,
                    bound = ?current_root,
                    "[root-tracker] the bound root is not one this tracker computed; rebuilding"
                );
                match self.rebuilt_root_async(bare_prefix, event).await? {
                    Some(root) => root,
                    None => return Ok(()),
                }
            };
            if current_root == Some(new_root) {
                return Ok(());
            }
            self.own.note(&path, new_root);
            let outcome = match current_root {
                Some(expected) => self
                    .location_index
                    .compare_and_swap_async(&path, expected, new_root, ctx.clone())
                    .await
                    .map(|_| ()),
                None => self
                    .location_index
                    .compare_and_create_async(&path, new_root, ctx.clone())
                    .await
                    .map(|_| ()),
            };
            match outcome {
                Ok(()) => {
                    tracing::info!(
                        prefix = %bare_prefix,
                        path = %event.path,
                        root = %new_root,
                        "[root-tracker] update"
                    );
                    return Ok(());
                }
                Err(entity_store::CasError::Mismatch(_))
                | Err(entity_store::CasError::NotFound) => continue,
                // Refused before the write: retrying cannot change it.
                Err(entity_store::CasError::Refused(cascade)) => {
                    return TrackError::unless_committed(*cascade)
                }
            }
        }
        Err(TrackError::Lost(lost_races(&path)))
    }

    /// Through `load` and the awaited writes:
    /// a config body that could not be read is `Err`, and no root moves.
    async fn handle_config_change_async(
        &self,
        event: &TreeChangeEvent,
        ctx: &ExecutionContext,
    ) -> Result<(), TrackError> {
        let previous_cfg = self.load_config(event.previous_hash).await?;
        let new_cfg = self.load_config(event.new_hash).await?;
        for action in config_transition(previous_cfg.as_ref(), new_cfg.as_ref()) {
            match action {
                ConfigAction::Rebuild(prefix) => self.rebuild_prefix_async(&prefix).await?,
                ConfigAction::Clear(prefix) => self.remove_tracked_root_async(&prefix, ctx).await?,
            }
        }
        Ok(())
    }

    async fn load_config(&self, hash: Option<Hash>) -> Result<Option<TrackingConfig>, TrackError> {
        let Some(h) = hash else {
            return Ok(None);
        };
        Ok(self
            .content_store
            .load(&h)
            .await
            .map_err(TrackError::Storage)?
            .as_ref()
            .and_then(decode_tracking_config))
    }

    /// A tracked-root update that failed, as the writer's cascade reports it.
    fn halt(
        &self,
        prefix: &str,
        event: &TreeChangeEvent,
        error: TrackError,
    ) -> entity_store::CascadeHalt {
        tracing::error!(
            prefix = %prefix,
            path = %event.path,
            error = %error,
            "tree: tracked-root update failed — halting cascade"
        );
        let name = self.name().to_string();
        match error {
            // A tracked root that silently lost this write is data loss with no
            // later event to repair it (the last write of a burst has no next
            // event), so the failure is surfaced to the writer rather than
            // logged and dropped.
            TrackError::Lost(e) => entity_store::CascadeHalt {
                consumer_name: name,
                error_code: 500,
                wire_code: "internal_error".to_string(),
                error_message: format!("tracked-root update failed: {}", e),
                is_error: false,
            },
            TrackError::Storage(e) => entity_store::CascadeHalt {
                consumer_name: name,
                error_code: 500,
                wire_code: "storage_error".to_string(),
                error_message: format!("tracked-root update could not read: {e}"),
                is_error: true,
            },
            TrackError::Refused(refusal) => entity_store::CascadeHalt {
                consumer_name: name,
                is_error: true,
                ..refusal
            },
        }
    }
}

/// What a config change does to the tracked roots — **one decision, both
/// forms**.
enum ConfigAction {
    Rebuild(String),
    Clear(String),
}

fn config_transition(
    previous: Option<&TrackingConfig>,
    new: Option<&TrackingConfig>,
) -> Vec<ConfigAction> {
    match (previous, new) {
        (None, Some(cfg)) if cfg.enabled => vec![ConfigAction::Rebuild(cfg.prefix.clone())],
        (Some(prev), Some(cfg)) => {
            if prev.prefix != cfg.prefix {
                // Prefix changed: clear the old root and rebuild for the new one.
                let mut actions = vec![ConfigAction::Clear(prev.prefix.clone())];
                if cfg.enabled {
                    actions.push(ConfigAction::Rebuild(cfg.prefix.clone()));
                }
                actions
            } else if prev.enabled && !cfg.enabled {
                vec![ConfigAction::Clear(cfg.prefix.clone())]
            } else if !prev.enabled && cfg.enabled {
                vec![ConfigAction::Rebuild(cfg.prefix.clone())]
            } else {
                Vec::new()
            }
        }
        // Config removed — clear the tracked root.
        (Some(prev), None) => vec![ConfigAction::Clear(prev.prefix.clone())],
        _ => Vec::new(),
    }
}

fn lost_races(path: &str) -> String {
    format!(
        "tracked root at {} lost {} CAS races — this event is not reflected in the root",
        path, MAX_ROOT_CAS_RETRIES
    )
}

/// Why an awaited tracked-root update did not land.
#[derive(Debug)]
enum TrackError {
    /// A read it rests on failed (`500 storage_error`).
    Storage(entity_store::StoreError),
    /// The pipeline refused the tracked root's own write; its halt.
    Refused(entity_store::CascadeHalt),
    /// The root could not be computed or lost every CAS race.
    Lost(String),
}

impl TrackError {
    fn unless_committed(cascade: entity_store::CascadeResult) -> Result<(), TrackError> {
        if cascade.binding_committed {
            return Ok(());
        }
        let refusal = cascade
            .consumers_halted
            .into_iter()
            .chain(cascade.consumers_errored)
            .next()
            .unwrap_or_else(|| entity_store::CascadeHalt {
                consumer_name: "system".to_string(),
                error_code: 500,
                wire_code: "storage_error".to_string(),
                error_message: "the tracked root's write did not commit".to_string(),
                is_error: true,
            });
        Err(TrackError::Refused(refusal))
    }

    fn into_store_error(self) -> entity_store::StoreError {
        match self {
            TrackError::Storage(e) => e,
            other => entity_store::StoreError::Internal(other.to_string()),
        }
    }
}

impl std::fmt::Display for TrackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrackError::Storage(e) => write!(f, "{e}"),
            TrackError::Refused(h) => {
                write!(f, "{} {}: {}", h.error_code, h.wire_code, h.error_message)
            }
            TrackError::Lost(e) => write!(f, "{e}"),
        }
    }
}

impl SyncTreeHook for RootTrackerEngine {
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> entity_store::PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            // ⛔ **A node someone else bound at a tracked root path is repaired
            // at once** (G-24a-2), so nothing reads it there as this peer's
            // root. The repair write re-enters with a root this tracker
            // computed, and so is not repaired again. ⚠ A DELETE is not
            // repaired here: this tracker's own disable path deletes too, and a
            // foreign delete leaves nothing to mistake for this peer's root —
            // the next event rebuilds from the live tree.
            if self.is_self_path(&event.path) {
                if let Some(bound) = event.new_hash {
                    if !self.own.holds(&event.path, &bound) {
                        for cfg in self.enabled_configs() {
                            if self.qualified_root_path(&cfg.prefix) == event.path {
                                tracing::warn!(
                                    path = %event.path,
                                    bound = %bound,
                                    "[root-tracker] a root this tracker did not compute was \
                                     bound at its path; repairing"
                                );
                                self.rebuild_prefix_async(&cfg.prefix)
                                    .await
                                    .map_err(|e| self.halt(&cfg.prefix, event, e))?;
                            }
                        }
                    }
                }
                return Ok(());
            }
            if self.skips(event) {
                return Ok(());
            }
            if event.path.starts_with(&self.config_path_prefix) {
                // The config is bound whatever its root did (a halt never
                // reverses a binding), so the cache follows it either way.
                let acted = self.handle_config_change_async(event, ctx).await;
                let configs = self
                    .load_all_configs_async()
                    .await
                    .map_err(|e| self.halt("(config)", event, TrackError::Storage(e)))?;
                *self.cached_configs.write().unwrap() = configs;
                return acted.map_err(|e| self.halt("(config)", event, e));
            }
            for cfg in self.enabled_configs() {
                self.apply_event_async(&cfg.prefix, event, ctx)
                    .await
                    .map_err(|e| self.halt(&cfg.prefix, event, e))?;
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        "tree/root-tracker"
    }

    fn handler_pattern(&self) -> &str {
        "system/tree"
    }
}

// ---------------------------------------------------------------------------
// Entity encoders / decoders
// ---------------------------------------------------------------------------

/// The type a tracking-config is bound as.
pub const TYPE_TRACKING_CONFIG: &str = "system/tree/tracking-config";

/// A tracking-config's `prefix`, as written (`None` when absent or not text).
pub fn tracking_config_prefix(entity: &Entity) -> Option<String> {
    tracking_config_fields(entity).and_then(|(prefix, _)| prefix)
}

fn tracking_config_fields(entity: &Entity) -> Option<(Option<String>, Option<bool>)> {
    if entity.entity_type != TYPE_TRACKING_CONFIG {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = value.as_map()?;
    let mut prefix = None;
    let mut enabled = None;
    for (k, v) in map {
        match k.as_text()? {
            "prefix" => prefix = v.as_text().map(|s| s.to_string()),
            "enabled" => enabled = v.as_bool(),
            _ => {}
        }
    }
    Some((prefix, enabled))
}

fn decode_tracking_config(entity: &Entity) -> Option<TrackingConfig> {
    let (prefix, enabled) = tracking_config_fields(entity)?;
    let prefix = prefix?;
    // `tree:put` refuses this (H-5 rule 4); a config bound by another road is
    // still never tracked.
    if !valid_tracking_prefix(&prefix) {
        return None;
    }
    Some(TrackingConfig {
        prefix,
        enabled: enabled.unwrap_or(false),
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous storage primitives
    // (`set`, `get`, `remove`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::LocationIndex;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};
    use std::collections::BTreeMap;

    fn peer_id() -> String {
        "peerTEST".to_string()
    }

    fn make_entity(et: &str, data_str: &str) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::text(data_str));
        Entity::new(et, data).unwrap()
    }

    fn make_tracking_config_entity(prefix: &str, enabled: bool) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("enabled"), entity_ecf::bool_val(enabled)),
            (entity_ecf::text("prefix"), entity_ecf::text(prefix)),
        ]));
        Entity::new("system/tree/tracking-config", data).unwrap()
    }

    fn setup() -> (
        Arc<MemoryContentStore>,
        Arc<MemoryLocationIndex>,
        Arc<RootTrackerEngine>,
    ) {
        let cs: Arc<MemoryContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<MemoryLocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(RootTrackerEngine::new(
            cs.clone(),
            Arc::new(entity_store::Unhooked::new(li.clone())),
            peer_id(),
        ));
        (cs, li, engine)
    }

    /// Store an entity at a path (under the peer's qualified prefix).
    fn put_at(cs: &dyn ContentStore, li: &dyn LocationIndex, path: &str, entity: Entity) -> Hash {
        let hash = cs.put(entity).unwrap();
        li.set(path, hash);
        hash
    }

    fn synthetic_event(
        path: &str,
        new_hash: Option<Hash>,
        previous_hash: Option<Hash>,
    ) -> TreeChangeEvent {
        TreeChangeEvent {
            path: path.to_string(),
            hash: new_hash.or(previous_hash).unwrap_or(Hash::zero()),
            previous_hash,
            new_hash,
            change_type: if new_hash.is_some() {
                if previous_hash.is_some() {
                    entity_store::ChangeType::Modified
                } else {
                    entity_store::ChangeType::Created
                }
            } else {
                entity_store::ChangeType::Deleted
            },
            context: None,
        }
    }

    #[tokio::test]
    async fn self_guard_skips_root_paths() {
        let (cs, li, engine) = setup();
        // Install a config for prefix "project/".
        let cfg = make_tracking_config_entity("project/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();

        // Simulate an event at a root path — should be ignored entirely.
        let bogus = Hash::compute("t", b"bogus");
        let mut ctx = ExecutionContext::default();
        let event = synthetic_event(
            &root_storage_path("project/", &peer_id()),
            Some(bogus),
            None,
        );
        // Should not panic or overwrite the root.
        let _ = engine.on_tree_change_async(&event, &mut ctx).await;

        // The existing tracked root (from bootstrap) must still decode.
        let tracked = engine.tracked_root_async("project/").await.unwrap();
        assert!(tracked.is_some());
        // And it must differ from the bogus hash we tried to inject.
        assert_ne!(tracked.unwrap(), bogus);
    }

    #[tokio::test]
    async fn tracks_put_updates_root() {
        let (cs, li, engine) = setup();
        let cfg = make_tracking_config_entity("project/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();

        let hash_a = cs.put(make_entity("t", "a")).unwrap();
        li.set(&format!("/{}/project/src/a.rs", peer_id()), hash_a);
        let mut ctx = ExecutionContext::default();
        let _ = engine
            .on_tree_change_async(
                &synthetic_event(
                    &format!("/{}/project/src/a.rs", peer_id()),
                    Some(hash_a),
                    None,
                ),
                &mut ctx,
            )
            .await;

        let root = engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .unwrap();
        let bindings = trie::collect_all_bindings_async(cs.as_ref(), root)
            .await
            .unwrap();
        assert_eq!(bindings.get("src/a.rs"), Some(&hash_a));
    }

    #[tokio::test]
    async fn tracks_remove_updates_root() {
        let (cs, li, engine) = setup();
        let cfg = make_tracking_config_entity("project/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            cfg,
        );

        let hash_a = cs.put(make_entity("t", "a")).unwrap();
        li.set(&format!("/{}/project/src/a.rs", peer_id()), hash_a);
        engine.bootstrap_async().await.unwrap();

        // Now remove the binding and emit a Deleted event.
        li.remove(&format!("/{}/project/src/a.rs", peer_id()));
        let mut ctx = ExecutionContext::default();
        let _ = engine
            .on_tree_change_async(
                &synthetic_event(
                    &format!("/{}/project/src/a.rs", peer_id()),
                    None,
                    Some(hash_a),
                ),
                &mut ctx,
            )
            .await;

        let root = engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .unwrap();
        let bindings = trie::collect_all_bindings_async(cs.as_ref(), root)
            .await
            .unwrap();
        assert!(bindings.is_empty());
    }

    #[tokio::test]
    async fn config_disable_removes_tracked_root() {
        let (cs, li, engine) = setup();
        let enabled = make_tracking_config_entity("project/", true);
        let cfg_path = format!("/{}/system/tree/tracking-config/project", peer_id());
        put_at(cs.as_ref(), li.as_ref(), &cfg_path, enabled.clone());
        engine.bootstrap_async().await.unwrap();
        assert!(engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .is_some());

        // Replace with disabled config.
        let disabled = make_tracking_config_entity("project/", false);
        let old_hash = li.get(&cfg_path).unwrap();
        let new_hash = cs.put(disabled).unwrap();
        li.set(&cfg_path, new_hash);
        let mut ctx = ExecutionContext::default();
        let _ = engine
            .on_tree_change_async(
                &synthetic_event(&cfg_path, Some(new_hash), Some(old_hash)),
                &mut ctx,
            )
            .await;
        assert!(engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .is_none());
    }

    /// EXTENSION-TREE §3.4.1 path substitution as H-5 rule 3 restates it
    /// (`TREE-ROOT-KEY-ABSOLUTE`): the key is the ABSOLUTE prefix, slashes
    /// stripped. `"/"` → `system/tree/root`; `project/` → `system/tree/root/{self}/project`;
    /// and a peer-relative `{X}/data/` and an absolute `/{X}/data/` are two roots.
    #[test]
    fn root_storage_path_follows_3_4_1_substitution() {
        let (_, _, engine) = setup();
        let me = peer_id();
        let base = format!("/{me}/system/tree/root");
        assert_eq!(engine.qualified_root_path("/"), base);
        assert_eq!(
            engine.qualified_root_path("project/"),
            format!("{base}/{me}/project")
        );
        assert_eq!(
            engine.qualified_root_path(&format!("/{me}/project/src/")),
            format!("{base}/{me}/project/src"),
            "the absolute spelling of a local prefix is the same root"
        );
        assert_eq!(
            engine.qualified_root_path(&format!("/{me}/")),
            format!("{base}/{me}")
        );
        assert_eq!(
            engine.qualified_root_path("/peerX/data/"),
            format!("{base}/peerX/data")
        );
        assert_eq!(
            engine.qualified_root_path("peerX/data/"),
            format!("{base}/{me}/peerX/data")
        );
        assert_ne!(
            engine.qualified_root_path("peerX/data/"),
            engine.qualified_root_path("/peerX/data/"),
            "two prefixes, two roots (H-5's collision)"
        );
    }

    /// `"/"` is the universal tree (H-5/H-6, §3.3): every namespace this peer
    /// holds, keys fully qualified. Re-taken: this row asserted the pre-cut-B
    /// reading — `"/"` as the local subtree, peer-stripped keys — which made the
    /// exclude subject under `"/"` disagree with the spec's (`{local}/system/…`).
    /// The local-subtree shape is spelled `/{local}/` and keeps stripped keys.
    #[tokio::test]
    async fn universal_prefix_tracks_the_whole_peer_subtree() {
        let (cs, li, engine) = setup();
        let me = peer_id();
        let cfg = make_tracking_config_entity("/", true);
        let cfg_rel = "system/tree/tracking-config/universal";
        let cfg_hash = put_at(cs.as_ref(), li.as_ref(), &format!("/{me}/{cfg_rel}"), cfg);
        let local = make_tracking_config_entity(&format!("/{me}/"), true);
        let local_rel = "system/tree/tracking-config/local";
        let local_hash = put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{me}/{local_rel}"),
            local,
        );
        engine.bootstrap_async().await.unwrap();

        let mut ctx = ExecutionContext::default();
        let mut universal = BTreeMap::new();
        let mut subtree = BTreeMap::new();
        for (rel, h) in [(cfg_rel, cfg_hash), (local_rel, local_hash)] {
            universal.insert(format!("{me}/{rel}"), h);
            subtree.insert(rel.to_string(), h);
        }
        for (i, abs) in [
            format!("/{me}/system/content/public/a"),
            format!("/{me}/local/files/docs/b"),
            "/peerX/data/c".to_string(),
        ]
        .iter()
        .enumerate()
        {
            let hash = cs.put(make_entity("t", &format!("e{}", i))).unwrap();
            li.set(abs, hash);
            let _ = engine
                .on_tree_change_async(&synthetic_event(abs, Some(hash), None), &mut ctx)
                .await;
            universal.insert(abs.trim_start_matches('/').to_string(), hash);
            if let Some(rel) = abs.strip_prefix(&format!("/{me}/")) {
                subtree.insert(rel.to_string(), hash);
            }
        }

        let tracked = engine
            .tracked_root_async("/")
            .await
            .unwrap()
            .expect("universal prefix must maintain a root");
        assert_eq!(tracked, trie::build_trie(cs.as_ref(), &universal).unwrap());
        let local_root = engine
            .tracked_root_async(&format!("/{me}/"))
            .await
            .unwrap()
            .expect("the local subtree maintains its own root");
        assert_eq!(local_root, trie::build_trie(cs.as_ref(), &subtree).unwrap());
    }

    /// Under the universal prefix the tracker's own output binding is
    /// `/{peer}/system/tree/root` — no trailing `/`, so the prefix half of the
    /// self-guard does not cover it. Left unguarded, writing the root re-enters
    /// the tracker and folds the root hash into the trie that produced it.
    #[tokio::test]
    async fn self_guard_covers_the_unsuffixed_universal_root_path() {
        let (cs, li, engine) = setup();
        let cfg = make_tracking_config_entity("/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/universal", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();
        let before = engine.tracked_root_async("/").await.unwrap().unwrap();

        let bogus = Hash::compute("t", b"bogus");
        let mut ctx = ExecutionContext::default();
        let root_path = format!("/{}/system/tree/root", peer_id());
        let _ = engine
            .on_tree_change_async(&synthetic_event(&root_path, Some(bogus), None), &mut ctx)
            .await;

        assert_eq!(
            engine.tracked_root_async("/").await.unwrap().unwrap(),
            before,
            "a write at the universal root path must not advance the root"
        );
    }

    /// Writes tagged by a feedback-loop consumer never move the trie root.
    /// This is what stops the published-root publisher (whose manifest and
    /// signature both land under `system/`) from re-triggering itself, and the
    /// tracker→history→tracker cycle that runs with no publisher at all.
    #[tokio::test]
    async fn feedback_loop_handler_writes_do_not_move_the_root() {
        let (cs, li, engine) = setup();
        let cfg = make_tracking_config_entity("/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/universal", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();
        let before = engine.tracked_root_async("/").await.unwrap().unwrap();

        for pattern in [PUBLISHED_ROOT_HANDLER_PATTERN, "system/history"] {
            let hash = cs.put(make_entity("t", pattern)).unwrap();
            let abs = format!("/{}/system/peer/published-root", peer_id());
            li.set(&abs, hash);
            let mut event = synthetic_event(&abs, Some(hash), None);
            event.context = Some(ExecutionContext {
                handler_pattern: Some(pattern.to_string()),
                ..Default::default()
            });
            let mut ctx = ExecutionContext::default();
            let _ = engine.on_tree_change_async(&event, &mut ctx).await;
            assert_eq!(
                engine.tracked_root_async("/").await.unwrap().unwrap(),
                before,
                "{pattern} write must not advance the tracked root"
            );
        }

        // Control: the same write untagged DOES advance it, so the assertions
        // above are about the tag and not about the path.
        let hash = cs.put(make_entity("t", "untagged")).unwrap();
        let abs = format!("/{}/system/peer/published-root", peer_id());
        li.set(&abs, hash);
        let mut ctx = ExecutionContext::default();
        let _ = engine
            .on_tree_change_async(&synthetic_event(&abs, Some(hash), None), &mut ctx)
            .await;
        assert_ne!(
            engine.tracked_root_async("/").await.unwrap().unwrap(),
            before
        );
    }

    /// ⛔ **G-24a-2: a root someone else bound at the tracked path is repaired at
    /// once, and is never the base of the next root.** A `put`-holder binds a
    /// trie node of its own there, naming a hash the live tree does not hold
    /// under the prefix. Before: the path kept it and the next incremental root
    /// was built ON it, so the forged entry rode into every later root.
    #[tokio::test]
    async fn a_root_another_writer_bound_is_repaired_and_never_a_base() {
        let (cs, li, engine) = setup();
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            make_tracking_config_entity("project/", true),
        );
        engine.bootstrap_async().await.unwrap();
        let mut ctx = ExecutionContext::default();
        let write = |rel: &str, tag: &str| {
            let h = cs.put(make_entity("t", tag)).unwrap();
            let abs = format!("/{}/project/{rel}", peer_id());
            li.set(&abs, h);
            (abs, h)
        };
        let (a_path, a) = write("src/a", "a");
        engine
            .on_tree_change_async(&synthetic_event(&a_path, Some(a), None), &mut ctx)
            .await
            .unwrap();
        let root_path = engine.qualified_root_path("project/");
        let honest = li.get(&root_path).unwrap();

        let secret = cs.put(make_entity("t", "secret")).unwrap();
        let forged = trie::build_trie(
            cs.as_ref(),
            &[("src/a".to_string(), a), ("secret".to_string(), secret)]
                .into_iter()
                .collect(),
        )
        .unwrap();
        assert!(!engine.wrote("project/", &forged));

        // Bound with its event: repaired in the same cascade.
        li.set(&root_path, forged);
        engine
            .on_tree_change_async(
                &synthetic_event(&root_path, Some(forged), Some(honest)),
                &mut ctx,
            )
            .await
            .unwrap();
        assert_eq!(
            li.get(&root_path),
            Some(honest),
            "repaired to the live tree's root"
        );
        assert_eq!(
            engine.own_root_async("project/").await.unwrap(),
            Some(honest)
        );

        // Bound with NO event a hook saw: the path holds it, it is not this
        // peer's root, and the next write does not build on it.
        li.set(&root_path, forged);
        assert_eq!(engine.own_root_async("project/").await.unwrap(), None);
        let (b_path, b) = write("src/b", "b");
        engine
            .on_tree_change_async(&synthetic_event(&b_path, Some(b), None), &mut ctx)
            .await
            .unwrap();
        let expected = trie::build_trie(
            cs.as_ref(),
            &[("src/a".to_string(), a), ("src/b".to_string(), b)]
                .into_iter()
                .collect(),
        )
        .unwrap();
        assert_eq!(
            li.get(&root_path),
            Some(expected),
            "the forged entry did not ride into the next root"
        );
        assert!(engine.wrote("project/", &expected));
    }

    /// Two spellings of one prefix share one storage path, so they share the
    /// record of what was written there: each one's root is the other's own.
    /// Keyed by spelling, the second would read the first's write as foreign
    /// and rebuild on every event (go `629c713a`).
    #[tokio::test]
    async fn two_spellings_of_one_prefix_share_their_root() {
        let (cs, li, engine) = setup();
        for (name, prefix) in [
            ("bare", "project/".to_string()),
            ("abs", format!("/{}/project/", peer_id())),
        ] {
            put_at(
                cs.as_ref(),
                li.as_ref(),
                &format!("/{}/system/tree/tracking-config/{name}", peer_id()),
                make_tracking_config_entity(&prefix, true),
            );
        }
        engine.bootstrap_async().await.unwrap();
        let h = cs.put(make_entity("t", "x")).unwrap();
        let abs = format!("/{}/project/x", peer_id());
        li.set(&abs, h);
        engine
            .on_tree_change_async(
                &synthetic_event(&abs, Some(h), None),
                &mut ExecutionContext::default(),
            )
            .await
            .unwrap();
        let expected =
            trie::build_trie(cs.as_ref(), &[("x".to_string(), h)].into_iter().collect()).unwrap();
        assert_eq!(
            engine.own_root_async("project/").await.unwrap(),
            Some(expected)
        );
        assert_eq!(
            engine
                .own_root_async(&format!("/{}/project/", peer_id()))
                .await
                .unwrap(),
            Some(expected)
        );
    }

    #[tokio::test]
    async fn incremental_root_matches_full_rebuild() {
        let (cs, li, engine) = setup();
        let cfg = make_tracking_config_entity("project/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();

        let paths = [
            "src/main.rs",
            "src/lib.rs",
            "Cargo.toml",
            "tests/unit.rs",
            "tests/integration.rs",
            "docs/README.md",
        ];
        let mut expected = BTreeMap::new();
        let mut ctx = ExecutionContext::default();
        for (i, rel) in paths.iter().enumerate() {
            let entity = make_entity("t", &format!("e{}", i));
            let hash = cs.put(entity).unwrap();
            let abs = format!("/{}/project/{}", peer_id(), rel);
            li.set(&abs, hash);
            let _ = engine
                .on_tree_change_async(&synthetic_event(&abs, Some(hash), None), &mut ctx)
                .await;
            expected.insert(rel.to_string(), hash);
        }

        // Remove one, insert another.
        let abs_main = format!("/{}/project/src/main.rs", peer_id());
        let prev_main = li.get(&abs_main).unwrap();
        li.remove(&abs_main);
        let _ = engine
            .on_tree_change_async(&synthetic_event(&abs_main, None, Some(prev_main)), &mut ctx)
            .await;
        expected.remove("src/main.rs");

        let extra_entity = make_entity("t", "new");
        let extra_hash = cs.put(extra_entity).unwrap();
        let abs_extra = format!("/{}/project/src/extra.rs", peer_id());
        li.set(&abs_extra, extra_hash);
        let _ = engine
            .on_tree_change_async(
                &synthetic_event(&abs_extra, Some(extra_hash), None),
                &mut ctx,
            )
            .await;
        expected.insert("src/extra.rs".to_string(), extra_hash);

        let tracked = engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .unwrap();
        let from_build = trie::build_trie(cs.as_ref(), &expected).unwrap();
        assert_eq!(tracked, from_build);
    }

    // -----------------------------------------------------------------------
    // Concurrent-burst capture loss (the lost-update half)
    // -----------------------------------------------------------------------

    /// A `LocationIndex` that fires a one-shot injected write the first time the
    /// tracked-root path is read, AFTER sampling the value the caller will get
    /// back. That reproduces the exact interleave two concurrent cascades hit —
    /// thread A reads root `R0`, thread B lands `R0 + pathB`, thread A then
    /// writes `R0 + pathA` over it — deterministically, in one thread.
    ///
    /// This is the forced-interleave net the mechanism needs. A load test can
    /// only show the bug when the scheduler cooperates; this one cannot pass
    /// against a read-modify-write that does not re-check what it read.
    struct InterleaveOnRead {
        inner: Arc<MemoryLocationIndex>,
        watch_path: String,
        injection: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl InterleaveOnRead {
        fn new(inner: Arc<MemoryLocationIndex>, watch_path: &str) -> Arc<Self> {
            Arc::new(Self {
                inner,
                watch_path: watch_path.to_string(),
                injection: std::sync::Mutex::new(None),
            })
        }
        fn arm(&self, f: Box<dyn FnOnce() + Send>) {
            *self.injection.lock().unwrap() = Some(f);
        }
    }

    impl LocationIndex for InterleaveOnRead {
        fn get(&self, path: &str) -> Option<Hash> {
            // Sample first: this is the stale value the racing writer's store
            // will invalidate a moment later.
            let sampled = self.inner.get(path);
            if path == self.watch_path {
                let taken = self.injection.lock().unwrap().take();
                if let Some(f) = taken {
                    f();
                }
            }
            sampled
        }
        fn set(&self, path: &str, hash: Hash) {
            self.inner.set(path, hash)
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
        // Forward the CAS trio to the inner index — the default trait impls are
        // a non-atomic get+set, which would defeat the very thing under test.
        fn compare_and_swap(
            &self,
            path: &str,
            expected: Hash,
            new_hash: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.inner.compare_and_swap(path, expected, new_hash)
        }
        fn compare_and_remove(
            &self,
            path: &str,
            expected: Hash,
        ) -> Result<Hash, entity_store::CasError> {
            self.inner.compare_and_remove(path, expected)
        }
        fn compare_and_create(
            &self,
            path: &str,
            new_hash: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.inner.compare_and_create(path, new_hash)
        }
    }

    /// EXTENSION-TREE §3.4 — the tracked root MUST reflect every write under the
    /// prefix, including two that land concurrently.
    ///
    /// `apply_event_async` is a read-`trie_put`-store cycle and the consumers
    /// run under no cross-thread lock (`NotifyingLocationIndex` dispatches with
    /// nothing held), so with a plain `set` the second store clobbers the first
    /// and the live index keeps a path the tracked root has lost — permanently,
    /// since nothing re-derives the root from the index afterwards.
    ///
    /// **Mutation:** replace the CAS in `apply_event_async` with
    /// `self.store_tracked_root_async(bare_prefix, new_root, ctx)` and this goes
    /// RED with `racer.md` missing from the tracked root.
    #[tokio::test]
    async fn concurrent_root_update_does_not_clobber_the_racing_write() {
        let cs: Arc<MemoryContentStore> = Arc::new(MemoryContentStore::new());
        let raw: Arc<MemoryLocationIndex> = Arc::new(MemoryLocationIndex::new());
        let root_path = root_storage_path("project/", &peer_id());
        let li = InterleaveOnRead::new(raw.clone(), &root_path);
        let engine = Arc::new(RootTrackerEngine::new(
            cs.clone(),
            Arc::new(entity_store::Unhooked::new(li.clone())),
            peer_id(),
        ));

        let cfg = make_tracking_config_entity("project/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();

        // The racing writer: lands `racer.md` in the live index and advances the
        // tracked root to include it, in the window between our read and write.
        let racer_hash = cs.put(make_entity("test/doc", "racer")).unwrap();
        let racer_path = format!("/{}/project/racer.md", peer_id());
        {
            let cs2 = cs.clone();
            let li2 = li.clone();
            let engine2 = engine.clone();
            let racer_path2 = racer_path.clone();
            let root_path2 = root_path.clone();
            li.arm(Box::new(move || {
                li2.inner.set(&racer_path2, racer_hash);
                let base = li2.inner.get(&root_path2);
                let read = |h: &Hash| cs2.get_now(h);
                let root = base
                    .and_then(|h| trie::load_trie_node_with(&read, h))
                    .unwrap_or_else(trie::SnapshotNodeData::empty);
                let advanced = trie::trie_put_with(&read, &root, "racer.md", racer_hash)
                    .unwrap()
                    .store(cs2.as_ref())
                    .unwrap();
                li2.inner.set(&root_path2, advanced);
                drop(engine2);
            }));
        }

        // Our write: `ours.md`. Its apply_event reads the root (firing the
        // injection), then must not overwrite what the racer stored.
        let ours_hash = cs.put(make_entity("test/doc", "ours")).unwrap();
        let ours_path = format!("/{}/project/ours.md", peer_id());
        li.inner.set(&ours_path, ours_hash);
        let mut ctx = ExecutionContext::default();
        let event = synthetic_event(&ours_path, Some(ours_hash), None);
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // Both paths are in the live index; both MUST be in the tracked root.
        let tracked = engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .expect("tracked root");
        let bindings = trie::collect_all_bindings_async(cs.as_ref(), tracked)
            .await
            .unwrap();
        assert_eq!(
            bindings.get("ours.md"),
            Some(&ours_hash),
            "our own write is missing from the tracked root"
        );
        assert_eq!(
            bindings.get("racer.md"),
            Some(&racer_hash),
            "the concurrent write was clobbered — tracked root lost a path the live index still has \
             (this is the last-burst-write loss: live tree has it, no version does)"
        );
    }

    /// The control for the test above: with no racing writer, the ordinary
    /// single-write path still lands. Fails if the CAS loop is wired so that a
    /// first-ever root (the `compare_and_create` arm) never stores.
    #[tokio::test]
    async fn uncontended_root_update_still_lands() {
        let (cs, li, engine) = setup();
        let cfg = make_tracking_config_entity("project/", true);
        put_at(
            cs.as_ref(),
            li.as_ref(),
            &format!("/{}/system/tree/tracking-config/project", peer_id()),
            cfg,
        );
        engine.bootstrap_async().await.unwrap();

        let h = cs.put(make_entity("test/doc", "solo")).unwrap();
        let p = format!("/{}/project/solo.md", peer_id());
        li.set(&p, h);
        let mut ctx = ExecutionContext::default();
        engine
            .on_tree_change_async(&synthetic_event(&p, Some(h), None), &mut ctx)
            .await
            .unwrap();

        let tracked = engine
            .tracked_root_async("project/")
            .await
            .unwrap()
            .expect("tracked root");
        assert_eq!(
            trie::collect_all_bindings_async(cs.as_ref(), tracked)
                .await
                .unwrap()
                .get("solo.md"),
            Some(&h)
        );
    }
    /// A tracker registered on a real dispatcher over a store whose bodies a
    /// row can make unreadable: the road an awaited write takes to the hook.
    fn awaited_setup(
        peer: &str,
    ) -> (
        Arc<entity_store::testing::ColdBodiesStore>,
        Arc<entity_store::NotifyingLocationIndex>,
        Arc<RootTrackerEngine>,
    ) {
        let cs = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(RootTrackerEngine::new(
            cs.clone(),
            li.clone(),
            peer.to_string(),
        ));
        li.register_hook(engine.clone());
        (cs, li, engine)
    }

    async fn write(
        cs: &dyn ContentStore,
        li: &entity_store::NotifyingLocationIndex,
        path: &str,
        entity: Entity,
    ) -> entity_store::CascadeResult {
        let hash = cs.put(entity).unwrap();
        li.set_async(path, hash, ExecutionContext::default()).await
    }

    fn tracker_error(cascade: &entity_store::CascadeResult) -> Option<(u32, &str)> {
        cascade
            .consumers_errored
            .iter()
            .chain(&cascade.consumers_halted)
            .find(|h| h.consumer_name == "tree/root-tracker")
            .map(|h| (h.error_code, h.wire_code.as_str()))
    }

    const AWAITED_PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// ⛔ Step 4: **the awaited tracker reads the tracked root's node through
    /// `load`, and a node it cannot read halts the cascade `500
    /// storage_error` with the root unmoved.** The synchronous tracker read it
    /// as the empty trie, so the next root held the one binding just written
    /// and dropped every other the prefix binds: silent, terminal data loss in
    /// every consumer of the root. Driven by awaited writes through the
    /// dispatcher the tracker is registered on.
    #[tokio::test]
    async fn an_unreadable_tracked_root_halts_the_awaited_cascade_and_moves_no_root() {
        let p = |rel: &str| format!("/{AWAITED_PEER}/{rel}");
        let (cs, li, engine) = awaited_setup(AWAITED_PEER);
        let cascade = write(
            cs.as_ref(),
            &li,
            &p("system/tree/tracking-config/docs"),
            make_tracking_config_entity("docs/", true),
        )
        .await;
        assert!(
            cascade.is_complete(),
            "control: the config binds and tracks"
        );
        for name in ["a", "b"] {
            let cascade = write(
                cs.as_ref(),
                &li,
                &p(&format!("docs/{name}")),
                make_entity("t", name),
            )
            .await;
            assert!(cascade.is_complete(), "control: a readable root advances");
        }
        let root = engine
            .tracked_root_async("docs/")
            .await
            .unwrap()
            .expect("control: tracked");
        assert_eq!(
            trie::collect_all_bindings_async(cs.as_ref(), root)
                .await
                .unwrap()
                .len(),
            2,
            "control: the root binds both"
        );

        cs.make_unreadable(root);
        let cascade = write(cs.as_ref(), &li, &p("docs/c"), make_entity("t", "c")).await;
        assert!(cascade.binding_committed, "a halt never reverses the write");
        assert_eq!(
            tracker_error(&cascade),
            Some((500, "storage_error")),
            "an unreadable root node was read as the empty trie"
        );
        assert_eq!(
            engine.tracked_root_async("docs/").await.unwrap(),
            Some(root),
            "the root moved over a node nobody could read"
        );
    }

    /// A tracked `docs/` over enough bindings that the root links sub-nodes:
    /// the store, the dispatcher, the tracker, what is bound (relative), the
    /// root, and one bound key with the sub-node its update descends into.
    async fn tracked_with_sub_nodes() -> (
        Arc<entity_store::testing::ColdBodiesStore>,
        Arc<entity_store::NotifyingLocationIndex>,
        Arc<RootTrackerEngine>,
        std::collections::BTreeMap<String, Hash>,
        Hash,
        String,
        Hash,
    ) {
        let p = |rel: &str| format!("/{AWAITED_PEER}/{rel}");
        let (cs, li, engine) = awaited_setup(AWAITED_PEER);
        let cascade = write(
            cs.as_ref(),
            &li,
            &p("system/tree/tracking-config/docs"),
            make_tracking_config_entity("docs/", true),
        )
        .await;
        assert!(cascade.is_complete(), "control: the config binds");
        let mut bound = std::collections::BTreeMap::new();
        for i in 0..150 {
            let e = make_entity("t", &format!("v{i}"));
            bound.insert(format!("f{i}"), e.content_hash);
            let cascade = write(cs.as_ref(), &li, &p(&format!("docs/f{i}")), e).await;
            assert!(cascade.is_complete(), "control: the root advances");
        }
        let root = engine
            .tracked_root_async("docs/")
            .await
            .unwrap()
            .expect("control: tracked");
        let root_node = trie::load_trie_node_async(cs.as_ref(), root)
            .await
            .unwrap()
            .expect("control: the root node is held");
        let (key, sub) = bound
            .keys()
            .find_map(|k| match trie::trie_step(&root_node, k, 0) {
                trie::TrieStep::Descend(sub) => Some((k.clone(), sub)),
                _ => None,
            })
            .expect("control: a bound key sits under a sub-node");
        (cs, li, engine, bound, root, key, sub)
    }

    /// ⛔ Step 5 (d1): **the awaited tracker reads every SUB-node its update
    /// descends into through `load`, and waits for one not in memory.** It
    /// read them through the synchronous `get`, so a sub-node off memory (a
    /// body IndexedDB holds and has not read) was `missing sub-node`: the
    /// update failed closed, `500 internal_error`, over a trie that is whole.
    #[tokio::test]
    async fn an_awaited_update_waits_for_a_sub_node_not_in_memory_and_advances_the_root() {
        let (cs, li, engine, mut bound, _root, key, sub) = tracked_with_sub_nodes().await;
        cs.make_cold(sub);
        cs.set_loads_wait_once(true);
        let e = make_entity("t", "rebound");
        bound.insert(key.clone(), e.content_hash);
        let cascade = write(cs.as_ref(), &li, &format!("/{AWAITED_PEER}/docs/{key}"), e).await;
        assert_eq!(
            tracker_error(&cascade),
            None,
            "a sub-node not in memory refused the update"
        );
        assert!(cs.waited() > 0, "the update did not wait for the sub-node");
        let tracked = engine
            .tracked_root_async("docs/")
            .await
            .unwrap()
            .expect("tracked");
        assert_eq!(
            tracked,
            trie::build_trie(&entity_store::MemoryContentStore::new(), &bound).unwrap(),
            "the advanced root is not the trie of what is bound"
        );
    }

    /// ⛔ Step 5 (d1): **a sub-node the awaited update cannot read halts it
    /// `500 storage_error`, with the root unmoved** — the store's refusal, not
    /// the `internal_error` of a lost race the synchronous read reported it as.
    #[tokio::test]
    async fn an_unreadable_sub_node_halts_the_awaited_update_storage_error() {
        let (cs, li, engine, _bound, root, key, sub) = tracked_with_sub_nodes().await;
        cs.make_unreadable(sub);
        let cascade = write(
            cs.as_ref(),
            &li,
            &format!("/{AWAITED_PEER}/docs/{key}"),
            make_entity("t", "rebound"),
        )
        .await;
        assert!(cascade.binding_committed, "a halt never reverses the write");
        assert_eq!(
            tracker_error(&cascade),
            Some((500, "storage_error")),
            "an unreadable sub-node was not the store's refusal"
        );
        assert_eq!(
            engine.tracked_root_async("docs/").await.unwrap(),
            Some(root),
            "the root moved over a sub-node nobody could read"
        );
    }

    /// ⛔ Step 4: **a config body the awaited tracker cannot read moves no
    /// root.** The synchronous tracker decoded an unreadable config as *no
    /// config*, so re-binding a tracked prefix's config read as its removal and
    /// cleared the root. The awaited form halts `500 storage_error`.
    #[tokio::test]
    async fn an_unreadable_config_halts_the_awaited_cascade_and_clears_no_root() {
        let p = |rel: &str| format!("/{AWAITED_PEER}/{rel}");
        let (cs, li, engine) = awaited_setup(AWAITED_PEER);
        let config = p("system/tree/tracking-config/docs");
        write(
            cs.as_ref(),
            &li,
            &config,
            make_tracking_config_entity("docs/", true),
        )
        .await;
        write(cs.as_ref(), &li, &p("docs/a"), make_entity("t", "a")).await;
        let root = engine
            .tracked_root_async("docs/")
            .await
            .unwrap()
            .expect("control: tracked");

        // The same config, re-bound under another hash, its body unreadable.
        let first = make_tracking_config_entity("docs/", true);
        let mut data = first.data.clone();
        data.push(0); // a trailing byte: another hash, the same decode
        let hash = cs
            .put(Entity::new(&first.entity_type, data).unwrap())
            .unwrap();
        cs.make_unreadable(hash);
        let cascade = li
            .set_async(&config, hash, ExecutionContext::default())
            .await;
        assert_eq!(
            tracker_error(&cascade),
            Some((500, "storage_error")),
            "an unreadable config was read as no config"
        );
        assert_eq!(
            engine.tracked_root_async("docs/").await.unwrap(),
            Some(root),
            "an unreadable config cleared the tracked root"
        );
    }

    /// ⛔ The awaited bootstrap answers `Err` for a config it cannot read,
    /// where the synchronous one skipped it and left its prefix untracked.
    #[tokio::test]
    async fn the_awaited_bootstrap_refuses_an_unreadable_config() {
        let p = |rel: &str| format!("/{AWAITED_PEER}/{rel}");
        let (cs, li, _) = awaited_setup(AWAITED_PEER);
        let config = cs.put(make_tracking_config_entity("docs/", true)).unwrap();
        // Bound beneath the dispatcher, as a store reopened at boot holds it.
        li.set(&p("system/tree/tracking-config/docs"), config);
        let fresh = RootTrackerEngine::new(cs.clone(), li.clone(), AWAITED_PEER.to_string());
        fresh
            .bootstrap_async()
            .await
            .expect("control: a readable config boots");
        assert!(
            fresh.tracked_root_async("docs/").await.unwrap().is_some(),
            "control: and is tracked"
        );

        cs.make_unreadable(config);
        let fresh = RootTrackerEngine::new(cs.clone(), li.clone(), AWAITED_PEER.to_string());
        assert!(
            fresh.bootstrap_async().await.is_err(),
            "a config that could not be read was skipped at boot"
        );
    }
    /// ⛔ Step 4: **an index that cannot read the tracked root's binding halts
    /// the awaited cascade**, both where the tracker writes the root (a
    /// rebuild whose write the pipeline refused, the refusal's pair) and where
    /// it reads it to advance it (`lookup`, never *no root yet*, which would
    /// CAS-create a root holding one binding).
    #[tokio::test]
    async fn an_unreadable_root_binding_halts_the_awaited_cascade_on_the_write_and_the_read() {
        let p = |rel: &str| format!("/{AWAITED_PEER}/{rel}");
        let cs = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(entity_store::testing::UnreadableUnder::new(p(
            "system/tree/root",
        )));
        let li = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(RootTrackerEngine::new(
            cs.clone(),
            li.clone(),
            AWAITED_PEER.to_string(),
        ));
        li.register_hook(engine.clone());

        let control = write(cs.as_ref(), &li, &p("other/x"), make_entity("t", "x")).await;
        assert!(
            control.is_complete(),
            "control: an untracked write halts nothing"
        );

        let cascade = write(
            cs.as_ref(),
            &li,
            &p("system/tree/tracking-config/docs"),
            make_tracking_config_entity("docs/", true),
        )
        .await;
        assert_eq!(
            tracker_error(&cascade),
            Some((500, "storage_error")),
            "a rebuild whose root write was refused reported a full commit"
        );

        let cascade = write(cs.as_ref(), &li, &p("docs/a"), make_entity("t", "a")).await;
        assert_eq!(
            tracker_error(&cascade),
            Some((500, "storage_error")),
            "a tracked root the index could not read was read as no root"
        );
        assert!(
            inner.get(&p("system/tree/root/docs")).is_none(),
            "a root was created over a binding nobody could read"
        );
    }
}

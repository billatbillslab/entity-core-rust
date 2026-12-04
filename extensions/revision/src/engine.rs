//! Revision engine — per-write auto-versioning (SyncTreeHook).
//!
//! Implements PROPOSAL-REVISION-AUTO-VERSION-FIX §6.1 as a synchronous emit
//! pathway consumer registered at SYSTEM-COMPOSITION §2.2 position 7, after
//! the structural-summaries root tracker (position 6) and before subscription
//! (position 8).
//!
//! For each tree write that matches a tracked prefix:
//!   1. Reads the tracked root from `system/tree/root/{canonical P}`.
//!   2. If `current_head.data.root == tracked_root`, dedups (no-op).
//!   3. Otherwise creates a `system/revision/entry` with
//!      `{root: tracked_root, parents: [current_head]}` and advances head.
//!   4. Advances the active-branch pointer when set.
//!
//! If auto-version is enabled for a prefix but the tracking-config / tracked
//! root binding is absent, the per-write invariant (§3 item 1) cannot be
//! satisfied: the error is logged (see §6.1 "Internal failure handling" /
//! §6D.5). Cascade-halt is not available through the current SyncTreeHook
//! interface — tracked as an implementation gap.

use std::sync::{Arc, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    ChangeType, ContentStore, ExecutionContext, PipelineFuture, SyncTreeHook, TreeChangeEvent,
};

use crate::dag::{build_revision_entry, decode_revision_entry, RevisionEntryData};
use entity_tree::trie;

// ---------------------------------------------------------------------------
// RevisionEngine — auto-version SyncTreeHook (spec position 7)
// ---------------------------------------------------------------------------

pub struct RevisionEngine {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    local_peer_id_str: String,
    /// Pre-computed `/{peer_id}/system/revision/` prefix for reentrancy guard
    /// and config listing (hash-addressed subtrees live under this prefix).
    revision_path_prefix: String,
    /// Pre-computed `/{peer_id}/system/tree/root/` and `/{peer_id}/system/tree/root`:
    /// the tracker's outputs, which never trigger a version (H-5 rule 5).
    root_path_prefix: String,
    root_path_exact: String,
    /// Cached auto-version configs. Populated lazily from `None`. Invalidated
    /// when an event arrives at any `{revision_prefix}{66hex}/config` path so
    /// the hot path doesn't scan + decode the revision subtree per put.
    cached_configs: RwLock<Option<Vec<RevisionConfig>>>,
}

impl RevisionEngine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id_str: String,
    ) -> Self {
        let revision_path_prefix = format!("/{}/system/revision/", &local_peer_id_str);
        let root_path_exact = format!("/{}/system/tree/root", &local_peer_id_str);
        let root_path_prefix = format!("{}/", &root_path_exact);
        Self {
            content_store,
            location_index,
            local_peer_id_str,
            revision_path_prefix,
            root_path_prefix,
            root_path_exact,
            cached_configs: RwLock::new(None),
        }
    }

    fn invalidate_config_cache(&self) {
        *self.cached_configs.write().unwrap() = None;
    }

    /// Storage path for a config's tracked root: the tracker's own key,
    /// `normalize_prefix_key` of the ABSOLUTE prefix (H-5 rule 3).
    fn tracked_root_path(&self, prefix: &str) -> String {
        entity_tree::root_tracker::root_storage_path(prefix, &self.local_peer_id_str)
    }

    /// Match an absolute event path against one config's prefix and exclude
    /// list. Returns true if auto-version should fire for this event under this
    /// config.
    ///
    /// ⛔ **A configured prefix matches writes to its absolute paths, in
    /// whatever namespace it names, by any road** (REVISION 3.17 DRAFT 3 H-5
    /// rule 1). A foreign `/{other}/data/` used to be stored and never fire.
    /// The exclude subject is the path relative to the absolute prefix (§2.4) —
    /// under `"/"` that is `{peer}/…`, which is the frame the validator judges
    /// the required excludes in (H-6 rule 3: one subject, every engine).
    fn config_matches(&self, event_path: &str, config: &RevisionConfig) -> bool {
        let absolute =
            entity_tree::root_tracker::absolute_prefix(&config.prefix, &self.local_peer_id_str);
        let Some(relative) = event_path.strip_prefix(&absolute) else {
            return false;
        };
        !config.exclude.iter().any(|pat| glob_match(pat, relative))
    }

    /// Load + decode every auto-version-enabled config from the location index.
    /// Used by `cached_auto_version_configs` on cache miss and by the bootstrap
    /// path; not called per put.
    // step 5 deletes: the synchronous read, for the synchronous write road.
    // ⚠ An unreadable config is skipped there (no version for its prefix);
    // the awaited form ([`Self::loaded_auto_version_configs`]) halts.
    #[allow(clippy::disallowed_methods)]
    fn load_auto_version_configs(&self) -> Vec<RevisionConfig> {
        let mut result = Vec::new();
        let entries = self.location_index.list(&self.revision_path_prefix);
        for entry in entries {
            if !is_prefix_config_path(&entry.path, &self.revision_path_prefix) {
                continue;
            }
            let Some(entity) = self.content_store.get(&entry.hash) else {
                continue;
            };
            result.extend(auto_version_config(&entity));
        }
        result
    }

    /// [`Self::cached_auto_version_configs`] through the reads that wait and
    /// fail: ⛔ `Err` when the listing or a config body could not be read —
    /// never a config set missing one, whose prefix then silently stops
    /// versioning.
    async fn loaded_auto_version_configs(
        &self,
    ) -> Result<Vec<RevisionConfig>, entity_store::StoreError> {
        if let Some(ref cached) = *self.cached_configs.read().unwrap() {
            return Ok(cached.clone());
        }
        let mut result = Vec::new();
        let entries =
            entity_store::scan_all(self.location_index.as_ref(), &self.revision_path_prefix)
                .await?;
        for entry in entries {
            if !is_prefix_config_path(&entry.path, &self.revision_path_prefix) {
                continue;
            }
            if let Some(entity) = self.content_store.load(&entry.hash).await? {
                result.extend(auto_version_config(&entity));
            }
        }
        *self.cached_configs.write().unwrap() = Some(result.clone());
        Ok(result)
    }

    /// Read-through cache for auto-version configs.
    fn cached_auto_version_configs(&self) -> Vec<RevisionConfig> {
        if let Some(ref cached) = *self.cached_configs.read().unwrap() {
            return cached.clone();
        }
        let loaded = self.load_auto_version_configs();
        *self.cached_configs.write().unwrap() = Some(loaded.clone());
        loaded
    }

    /// Collect configs whose `auto_version` is true and whose prefix + excludes
    /// match the event. Reads from the cached config list (refreshed on writes
    /// under the revision prefix-config subtree).
    fn matching_configs(&self, event_path: &str) -> Vec<RevisionConfig> {
        self.cached_auto_version_configs()
            .into_iter()
            .filter(|c| self.config_matches(event_path, c))
            .collect()
    }

    /// Apply the config's `exclude` / `exclude_types` to the tracked root, so
    /// the auto-version path emits the trie `commit` builds for the same live
    /// state and config (EXTENSION-REVISION §6.1 D1).
    ///
    /// **The O(1) adoption is preserved exactly**: with neither field set the
    /// filtered trie IS the tracked root by construction (§6.1 states this
    /// normatively), and it is returned with no walk and no rebuild — every
    /// non-filtering config, the common case, pays nothing per put. A config
    /// that does filter pays a trie rebuild per emit, which is the cost §6.1
    /// requires; the alternative is minting version identities that disagree
    /// across peers.
    // step 5 deletes: the synchronous road's (`next_version`);
    // [`Self::filtered_root_async`] is the awaited one.
    #[allow(clippy::disallowed_methods)]
    fn filtered_root(&self, tracked_root: Hash, config: &RevisionConfig) -> Result<Hash, String> {
        if config.exclude.is_empty() && config.exclude_types.is_empty() {
            return Ok(tracked_root);
        }
        let store = self.content_store.as_ref();
        let bindings =
            trie::collect_all_bindings_whole(store, tracked_root).map_err(|e| e.to_string())?;
        trie::build_trie(store, &self.filter_bindings(bindings, config))
    }

    /// [`Self::filtered_root`] through the walk that waits and fails: ⛔ a
    /// trie node this peer could not READ halts `storage_error`, never a
    /// version over a snapshot missing its subtree.
    async fn filtered_root_async(
        &self,
        tracked_root: Hash,
        config: &RevisionConfig,
    ) -> Result<Hash, entity_store::CascadeHalt> {
        if config.exclude.is_empty() && config.exclude_types.is_empty() {
            return Ok(tracked_root);
        }
        let store = self.content_store.as_ref();
        let bindings = trie::collect_all_bindings_async(store, tracked_root)
            .await
            .map_err(|e| self.walk_halt(e, tracked_root))?;
        trie::build_trie(store, &self.filter_bindings(bindings, config))
            .map_err(|e| self.invariant_halt(e))
    }

    /// ⛔ **ONE filter, both roads**: `bindings` without what the config's
    /// `exclude` / `exclude_types` name.
    fn filter_bindings(
        &self,
        bindings: std::collections::BTreeMap<String, Hash>,
        config: &RevisionConfig,
    ) -> std::collections::BTreeMap<String, Hash> {
        let store = self.content_store.as_ref();
        let mut filtered = std::collections::BTreeMap::new();
        for (relative, hash) in bindings {
            if config.exclude.iter().any(|p| glob_match(p, &relative)) {
                continue;
            }
            if !config.exclude_types.is_empty() {
                // The header, not the body: a body a store keeps on disk is
                // `None` to `get`, which would read as *not excluded*.
                if let Some(header) = store.header(&hash) {
                    if config
                        .exclude_types
                        .iter()
                        .any(|p| glob_match(p, &header.entity_type))
                    {
                        continue;
                    }
                }
            }
            filtered.insert(relative, hash);
        }
        filtered
    }

    /// A snapshot walk that did not complete: a node not READ halts
    /// `storage_error`; a node not HELD is the invariant halt it always was.
    fn walk_halt(&self, e: trie::TrieWalkError, root: Hash) -> entity_store::CascadeHalt {
        match e {
            trie::TrieWalkError::Unreadable(e) => {
                self.storage_halt(&e, &format!("the snapshot trie at {root}"))
            }
            not_held => self.invariant_halt(format!("the snapshot trie at {root}: {not_held}")),
        }
    }

    /// `root`, with every path `parent_root` binds and `root` does not bound to
    /// the canonical deletion marker — the same carry-forward
    /// `commit_logic::perform_commit` applies (`augment_bindings_with_markers`).
    /// Returns `root` untouched when nothing is missing, so the common write
    /// (an edit, an add) builds no second trie.
    // step 5 deletes: the synchronous road's (`next_version`);
    // [`Self::with_deletion_markers_async`] is the awaited one.
    #[allow(clippy::disallowed_methods)]
    fn with_deletion_markers(&self, root: Hash, parent_root: Hash) -> Result<Hash, String> {
        let store = self.content_store.as_ref();
        // Whole or refused (K-58): a lost subtree would read as deletions.
        let parent =
            trie::collect_all_bindings_whole(store, parent_root).map_err(|e| e.to_string())?;
        let current = trie::collect_all_bindings_whole(store, root).map_err(|e| e.to_string())?;
        if parent.keys().all(|p| current.contains_key(p)) {
            return Ok(root);
        }
        let augmented = crate::augment_bindings_with_markers(current, &parent, store);
        trie::build_trie(store, &augmented)
    }

    /// [`Self::with_deletion_markers`] through the walks that wait and fail:
    /// whole or refused (K-58), and ⛔ a node this peer could not READ halts
    /// `storage_error` — a lost subtree would read as deletions.
    async fn with_deletion_markers_async(
        &self,
        root: Hash,
        parent_root: Hash,
    ) -> Result<Hash, entity_store::CascadeHalt> {
        let store = self.content_store.as_ref();
        let parent = trie::collect_all_bindings_async(store, parent_root)
            .await
            .map_err(|e| self.walk_halt(e, parent_root))?;
        let current = trie::collect_all_bindings_async(store, root)
            .await
            .map_err(|e| self.walk_halt(e, root))?;
        if parent.keys().all(|p| current.contains_key(p)) {
            return Ok(root);
        }
        let augmented = crate::augment_bindings_with_markers(current, &parent, store);
        trie::build_trie(store, &augmented).map_err(|e| self.invariant_halt(e))
    }

    /// Execute the per-write auto-version algorithm for one config
    /// (PROPOSAL-REVISION-AUTO-VERSION-FIX §6.1).
    // step 5 deletes: the synchronous road. ⚠ An unreadable head reads as no
    // head there (a version chained from nothing over the existing head's
    // place, which the CAS-create then refuses as contention).
    #[allow(clippy::disallowed_methods)]
    fn auto_version_once(
        &self,
        config: &RevisionConfig,
        ctx: &ExecutionContext,
    ) -> Result<(), String> {
        let tracked_root_path = self.tracked_root_path(&config.prefix);

        // Resolve prefix to absolute form, then compute the hash-addressed
        // subtree key (EXTENSION-REVISION v3.0 §3.1).
        let abs_prefix = crate::resolve_prefix(&config.prefix, &self.local_peer_id_str);
        let ph = crate::prefix_hash(&abs_prefix);

        let head_path = crate::rev_head_path(&self.local_peer_id_str, &ph);

        for _ in 0..MAX_HEAD_CAS_RETRIES {
            // READ THE HEAD BEFORE THE TRACKED ROOT. The order is the invariant,
            // not a style choice. Within one writer's cascade the root tracker
            // (position 6) stores the tracked root strictly before this hook
            // (position 7) advances the head, so observing another thread's head
            // write implies its tracked-root store is already visible — reading
            // the head first therefore guarantees the root we read below is at
            // least as new as the head we will chain from. Reversed, a thread can
            // read a stale root, then read a head that another writer has since
            // advanced, and CAS a version that drops that writer's path with the
            // dedup check passing.
            let current_head = self.location_index.get(&head_path);

            // §6.1 precondition: tracked root must be populated. If absent, the
            // tracking-config coordination invariant is violated (§6D.5 MUST).
            let tracked_root = self.location_index.get(&tracked_root_path).ok_or_else(|| {
                format!(
                    "auto-version: tracking-config missing or disabled for prefix {:?} \
                     (no binding at {})",
                    config.prefix, tracked_root_path
                )
            })?;

            match self.try_emit_once(config, ctx, &head_path, &ph, current_head, tracked_root)? {
                EmitOutcome::Settled => return Ok(()),
                EmitOutcome::Contended => continue,
            }
        }

        Err(format!(
            "auto-version: head at {} lost {} CAS races — this write is in no version",
            head_path, MAX_HEAD_CAS_RETRIES
        ))
    }

    /// One attempt of the §6.1 emit: dedup, build, and CAS the head forward.
    ///
    /// Split out so the retry loop above has exactly one exit per outcome.
    /// `current_head` and `tracked_root` are the values the caller observed, in
    /// that order; a CAS miss means another cascade advanced the head underneath
    /// us and the caller must re-observe both.
    // step 5 deletes: the synchronous road (see `auto_version_once`).
    #[allow(clippy::disallowed_methods)]
    #[allow(clippy::too_many_arguments)]
    fn try_emit_once(
        &self,
        config: &RevisionConfig,
        ctx: &ExecutionContext,
        head_path: &str,
        ph: &str,
        current_head: Option<Hash>,
        tracked_root: Hash,
    ) -> Result<EmitOutcome, String> {
        let head_entry = current_head
            .and_then(|h| self.content_store.get(&h))
            .and_then(|e| decode_revision_entry(&e));
        let Some(entry) = self.next_version(config, tracked_root, current_head, head_entry)? else {
            return Ok(EmitOutcome::Settled);
        };
        let entry_hash = self.content_store.put(entry).map_err(|e| e.to_string())?;

        // Advance head. §6.1 "Contention handling" names two conformant
        // mechanisms — CAS+retry, or single-writer-per-prefix serialization —
        // and this is the CAS one.
        //
        // It used to be a plain `set()`, justified by a comment claiming
        // SyncTreeHooks "fire synchronously within a single cascade thread" so
        // the serialization arm applied. **That claim was false.**
        // `NotifyingLocationIndex::set_impl` mutates the inner index and then
        // calls `dispatch_event` holding no lock at all, so N threads writing N
        // paths run N cascades — and N copies of this function — concurrently.
        // Two of them would read the same `current_head`, build two entries both
        // chained from it, and both `set()`: last writer wins and the loser's
        // version is orphaned, so the head commits to a root missing that
        // writer's path. Terminal, because the last write of a burst has no next
        // event to re-fire. Measured against a live peer as 4 of 8 concurrent
        // writes left in `status.pending` permanently.
        //
        // Single-writer-per-prefix was the other option and is NOT available
        // here: this write re-enters the cascade, and for a universal-prefix
        // config the path back through the root tracker re-enters this very
        // function for the same prefix — a per-prefix mutex would deadlock.
        let cas = match current_head {
            Some(expected) => self.location_index.compare_and_swap_with_context(
                head_path,
                expected,
                entry_hash,
                ctx.clone(),
            ),
            None => self.location_index.compare_and_create_with_context(
                head_path,
                entry_hash,
                ctx.clone(),
            ),
        };
        if cas.is_err() {
            // Another cascade advanced the head between our read and our write.
            // The entry we just put is unreferenced (content-store puts are
            // idempotent); the caller re-observes and rebuilds from the new head.
            return Ok(EmitOutcome::Contended);
        }

        // Advance active-branch pointer when set (§6.1 algorithm step 4).
        let ab_path = crate::rev_active_branch_path(&self.local_peer_id_str, ph);
        if let Some(ab_hash) = self.location_index.get(&ab_path) {
            if let Some(ab_entity) = self.content_store.get(&ab_hash) {
                if let Some(name) = decode_active_branch_name(&ab_entity) {
                    let branch_path = crate::rev_branch_path(&self.local_peer_id_str, ph, &name);
                    let _cascade =
                        self.location_index
                            .set_with_context(&branch_path, entry_hash, ctx.clone());
                }
            }
        }

        Ok(EmitOutcome::Settled)
    }

    /// ⛔ **ONE emit decision, both roads** (§6.1): the revision entry to
    /// advance the head to, or `None` when the head already records this
    /// root (dedup). The awaited road's is [`Self::next_version_async`]; the
    /// two share [`Self::filter_bindings`] and [`version_entry`].
    // step 5 deletes: the synchronous road's.
    fn next_version(
        &self,
        config: &RevisionConfig,
        tracked_root: Hash,
        current_head: Option<Hash>,
        head_entry: Option<RevisionEntryData>,
    ) -> Result<Option<Entity>, String> {
        // D1 (§6.1) — the version root is the EXCLUDE-FILTERED trie, the same
        // computation `handle_commit` performs; it is NOT the raw tracked root.
        // The tracked root comes from EXTENSION-TREE §3.4.1a's structural
        // summary, which knows nothing of any revision `exclude` ("a direct
        // pointer", no filtering stage) — so adopting it wholesale emitted, one
        // write late, a version whose root committed to exactly the data the
        // config says is not versioned. Suppressing the version FOR an excluded
        // write (`config_matches`, above) is the emission gate, and conflating
        // it with the filter is the trap the ruling names: a version entry's
        // identity IS its root, so the same tree state under the same config
        // minted two different entry hashes depending on which path emitted it.
        let version_root = self.filtered_root(tracked_root, config)?;

        // §6.1 + v3.3 D3 — every path bound in the parent version MUST appear
        // in this one, live or as the canonical deletion marker, and the
        // augmentation runs BEFORE the dedup below. `commit_logic::perform_commit`
        // has always done this; this path did not, so under `auto_version` an
        // unbind simply vanished from the next version and — absence being *no
        // opinion* under v3.1 — a delete never travelled through any merge.
        let version_root = match &head_entry {
            Some(head) => self.with_deletion_markers(version_root, head.root)?,
            None => version_root,
        };

        version_entry(version_root, current_head, head_entry.as_ref())
    }

    /// [`Self::next_version`] through the snapshot walks that wait and fail
    /// ([`Self::filtered_root_async`], [`Self::with_deletion_markers_async`]):
    /// the same decision, every step in the same order.
    async fn next_version_async(
        &self,
        config: &RevisionConfig,
        tracked_root: Hash,
        current_head: Option<Hash>,
        head_entry: Option<RevisionEntryData>,
    ) -> Result<Option<Entity>, entity_store::CascadeHalt> {
        let version_root = self.filtered_root_async(tracked_root, config).await?;
        let version_root = match &head_entry {
            Some(head) => {
                self.with_deletion_markers_async(version_root, head.root)
                    .await?
            }
            None => version_root,
        };
        version_entry(version_root, current_head, head_entry.as_ref())
            .map_err(|e| self.invariant_halt(e))
    }

    /// [`Self::auto_version_once`] through the reads and writes that wait.
    ///
    /// ⛔ **A head, tracked root, head entry or active branch this peer could
    /// not READ halts `500 storage_error`** — never a version chained from no
    /// head, an emit skipped, or a branch left behind. A body not kept, or a
    /// branch bind refused, halts too. The order (head before tracked root)
    /// and the CAS retry are the synchronous road's.
    async fn auto_version_once_async(
        &self,
        config: &RevisionConfig,
        ctx: &ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        let tracked_root_path = self.tracked_root_path(&config.prefix);
        let abs_prefix = crate::resolve_prefix(&config.prefix, &self.local_peer_id_str);
        let ph = crate::prefix_hash(&abs_prefix);
        let head_path = crate::rev_head_path(&self.local_peer_id_str, &ph);
        let index = self.location_index.as_ref();
        let store = self.content_store.as_ref();

        for _ in 0..MAX_HEAD_CAS_RETRIES {
            // READ THE HEAD BEFORE THE TRACKED ROOT (see `auto_version_once`).
            let current_head = index
                .lookup(&head_path)
                .await
                .map_err(|e| self.storage_halt(&e, &head_path))?;
            let tracked_root = index
                .lookup(&tracked_root_path)
                .await
                .map_err(|e| self.storage_halt(&e, &tracked_root_path))?
                .ok_or_else(|| {
                    self.invariant_halt(format!(
                        "auto-version: tracking-config missing or disabled for prefix {:?} \
                         (no binding at {})",
                        config.prefix, tracked_root_path
                    ))
                })?;
            let head_entry = match current_head {
                Some(h) => store
                    .load(&h)
                    .await
                    .map_err(|e| self.storage_halt(&e, &head_path))?
                    .and_then(|e| decode_revision_entry(&e)),
                None => None,
            };
            let Some(entry) = self
                .next_version_async(config, tracked_root, current_head, head_entry)
                .await?
            else {
                return Ok(());
            };
            let entry_hash = store
                .put(entry)
                .map_err(|e| self.storage_halt(&e, "the revision entry"))?;
            let cas = match current_head {
                Some(expected) => index
                    .compare_and_swap_async(&head_path, expected, entry_hash, ctx.clone())
                    .await
                    .map(|_| ()),
                None => index
                    .compare_and_create_async(&head_path, entry_hash, ctx.clone())
                    .await
                    .map(|_| ()),
            };
            if cas.is_err() {
                continue;
            }

            // Advance active-branch pointer when set (§6.1 algorithm step 4).
            let ab_path = crate::rev_active_branch_path(&self.local_peer_id_str, &ph);
            let Some(ab_hash) = index
                .lookup(&ab_path)
                .await
                .map_err(|e| self.storage_halt(&e, &ab_path))?
            else {
                return Ok(());
            };
            let Some(ab_entity) = store
                .load(&ab_hash)
                .await
                .map_err(|e| self.storage_halt(&e, &ab_path))?
            else {
                return Ok(());
            };
            let Some(name) = decode_active_branch_name(&ab_entity) else {
                return Ok(());
            };
            let branch_path = crate::rev_branch_path(&self.local_peer_id_str, &ph, &name);
            let cascade = index.set_async(&branch_path, entry_hash, ctx.clone()).await;
            return entity_handler::refused_as_store_error(&cascade, &branch_path)
                .map_err(|e| self.storage_halt(&e, &branch_path));
        }
        Err(self.invariant_halt(format!(
            "auto-version: head at {} lost {} CAS races — this write is in no version",
            head_path, MAX_HEAD_CAS_RETRIES
        )))
    }

    /// A read or write the store could not do: an ERRORED halt.
    fn storage_halt(&self, e: &entity_store::StoreError, at: &str) -> entity_store::CascadeHalt {
        let (status, code) = entity_handler::store_refusal(e);
        entity_store::CascadeHalt {
            consumer_name: self.name().to_string(),
            error_code: status,
            wire_code: code.to_string(),
            error_message: format!("auto-version: {at}: {e}"),
            is_error: true,
        }
    }

    /// The §6D.5 invariant halt both roads answer.
    fn invariant_halt(&self, e: String) -> entity_store::CascadeHalt {
        tracing::error!(error = %e, "revision: auto-version failed — halting cascade");
        entity_store::CascadeHalt {
            consumer_name: self.name().to_string(),
            error_code: 500,
            wire_code: "internal_error".to_string(),
            error_message: format!("auto-version invariant violation: {}", e),
            is_error: false,
        }
    }

    /// The hook's guards, both roads: `false` for a write this engine never
    /// versions (its own subtree — a config write there invalidates the cache
    /// — and the tracker's outputs, H-5 rule 5).
    fn versions_on(&self, event: &TreeChangeEvent) -> bool {
        if event.path.starts_with(&self.revision_path_prefix) {
            if is_prefix_config_path(&event.path, &self.revision_path_prefix) {
                self.invalidate_config_cache();
            }
            return false;
        }
        !(event.path == self.root_path_exact || event.path.starts_with(&self.root_path_prefix))
    }
}

/// ⛔ **ONE dedup and build, both roads** (§6.1): `None` when the head already
/// records `version_root`, else the entry chained from `current_head`.
fn version_entry(
    version_root: Hash,
    current_head: Option<Hash>,
    head_entry: Option<&RevisionEntryData>,
) -> Result<Option<Entity>, String> {
    // Dedup: if current head already records this root, nothing to do.
    if let Some(entry) = head_entry {
        if entry.root == version_root {
            return Ok(None);
        }
    }

    // Build the new revision entry.
    let mut parents: Vec<Hash> = current_head.into_iter().collect();
    trie::sorted_parents(&mut parents);
    build_revision_entry(&RevisionEntryData {
        root: version_root,
        parents,
    })
    .map(Some)
}

/// An auto-version-enabled `system/revision/config`, or `None`.
fn auto_version_config(entity: &Entity) -> Option<RevisionConfig> {
    if entity.entity_type != "system/revision/config" {
        return None;
    }
    decode_revision_config(&entity.data).filter(|c| c.auto_version)
}

/// Result of one [`RevisionEngine::try_emit_once`] attempt.
///
/// `Contended` is not a failure: it means the head moved under us and the emit
/// must be rebuilt from the newer head. It is deliberately NOT an `Ok(())` the
/// caller can drop on the floor — the last write of a burst has no next event,
/// so an emit abandoned here is a write that ends up in no version at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmitOutcome {
    Settled,
    Contended,
}

/// Bound on [`RevisionEngine::auto_version_once`]'s CAS-retry loop.
///
/// A losing attempt means another writer's cascade advanced this prefix's head
/// in between our read and our CAS, so the bound is a bound on simultaneous
/// writers to one tracked prefix. Exhaustion halts the cascade rather than
/// abandoning the emit quietly: `entity-core-go`'s equivalent give-up
/// ("next event will retry") is precisely what made the same class of loss
/// terminal there, and the last write of a burst has no next event.
const MAX_HEAD_CAS_RETRIES: usize = 64;

impl SyncTreeHook for RevisionEngine {
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        ctx: &mut ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        if !self.versions_on(event) {
            return Ok(());
        }
        for config in self.matching_configs(&event.path) {
            match self.auto_version_once(&config, ctx) {
                Ok(()) => tracing::debug!(
                    prefix = %config.prefix,
                    path = %event.path,
                    "revision: auto-version fired"
                ),
                Err(e) => return Err(self.invariant_halt(e)),
            }
        }
        Ok(())
    }

    /// ⛔ **A config, head or branch this peer could not READ halts `500
    /// storage_error`** — see [`RevisionEngine::auto_version_once_async`].
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            if !self.versions_on(event) {
                return Ok(());
            }
            let configs = self
                .loaded_auto_version_configs()
                .await
                .map_err(|e| self.storage_halt(&e, "the auto-version configs"))?;
            for config in configs
                .into_iter()
                .filter(|c| self.config_matches(&event.path, c))
            {
                self.auto_version_once_async(&config, ctx).await?;
                tracing::debug!(
                    prefix = %config.prefix,
                    path = %event.path,
                    "revision: auto-version fired"
                );
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        "revision/auto-version"
    }

    fn handler_pattern(&self) -> &str {
        "system/revision"
    }
}

/// EXTENSION-REVISION §2.4 `glob_match` — the `exclude` / `exclude_types`
/// matcher, **exactly four forms and no others**, tested in the spec's order.
/// `subject` is the prefix-relative path for `exclude` and the entity type
/// name for `exclude_types`.
///
/// 1. `*` — MATCH-ALL.
/// 2. `<lit>/*` — SUBTREE PREFIX, identical to ENTITY-CORE-PROTOCOL §5.4
///    `matches_pattern`: the `*` crosses `/` at ANY depth. The trailing `*` is
///    dropped and the `/` is RETAINED, so `system/revision/*` reaches
///    `system/revision/head/{H}/deep` yet not the sibling `system/revisionary`.
///    This is why §6.1's Reentrancy exclusion needs no second wildcard.
/// 3. `*<lit>` — TRAILING LITERAL, a byte-suffix over the WHOLE subject; `/` is
///    NOT special. `*.cache` matches `a/b/foo.cache` and `.cache`, not
///    `a/cache/b` or `foo.cache.tmp`. The one form beyond §5.4's vocabulary, and
///    it exists for match-by-extension.
/// 4. `<lit>` — EXACT. `docs` matches `docs`, **not** `docs/x` — the old
///    literal-prefix fallback here was over-exclusion with no pattern
///    authorizing it.
///
/// The grammar is CLOSED and hash-determining: it decides trie membership,
/// membership decides the version `root`, and `root` is the version entry's
/// identity — two peers reading a pattern differently mint different version
/// hashes for identical content with nothing failing anywhere. There is no `**`
/// and no segment-scoped `*`; anything outside the four forms is refused at
/// config write by [`valid_exclude_pattern`] (§4.4.17 V6) and never reaches here.
pub(crate) fn glob_match(pattern: &str, subject: &str) -> bool {
    // 1. MATCH-ALL
    if pattern == "*" {
        return true;
    }
    // 2. SUBTREE PREFIX — drop the `*`, retain the `/`.
    if pattern.ends_with("/*") {
        return subject.starts_with(&pattern[..pattern.len() - 1]);
    }
    // 3. TRAILING LITERAL — whole-subject byte suffix.
    if let Some(lit) = pattern.strip_prefix('*') {
        return subject.ends_with(lit);
    }
    // 4. EXACT
    subject == pattern
}

/// EXTENSION-REVISION §4.4.17 **V6** — an `exclude` / `exclude_types` pattern
/// MUST be one of [`glob_match`]'s four forms and nothing else: at most one
/// `*`, positioned as the whole pattern, the final character after a `/`, or
/// the first character. `**`, `a/**/b`, `a*b` and `*a*` are all
/// `400 config/invalid-exclude-pattern`.
///
/// This is the load-bearing half of the rule. A matcher that merely *omits*
/// `**` and one that *rejects* it are indistinguishable until a config carries
/// one — and a stored pattern two peers evaluate differently is a DAG fork by
/// configuration. Refusing at write time is what makes the grammar closed
/// rather than merely described.
pub(crate) fn valid_exclude_pattern(pattern: &str) -> bool {
    match pattern.matches('*').count() {
        0 => true, // form 4 — exact
        1 => {
            pattern == "*"                  // form 1
                || pattern.ends_with("/*")  // form 2 — final char, preceded by `/`
                || pattern.starts_with('*') // form 3 — first char
        }
        _ => false, // two or more `*`
    }
}

/// Test whether `path` is a hash-addressed prefix config entry under
/// `revision_prefix` (= `/{pid}/system/revision/`). The expected shape is
/// `{revision_prefix}{hex(H)}/config`.
///
/// **The hex width follows the hash's own leading format byte and is never a
/// constant** (`SPECIFICATION-FORMAT` §8.4.5): 66 chars under ECFv1-SHA-256
/// (`00`), 98 under ECFv1-SHA-384 (`01`). The former fixed-66 was silent while
/// one algorithm shipped and stopped recognising the peer's *own* prefix-config
/// entries the moment its home format was SHA-384 — the writer emits
/// `Hash::to_hex`, which is format-relative, so this reader disagreed with its
/// own writer. Checking the declared format's implied length is strictly
/// stronger than a constant: it also rejects a 98-char string claiming `00`.
fn is_prefix_config_path(path: &str, revision_prefix: &str) -> bool {
    let rest = match path.strip_prefix(revision_prefix) {
        Some(r) => r,
        None => return false,
    };
    let hash_part = match rest.strip_suffix("/config") {
        Some(h) => h,
        None => return false,
    };
    if !hash_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    hex_width_matches_its_format_byte(hash_part)
}

/// Whether `hex` is a full-wire-form content-hash hex whose character count is
/// the one its own leading format byte implies (§8.4.5). Single-byte format
/// codes only — no multi-byte LEB128 code is allocated (v7.67 §5.4).
fn hex_width_matches_its_format_byte(hex: &str) -> bool {
    if hex.len() < 2 {
        return false;
    }
    let Ok(code) = u8::from_str_radix(&hex[0..2], 16) else {
        return false;
    };
    match entity_hash::digest_len_for_format(code) {
        Some(digest) => hex.len() == 2 + digest * 2,
        None => false,
    }
}

pub(crate) fn decode_active_branch_name(entity: &Entity) -> Option<String> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("name") {
            return v.as_text().map(|s| s.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Config decoding
// ---------------------------------------------------------------------------

/// Default value for `merge_order` when unset — required for p2p convergence
/// across peers without coordination (PROPOSAL-REVISION-AUTO-VERSION-FIX §6D.1).
pub const DEFAULT_MERGE_ORDER: &str = "deterministic";

/// Default value for `checkout_under_auto_version` when unset
/// (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A.4).
pub const DEFAULT_CHECKOUT_POLICY: &str = "warn";

/// §6.1's required excludes: **five subtrees of the LOCAL namespace**, each
/// `/{local}/{entry}/` (REVISION 3.17 DRAFT 3 H-6 rule 1) — the paths this
/// peer's own engine writes. A prefix in another namespace encompasses none of
/// them. Judged in the prefix's frame by [`required_in_frame`].
pub const REQUIRED_EXCLUDES: &[&str] = &[
    "system/revision",
    "system/tree/root",
    "system/tree/tracking-config",
    "system/history",
    "system/clock",
];

#[derive(Clone)]
pub struct RevisionConfig {
    pub prefix: String,
    pub auto_version: bool,
    pub merge_order: String,
    pub oscillation_depth: Option<u64>,
    pub exclude: Vec<String>,
    pub exclude_types: Vec<String>,
    pub checkout_under_auto_version: String,
}

/// `data` (a `system/revision/config` record) with its `prefix` member set to
/// `prefix`, every other member kept, re-encoded as ECF. `None` if `data` is
/// not a CBOR map. The config handler's write-time resolution
/// (REVISION §1: stored prefixes are absolute) goes through here.
pub fn with_prefix(data: &[u8], prefix: &str) -> Option<Vec<u8>> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let mut entries = val.into_map().ok()?;
    match entries
        .iter_mut()
        .find(|(k, _)| k.as_text() == Some("prefix"))
    {
        Some((_, v)) => *v = entity_ecf::text(prefix),
        None => entries.push((entity_ecf::text("prefix"), entity_ecf::text(prefix))),
    }
    Some(entity_ecf::to_ecf(&ciborium::Value::Map(entries)))
}

pub fn decode_revision_config(data: &[u8]) -> Option<RevisionConfig> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;

    let mut prefix = None;
    let mut auto_version = false;
    let mut merge_order: Option<String> = None;
    let mut oscillation_depth = None;
    let mut exclude = Vec::new();
    let mut exclude_types = Vec::new();
    let mut checkout_policy: Option<String> = None;

    for (k, v) in map {
        match k.as_text()? {
            "prefix" => {
                prefix = v.as_text().map(|s| s.to_string());
            }
            "auto_version" => {
                auto_version = v.as_bool().unwrap_or(false);
            }
            "merge_order" => {
                merge_order = v.as_text().map(|s| s.to_string());
            }
            "oscillation_depth" => {
                oscillation_depth = v.as_integer().map(|i| i128::from(i) as u64);
            }
            "exclude" => {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_text() {
                            exclude.push(s.to_string());
                        }
                    }
                }
            }
            "exclude_types" => {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_text() {
                            exclude_types.push(s.to_string());
                        }
                    }
                }
            }
            "checkout_under_auto_version" => {
                checkout_policy = v.as_text().map(|s| s.to_string());
            }
            _ => {}
        }
    }

    Some(RevisionConfig {
        prefix: prefix?,
        auto_version,
        merge_order: merge_order.unwrap_or_else(|| DEFAULT_MERGE_ORDER.to_string()),
        oscillation_depth,
        exclude,
        exclude_types,
        checkout_under_auto_version: checkout_policy
            .unwrap_or_else(|| DEFAULT_CHECKOUT_POLICY.to_string()),
    })
}

/// Strip leading and trailing `/` from a prefix, yielding its canonical form.
/// `"/"` and `""` both collapse to `""` (the universal-tree canonical form).
/// Used for both storage-path substitution (EXTENSION-TREE §3.4.1) and
/// exclude-rule matching.
///
/// ⚠ **This trims slashes and nothing else, so it is right only for a prefix
/// already peer-relative.** A stored prefix is absolute (REVISION §1), and
/// `/{peer}/project/` trims to `{peer}/project`. Every site that compares a
/// prefix with a peer-relative path, or names a local storage path from it,
/// calls [`local_canonical_prefix`].
pub fn canonicalize_prefix(prefix: &str) -> String {
    prefix.trim_matches('/').to_string()
}

/// The canonical form of a config prefix **in this peer's namespace**:
/// resolved to absolute (REVISION §1's *Prefix convention*), the
/// `/{local_peer_id}` segment stripped, slashes trimmed. `"project/"` and
/// `"/{local}/project/"` are one config (they hash to one `ph`), and both
/// yield `"project"`. `"/"` and `"/{local}/"` yield `""`.
///
/// `None` for a prefix in **another** peer's namespace: no local write
/// matches it, it names no local tracked root, and the §6.1 required
/// excludes, which protect this peer's engine paths, do not apply to it.
pub fn local_canonical_prefix(prefix: &str, local_peer_id: &str) -> Option<String> {
    let absolute = crate::resolve_prefix(prefix, local_peer_id);
    let trimmed = absolute.trim_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    match trimmed.strip_prefix(local_peer_id) {
        Some("") => Some(String::new()),
        Some(rest) if rest.starts_with('/') => Some(rest.trim_start_matches('/').to_string()),
        _ => None,
    }
}

/// Validate a revision config against the PROPOSAL-REVISION-AUTO-VERSION-FIX
/// normative rules. Returns `Err` describing the first violation found.
///
/// Currently enforces:
/// - §6D.4 — when `auto_version: true` and the prefix encompasses a required-
///   exclude path, that path MUST appear (or be covered by) the `exclude` list.
/// - checkout policy and merge_order values are validated against the
///   enumerated options.
///
/// ⚠ Reads `config.prefix` as **peer-relative**. A peer validating a config it
/// stores calls [`validate_revision_config_for`], which judges the required
/// excludes against the prefix as this peer resolves it — here a peer-qualified
/// `/{peer}/` encompasses nothing and the reentrancy guard never runs.
pub fn validate_revision_config(config: &RevisionConfig) -> Result<(), ConfigValidationError> {
    // Peer-relative reading: an absolute prefix is read as under a placeholder
    // local namespace, so `"/"` here means the whole local namespace.
    const LOCAL: &str = "{local}";
    let mut framed = config.clone();
    if framed.prefix.starts_with('/') {
        framed.prefix = format!("/{}{}", LOCAL, framed.prefix);
    }
    validate_in_frame(&framed, LOCAL)
}

/// [`validate_revision_config`], with the prefix resolved in `local_peer_id`'s
/// namespace: the frame the runtime matches in (H-6 rule 3).
pub fn validate_revision_config_for(
    config: &RevisionConfig,
    local_peer_id: &str,
) -> Result<(), ConfigValidationError> {
    validate_in_frame(config, local_peer_id)
}

fn validate_in_frame(
    config: &RevisionConfig,
    local_peer_id: &str,
) -> Result<(), ConfigValidationError> {
    if config.prefix.is_empty() {
        return Err(ConfigValidationError {
            code: "config/invalid-prefix".into(),
            message: "prefix must not be empty".into(),
            status: 400,
        });
    }
    // H-5 rule 4 (§3.4.1a): a prefix is configured here, so a prefix that does
    // not end with `/` is refused here — `/{p}` and `/{p}/` would configure
    // one subtree twice.
    if !entity_tree::root_tracker::valid_tracking_prefix(&config.prefix) {
        return Err(ConfigValidationError {
            code: "invalid_params".into(),
            message: format!(
                "prefix {:?} must end with \"/\" (EXTENSION-TREE §3.4.1a)",
                config.prefix
            ),
            status: 400,
        });
    }

    // V6 (§4.4.17) — every exclude / exclude_types pattern is one of §2.4's
    // four forms. Checked BEFORE the required-exclude coverage below, so a
    // pattern we cannot evaluate is never *interpreted* by a coverage check on
    // its way to being stored.
    for (field, patterns) in [
        ("exclude", &config.exclude),
        ("exclude_types", &config.exclude_types),
    ] {
        for pattern in patterns {
            if !valid_exclude_pattern(pattern) {
                return Err(ConfigValidationError {
                    code: "config/invalid-exclude-pattern".into(),
                    message: format!(
                        "{} pattern {:?} is not one of §2.4's four forms \
                         (*, <literal>/*, *<literal>, exact): a valid pattern has at most \
                         one *, either the whole pattern, the final char after a /, or the \
                         first char",
                        field, pattern
                    ),
                    status: 400,
                });
            }
        }
    }

    match config.merge_order.as_str() {
        "deterministic" | "caller-perspective" => {}
        other => {
            return Err(ConfigValidationError {
                code: "config/invalid-merge-order".into(),
                message: format!(
                    "merge_order {:?}: must be \"deterministic\" or \"caller-perspective\"",
                    other
                ),
                status: 400,
            });
        }
    }

    if let Some(depth) = config.oscillation_depth {
        if depth < 2 {
            return Err(ConfigValidationError {
                code: "config/oscillation-depth-below-minimum".into(),
                message: format!("oscillation_depth {} is below minimum 2", depth),
                status: 400,
            });
        }
    }

    match config.checkout_under_auto_version.as_str() {
        "allow" | "warn" | "deny" => {}
        other => {
            return Err(ConfigValidationError {
                code: "config/invalid-checkout-policy".into(),
                message: format!(
                    "checkout_under_auto_version {:?}: must be \"allow\", \"warn\", or \"deny\"",
                    other
                ),
                status: 400,
            });
        }
    }

    if !config.auto_version {
        return Ok(());
    }

    for required in REQUIRED_EXCLUDES {
        let Some(pattern) = required_in_frame(&config.prefix, local_peer_id, required) else {
            continue;
        };
        if !exclude_covers(&config.exclude, &pattern) {
            return Err(ConfigValidationError {
                code: "config/missing-required-exclude".into(),
                message: format!(
                    "auto_version enabled on prefix {:?} reaches the local engine subtree \
                     {:?}; add exclude {:?} (or a <literal>/* containing it, or \"*\") — \
                     patterns are relative to the prefix (§2.4, H-6)",
                    config.prefix, required, pattern,
                ),
                status: 400,
            });
        }
    }
    Ok(())
}

/// H-6 rule 2: the exclude pattern, **in the prefix's own frame**, that keeps the
/// local subtree `/{local}/{sub}/` out of a version — `None` when the prefix
/// does not reach it (another namespace, or a disjoint local prefix).
///
/// - the prefix is at or above the subtree: the subtree's remainder, `rel/*`
///   (`"/"` → `{local}/system/history/*`; `/{local}/` → `system/history/*`;
///   `/{local}/system/` → `history/*`); `*` when the prefix IS the subtree;
/// - the prefix is inside it (`system/history/sub/`): `*`.
pub fn required_in_frame(prefix: &str, local_peer_id: &str, sub: &str) -> Option<String> {
    let absolute = entity_tree::root_tracker::absolute_prefix(prefix, local_peer_id);
    let subtree = format!("/{}/{}/", local_peer_id, sub);
    if let Some(rel) = subtree.strip_prefix(&absolute) {
        let rel = rel.trim_end_matches('/');
        return Some(if rel.is_empty() {
            "*".to_string()
        } else {
            format!("{}/*", rel)
        });
    }
    absolute.starts_with(&subtree).then(|| "*".to_string())
}

/// Does the exclude list keep `pattern`'s subtree out? The pattern itself, `*`,
/// or a form-2 `<literal>/*` whose subtree contains it — so `system/*` covers
/// `system/history/*`, the §6.1 shorthand in the `/{local}/` frame. An exact
/// pattern (form 4) or a trailing literal (form 3) never covers a subtree.
fn exclude_covers(excludes: &[String], pattern: &str) -> bool {
    let subtree = pattern.strip_suffix('*').unwrap_or(pattern);
    excludes.iter().any(|e| {
        e == "*"
            || e == pattern
            || (pattern != "*"
                && e.strip_suffix('*')
                    .is_some_and(|lit| lit.ends_with('/') && subtree.starts_with(lit)))
    })
}

#[derive(Debug, Clone)]
pub struct ConfigValidationError {
    pub code: String,
    pub message: String,
    pub status: u32,
}

// ---------------------------------------------------------------------------
// ConfigCoordinationHook
// ---------------------------------------------------------------------------

/// SyncTreeHook that coordinates `system/tree/tracking-config` state with
/// `system/revision/config/*` writes (filtered by entity type).
///
/// When a revision config is written with `auto_version: true`, ensures a
/// `system/tree/tracking-config` entity exists for the prefix with
/// `enabled: true`. When the revision config is removed or `auto_version`
/// flips to `false`, disables the matching tracking-config entity.
///
/// This is the config-write-time side of the coordination specified in
/// PROPOSAL-REVISION-AUTO-VERSION-FIX §4 "Trie root tracking coordination":
/// a valid tracking-config MUST exist whenever auto-version is enabled, and
/// the revision extension owns enforcing that invariant. The hook fires
/// inline during the same tree write that produced the revision config,
/// so the two entities stay in sync within a single emit cascade.
///
/// Validation: configs that fail `validate_revision_config` are logged and
/// skipped. Write-time rejection of such configs (spec §6D.4) is not yet
/// plumbed at the tree-write boundary; the runtime emit-time error (§6D.5)
/// will be added with the auto-version hook in a later stage.
pub struct ConfigCoordinationHook {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    /// Pre-computed `/{peer_id}/system/revision/` for detecting config events
    /// at `/{pid}/system/revision/{66hex}/config`.
    revision_prefix: String,
    local_peer_id: String,
}

impl ConfigCoordinationHook {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let revision_prefix = format!("/{}/system/revision/", &local_peer_id);
        Self {
            content_store,
            location_index,
            revision_prefix,
            local_peer_id,
        }
    }

    // step 5 deletes: the synchronous write, for the synchronous write road.
    #[allow(clippy::disallowed_methods)]
    fn write_tracking_config(&self, prefix: &str, enabled: bool, ctx: &ExecutionContext) {
        let Some(entity) = tracking_config_entity_for(prefix, &self.local_peer_id, enabled) else {
            tracing::error!(prefix = %prefix, "failed to build tracking-config entity");
            return;
        };
        let hash = match self.content_store.put(entity) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(error = %e, "tracking-config content_store.put failed");
                return;
            }
        };
        let path = tracking_config_path_for(&self.local_peer_id, prefix);
        let _cascade = self
            .location_index
            .set_with_context(&path, hash, ctx.clone());
        if !enabled {
            remove_legacy_tracking_config(
                self.location_index.as_ref(),
                &self.local_peer_id,
                prefix,
                ctx,
            );
        }
        tracing::debug!(
            path = %path,
            enabled,
            "revision: tracking-config coordinated"
        );
    }

    fn coordinate_from_config(&self, config: &RevisionConfig, ctx: &ExecutionContext) {
        if let Err(e) = validate_revision_config_for(config, &self.local_peer_id) {
            tracing::error!(
                prefix = %config.prefix,
                error = %e.message,
                "revision: invalid config; skipping tracking-config coordination"
            );
            return;
        }
        // Every namespace, a foreign one included (H-5 rule 1): a configured
        // prefix is tracked where it points.
        self.write_tracking_config(&config.prefix, config.auto_version, ctx);
    }

    // step 5 deletes: the synchronous read, for the synchronous write road.
    // ⚠ An unreadable config is *no config* there: a written one goes
    // unvalidated and uncoordinated, a removed one keeps its tracking.
    #[allow(clippy::disallowed_methods)]
    fn decode_config_at(&self, hash: &entity_hash::Hash) -> Option<RevisionConfig> {
        top_level_config(&self.content_store.get(hash)?)
    }

    /// [`Self::decode_config_at`] through `load`: a body that could not be
    /// read halts.
    async fn load_config_at(
        &self,
        hash: &entity_hash::Hash,
    ) -> Result<Option<RevisionConfig>, entity_store::CascadeHalt> {
        Ok(self
            .content_store
            .load(hash)
            .await
            .map_err(|e| self.storage_halt(&e, &format!("the config {hash}")))?
            .and_then(|e| top_level_config(&e)))
    }

    /// [`Self::write_tracking_config`] through the awaited writes. ⛔ A body
    /// not kept, a bind refused, or a legacy key that could not be read or
    /// unbound halts: the tracker would otherwise go on tracking (or not) a
    /// prefix the config says otherwise about.
    async fn write_tracking_config_async(
        &self,
        prefix: &str,
        enabled: bool,
        ctx: &ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        let Some(entity) = tracking_config_entity_for(prefix, &self.local_peer_id, enabled) else {
            tracing::error!(prefix = %prefix, "failed to build tracking-config entity");
            return Ok(());
        };
        let path = tracking_config_path_for(&self.local_peer_id, prefix);
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| self.storage_halt(&e, &path))?;
        let cascade = self
            .location_index
            .set_async(&path, hash, ctx.clone())
            .await;
        entity_handler::refused_as_store_error(&cascade, &path)
            .map_err(|e| self.storage_halt(&e, &path))?;
        if !enabled {
            remove_legacy_tracking_config_async(
                self.location_index.as_ref(),
                &self.local_peer_id,
                prefix,
                ctx,
            )
            .await
            .map_err(|e| self.storage_halt(&e, "the legacy tracking-config"))?;
        }
        tracing::debug!(path = %path, enabled, "revision: tracking-config coordinated");
        Ok(())
    }

    /// ⛔ **ONE §6D.4 verdict, both roads**: a written config that fails
    /// validation halts the cascade with its own pair.
    fn validated(&self, config: &RevisionConfig) -> Result<(), entity_store::CascadeHalt> {
        validate_revision_config_for(config, &self.local_peer_id).map_err(|e| {
            tracing::error!(
                prefix = %config.prefix,
                error = %e.message,
                "revision: invalid config written directly — halting cascade"
            );
            entity_store::CascadeHalt {
                consumer_name: self.name().to_string(),
                error_code: e.status,
                // ⛔ **The split found this one.** The halt's single field was
                // read as the wire `code`, so this site put `"{code}:
                // {message}"` — the code, a colon, a space and a sentence —
                // into the `code` field of the partial-result a peer branches
                // on. The code was always right here and always arrived
                // concatenated with its own message.
                wire_code: e.code.to_string(),
                error_message: e.message.to_string(),
                is_error: false,
            }
        })
    }

    fn storage_halt(&self, e: &entity_store::StoreError, at: &str) -> entity_store::CascadeHalt {
        let (status, code) = entity_handler::store_refusal(e);
        entity_store::CascadeHalt {
            consumer_name: self.name().to_string(),
            error_code: status,
            wire_code: code.to_string(),
            error_message: format!("config coordination: {at}: {e}"),
            is_error: true,
        }
    }
}

/// Only top-level config entities; sub-config types like
/// `system/revision/config/merge/**` share the path tree and are skipped.
fn top_level_config(entity: &Entity) -> Option<RevisionConfig> {
    if entity.entity_type != "system/revision/config" {
        return None;
    }
    decode_revision_config(&entity.data)
}

impl SyncTreeHook for ConfigCoordinationHook {
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        ctx: &mut ExecutionContext,
    ) -> Result<(), entity_store::CascadeHalt> {
        if !is_prefix_config_path(&event.path, &self.revision_prefix) {
            return Ok(());
        }
        match event.change_type {
            ChangeType::Created | ChangeType::Modified => {
                if let Some(config) = self.decode_config_at(&event.hash) {
                    self.validated(&config)?;
                    self.coordinate_from_config(&config, ctx);
                }
            }
            ChangeType::Deleted => {
                if let Some(prev) = event.previous_hash {
                    if let Some(config) = self.decode_config_at(&prev) {
                        self.write_tracking_config(&config.prefix, false, ctx);
                    }
                }
            }
        }
        Ok(())
    }

    /// ⛔ **A config this peer could not READ halts `500 storage_error`**:
    /// read as absent, a written config went unvalidated and its prefix
    /// untracked, and a removed one went on being tracked.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            if !is_prefix_config_path(&event.path, &self.revision_prefix) {
                return Ok(());
            }
            match event.change_type {
                ChangeType::Created | ChangeType::Modified => {
                    if let Some(config) = self.load_config_at(&event.hash).await? {
                        self.validated(&config)?;
                        // Validated above: `coordinate_from_config`'s own check
                        // is the same verdict.
                        self.write_tracking_config_async(&config.prefix, config.auto_version, ctx)
                            .await?;
                    }
                }
                ChangeType::Deleted => {
                    if let Some(prev) = event.previous_hash {
                        if let Some(config) = self.load_config_at(&prev).await? {
                            self.write_tracking_config_async(&config.prefix, false, ctx)
                                .await?;
                        }
                    }
                }
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        "revision/config-coordination"
    }

    fn handler_pattern(&self) -> &str {
        "system/revision/config"
    }
}

pub fn build_tracking_config_entity(canonical: &str, enabled: bool) -> Option<Entity> {
    let prefix = tracking_prefix_field(canonical);
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("enabled"), entity_ecf::bool_val(enabled)),
        (entity_ecf::text("prefix"), entity_ecf::text(&prefix)),
    ]));
    Entity::new("system/tree/tracking-config", data).ok()
}

fn tracking_prefix_field(canonical: &str) -> String {
    if canonical.is_empty() {
        "/".to_string()
    } else {
        format!("{}/", canonical)
    }
}

/// Where REVISION keeps the tracking-config for `prefix` (any spelling):
/// `system/tree/tracking-config/{normalize_prefix_key}`, `…/root` for `"/"`.
///
/// ⛔ Keyed by the ABSOLUTE prefix (H-5 rule 3), so `/{X}/data/` and a local
/// `{X}/data/` are two configs. The pre-cut-B key was the local canonical form
/// ([`tracking_config_path`]), which collapsed `"/"` and `/{local}/` and could
/// not name a foreign prefix at all.
pub fn tracking_config_path_for(local_peer_id: &str, prefix: &str) -> String {
    let key = entity_tree::root_tracker::normalize_prefix_key(prefix, local_peer_id);
    let base = format!("/{}/system/tree/tracking-config/", local_peer_id);
    if key.is_empty() {
        format!("{}root", base)
    } else {
        format!("{}{}", base, key)
    }
}

/// A tracking-config for `prefix`, carrying the prefix ABSOLUTE ("a path is
/// absolute at every layer", H-5): the tracker then reads exactly what REVISION
/// keyed it by.
pub fn tracking_config_entity_for(
    prefix: &str,
    local_peer_id: &str,
    enabled: bool,
) -> Option<Entity> {
    entity_tree::root_tracker::tracking_config_entity(
        &entity_tree::root_tracker::absolute_prefix(prefix, local_peer_id),
        enabled,
    )
}

/// Unbind the tracking-config a pre-cut-B build wrote for a LOCAL `prefix` at
/// its local-canonical key, so a persisted peer upgraded across B-4 does not
/// keep tracking a prefix whose config is gone. A no-op when nothing is bound
/// there, and for a foreign prefix (which had no key).
// step 5 deletes: the synchronous unbind, for the synchronous write road.
#[allow(clippy::disallowed_methods)]
pub(crate) fn remove_legacy_tracking_config(
    location_index: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    prefix: &str,
    ctx: &ExecutionContext,
) {
    let Some(canonical) = local_canonical_prefix(prefix, local_peer_id) else {
        return;
    };
    let legacy = tracking_config_path(local_peer_id, &canonical);
    if legacy != tracking_config_path_for(local_peer_id, prefix)
        && location_index.get(&legacy).is_some()
    {
        let _ = location_index.remove_with_context(&legacy, ctx.clone());
    }
}

/// [`remove_legacy_tracking_config`] through the awaited read and unbind:
/// `Err` when the legacy key could not be read or its unbind was refused.
pub(crate) async fn remove_legacy_tracking_config_async(
    location_index: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    prefix: &str,
    ctx: &ExecutionContext,
) -> Result<(), entity_store::StoreError> {
    let Some(canonical) = local_canonical_prefix(prefix, local_peer_id) else {
        return Ok(());
    };
    let legacy = tracking_config_path(local_peer_id, &canonical);
    if legacy == tracking_config_path_for(local_peer_id, prefix)
        || !location_index.probe(&legacy).await?
    {
        return Ok(());
    }
    let (_, cascade) = location_index.remove_async(&legacy, ctx.clone()).await;
    entity_handler::refused_as_store_error(&cascade, &legacy)
}

/// The pre-cut-B local-canonical tracking-config path — see
/// [`tracking_config_path_for`], which REVISION now writes.
pub fn tracking_config_path(local_peer_id: &str, canonical: &str) -> String {
    let prefix = format!("/{}/system/tree/tracking-config/", local_peer_id);
    if canonical.is_empty() {
        format!("{}root", prefix)
    } else {
        format!("{}{}", prefix, canonical)
    }
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous reads and writes
    // (storage primitives the lock names; they stay).
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_hash::Hash;
    use entity_store::LocationIndex;
    use entity_store::{ChangeType, MemoryContentStore, MemoryLocationIndex};

    /// A tracked root that names a HELD trie node: one binding, `f`, to a value
    /// per `tag`. The version walk is whole or refused (K-58), so a root no node
    /// backs is refused, where a made-up hash used to read as the empty trie.
    /// One key for every tag, so two roots differ in a value and never by a
    /// deletion (which would add a marker and move the version's root).
    fn held_root(store: &Arc<MemoryContentStore>, tag: u8) -> Hash {
        entity_tree::trie::trie_put(store.as_ref(), None, "f", sample_hash(tag)).unwrap()
    }

    fn make_stores() -> (Arc<MemoryContentStore>, Arc<MemoryLocationIndex>) {
        (
            Arc::new(MemoryContentStore::new()),
            Arc::new(MemoryLocationIndex::new()),
        )
    }

    fn test_peer_id() -> String {
        // Real Base58 46-char peer ID (§5.4 validate_absolute_path requires
        // this shape on the first segment of every tree path).
        entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_id()
            .as_str()
            .to_string()
    }

    /// Compute the prefix hash for a bare prefix resolved against a peer ID.
    fn test_ph(peer_id: &str, prefix: &str) -> String {
        crate::prefix_hash(&crate::resolve_prefix(prefix, peer_id))
    }

    /// §8.4.5: the prefix-config reader must accept whatever width the hash's
    /// OWN format byte implies — 66 chars under `00`, 98 under `01` — and
    /// reject a width that disagrees with the byte it declares.
    ///
    /// Mutation run: restoring the former `rest.len() != 66 + "/config".len()`
    /// gate fails the SHA-384 row (a peer whose home format is `01` stopped
    /// recognising its own entries) and *passes* the two mismatch rows only by
    /// accident, since they are the wrong length for 66 as well — which is why
    /// the mismatch rows carry the width the OTHER format implies.
    #[test]
    fn prefix_config_hex_width_follows_its_own_format_byte() {
        let prefix = "/peer/system/revision/";
        let sha256 = format!("00{}", "ab".repeat(32)); // 66 chars
        let sha384 = format!("01{}", "cd".repeat(48)); // 98 chars

        for hex in [&sha256, &sha384] {
            assert!(
                is_prefix_config_path(&format!("{prefix}{hex}/config"), prefix),
                "{} hex chars beginning {} must be accepted",
                hex.len(),
                &hex[0..2]
            );
        }

        // A width that disagrees with its own declared format byte is rejected
        // — strictly stronger than a constant, and the half a fixed gate misses.
        let wide_sha256 = format!("00{}", "ab".repeat(48)); // 98 chars claiming 00
        let narrow_sha384 = format!("01{}", "cd".repeat(32)); // 66 chars claiming 01
        for hex in [&wide_sha256, &narrow_sha384] {
            assert!(
                !is_prefix_config_path(&format!("{prefix}{hex}/config"), prefix),
                "hex of {} chars declaring {} must be rejected",
                hex.len(),
                &hex[0..2]
            );
        }

        // An unallocated format code is rejected rather than length-guessed.
        let unknown = format!("7f{}", "ab".repeat(32));
        assert!(!is_prefix_config_path(
            &format!("{prefix}{unknown}/config"),
            prefix
        ));
        // Non-hex and missing suffix still fail.
        assert!(!is_prefix_config_path(
            &format!("{prefix}{sha256}/other"),
            prefix
        ));
        assert!(!is_prefix_config_path(
            &format!("{prefix}zz{}/config", "ab".repeat(32)),
            prefix
        ));
    }

    // ConfigCoordinationHook tests --------------------------------------

    fn make_config_entity(cfg: &RevisionConfig) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("auto_version"),
                entity_ecf::bool_val(cfg.auto_version),
            ),
            (
                entity_ecf::text("exclude"),
                entity_ecf::Value::Array(cfg.exclude.iter().map(entity_ecf::text).collect()),
            ),
            (
                entity_ecf::text("exclude_types"),
                entity_ecf::Value::Array(cfg.exclude_types.iter().map(entity_ecf::text).collect()),
            ),
            (
                entity_ecf::text("merge_order"),
                entity_ecf::text(&cfg.merge_order),
            ),
            (entity_ecf::text("prefix"), entity_ecf::text(&cfg.prefix)),
        ]));
        Entity::new("system/revision/config", data).unwrap()
    }

    fn decode_tracking_config_entity(entity: &Entity) -> Option<(String, bool)> {
        assert_eq!(entity.entity_type, "system/tree/tracking-config");
        let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
        let map = val.as_map()?;
        let mut prefix = None;
        let mut enabled = None;
        for (k, v) in map {
            match k.as_text()? {
                "prefix" => prefix = v.as_text().map(|s| s.to_string()),
                "enabled" => enabled = v.as_bool(),
                _ => {}
            }
        }
        Some((prefix?, enabled.unwrap_or(false)))
    }

    #[tokio::test]
    async fn coordination_creates_tracking_config_on_auto_version_enable() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let hook = ConfigCoordinationHook::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        let cfg_entity = make_config_entity(&cfg);
        let cfg_hash = store.put(cfg_entity).unwrap();
        let ph = test_ph(&peer_id, "project/");

        let event = TreeChangeEvent {
            path: crate::rev_config_path(&peer_id, &ph),
            hash: cfg_hash,
            previous_hash: None,
            new_hash: Some(cfg_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        let _ = hook.on_tree_change_async(&event, &mut ctx).await;

        let tc_path = tracking_config_path_for(&peer_id, "project/");
        let tc_hash = li.get(&tc_path).expect("tracking-config should be created");
        let tc_entity = store.load(&tc_hash).await.unwrap().expect("tc entity");
        let (pfx, enabled) = decode_tracking_config_entity(&tc_entity).unwrap();
        // Carried absolute (H-5: a path is absolute at every layer).
        assert_eq!(pfx, format!("/{peer_id}/project/"));
        assert!(enabled);
    }

    #[tokio::test]
    async fn coordination_disables_tracking_config_on_auto_version_false() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let hook = ConfigCoordinationHook::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", false);
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        let ph = test_ph(&peer_id, "project/");
        let event = TreeChangeEvent {
            path: crate::rev_config_path(&peer_id, &ph),
            hash: cfg_hash,
            previous_hash: None,
            new_hash: Some(cfg_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let _ = hook
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        let tc_path = tracking_config_path_for(&peer_id, "project/");
        let tc_hash = li.get(&tc_path).expect("tracking-config still created");
        let tc_entity = store.load(&tc_hash).await.unwrap().unwrap();
        let (_, enabled) = decode_tracking_config_entity(&tc_entity).unwrap();
        assert!(!enabled);
    }

    #[tokio::test]
    async fn coordination_disables_on_config_removal() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let hook = ConfigCoordinationHook::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        let prev_hash = store.put(make_config_entity(&cfg)).unwrap();
        let ph = test_ph(&peer_id, "project/");

        let event = TreeChangeEvent {
            path: crate::rev_config_path(&peer_id, &ph),
            hash: Hash::zero(),
            previous_hash: Some(prev_hash),
            new_hash: None,
            change_type: ChangeType::Deleted,
            context: None,
        };
        let _ = hook
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        let tc_path = tracking_config_path_for(&peer_id, "project/");
        let tc_hash = li.get(&tc_path).expect("tc written on removal");
        let tc_entity = store.load(&tc_hash).await.unwrap().unwrap();
        let (_, enabled) = decode_tracking_config_entity(&tc_entity).unwrap();
        assert!(!enabled);
    }

    #[tokio::test]
    async fn coordination_skips_invalid_configs() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let hook = ConfigCoordinationHook::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        // Universal prefix with auto_version:true but no excludes → invalid.
        let cfg = base_config("/", true);
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        let ph = test_ph(&peer_id, "/");
        let event = TreeChangeEvent {
            path: crate::rev_config_path(&peer_id, &ph),
            hash: cfg_hash,
            previous_hash: None,
            new_hash: Some(cfg_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let _ = hook
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        // No tracking-config was written.
        let tc_path = format!("/{}/system/tree/tracking-config/root", peer_id);
        assert!(li.get(&tc_path).is_none());
    }

    /// `REV-REQEXCL-UNIVERSAL`'s accepted half, re-taken (H-6): under `"/"` the
    /// covering exclude is `{local}/system/*` — the `system/*` this row used
    /// to configure covers nothing there and is now refused (see
    /// `h6_universal_requires_the_local_namespace_in_the_pattern`).
    #[tokio::test]
    async fn coordination_universal_prefix_uses_root_segment() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let hook = ConfigCoordinationHook::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let mut cfg = base_config("/", true);
        cfg.exclude = vec![format!("{peer_id}/system/*")];
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        let ph = test_ph(&peer_id, "/");
        let event = TreeChangeEvent {
            path: crate::rev_config_path(&peer_id, &ph),
            hash: cfg_hash,
            previous_hash: None,
            new_hash: Some(cfg_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let _ = hook
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        let tc_path = format!("/{}/system/tree/tracking-config/root", peer_id);
        let tc_hash = li.get(&tc_path).expect("universal tracking-config");
        let tc_entity = store.load(&tc_hash).await.unwrap().unwrap();
        let (pfx, enabled) = decode_tracking_config_entity(&tc_entity).unwrap();
        assert_eq!(pfx, "/");
        assert!(enabled);
    }

    #[tokio::test]
    async fn coordination_ignores_unrelated_paths() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let hook = ConfigCoordinationHook::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let event = TreeChangeEvent {
            path: format!("/{}/project/foo", peer_id),
            hash: Hash::zero(),
            previous_hash: None,
            new_hash: Some(Hash::zero()),
            change_type: ChangeType::Created,
            context: None,
        };
        let _ = hook
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        assert!(li.list("/").is_empty());
    }

    // RevisionEngine tests -----------------------------------------------

    #[tokio::test]
    async fn test_skips_system_revision_paths() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        let ph = test_ph(&peer_id, "data/");

        let event = TreeChangeEvent {
            path: format!("/{}/system/revision/{}/head", peer_id, ph),
            hash: Hash::zero(),
            previous_hash: None,
            new_hash: Some(Hash::zero()),
            change_type: ChangeType::Created,
            context: None,
        };
        let _ = engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        // No version created
        assert!(li.get(&crate::rev_head_path(&peer_id, &ph)).is_none());
    }

    fn base_config(prefix: &str, auto_version: bool) -> RevisionConfig {
        RevisionConfig {
            prefix: prefix.to_string(),
            auto_version,
            merge_order: DEFAULT_MERGE_ORDER.to_string(),
            oscillation_depth: None,
            exclude: Vec::new(),
            exclude_types: Vec::new(),
            checkout_under_auto_version: DEFAULT_CHECKOUT_POLICY.to_string(),
        }
    }

    #[test]
    fn canonicalize_prefix_forms() {
        assert_eq!(canonicalize_prefix("/"), "");
        assert_eq!(canonicalize_prefix(""), "");
        assert_eq!(canonicalize_prefix("project/"), "project");
        assert_eq!(canonicalize_prefix("/project/src/"), "project/src");
        assert_eq!(canonicalize_prefix("project/src"), "project/src");
    }

    #[test]
    fn default_merge_order_is_deterministic() {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("prefix"),
            entity_ecf::Value::Text("project/".to_string()),
        )]));
        let cfg = decode_revision_config(&data).expect("decode");
        assert_eq!(cfg.merge_order, "deterministic");
        assert_eq!(cfg.checkout_under_auto_version, "warn");
    }

    #[test]
    fn explicit_merge_order_preserved() {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("prefix"),
                entity_ecf::Value::Text("project/".to_string()),
            ),
            (
                entity_ecf::text("merge_order"),
                entity_ecf::Value::Text("caller-perspective".to_string()),
            ),
        ]));
        let cfg = decode_revision_config(&data).expect("decode");
        assert_eq!(cfg.merge_order, "caller-perspective");
    }

    #[test]
    fn validate_accepts_auto_version_off() {
        // auto_version off — encompassing excludes are not required.
        let cfg = base_config("/", false);
        validate_revision_config(&cfg).expect("valid");
    }

    #[test]
    fn validate_accepts_non_encompassing_prefix() {
        let cfg = base_config("project/", true);
        validate_revision_config(&cfg).expect("valid");
    }

    #[test]
    fn validate_rejects_universal_without_excludes() {
        let cfg = base_config("/", true);
        let err = validate_revision_config(&cfg).expect_err("should reject");
        assert!(
            err.message.contains("system/revision"),
            "err was: {}",
            err.message
        );
    }

    #[test]
    fn validate_accepts_universal_with_system_shorthand() {
        let mut cfg = base_config("/", true);
        cfg.exclude = vec!["system/*".to_string()];
        validate_revision_config(&cfg).expect("valid");
    }

    #[test]
    fn validate_accepts_universal_with_full_enumeration() {
        let mut cfg = base_config("/", true);
        cfg.exclude = REQUIRED_EXCLUDES
            .iter()
            .map(|p| format!("{}/*", p))
            .collect();
        validate_revision_config(&cfg).expect("valid");
    }

    #[test]
    fn validate_rejects_partial_enumeration() {
        let mut cfg = base_config("/", true);
        // Missing system/history and system/clock.
        cfg.exclude = vec![
            "system/revision/*".to_string(),
            "system/tree/root/*".to_string(),
            "system/tree/tracking-config/*".to_string(),
        ];
        let err = validate_revision_config(&cfg).expect_err("should reject");
        assert!(
            err.message.contains("system/history"),
            "err was: {}",
            err.message
        );
    }

    #[test]
    fn validate_rejects_encompassing_system_prefix() {
        // prefix /system/ encompasses system/revision, system/history, etc.
        let cfg = base_config("system/", true);
        let err = validate_revision_config(&cfg).expect_err("should reject");
        assert!(
            err.code == "config/missing-required-exclude",
            "code was: {}",
            err.code
        );
    }

    #[test]
    fn validate_rejects_bogus_merge_order() {
        let mut cfg = base_config("project/", true);
        cfg.merge_order = "random".to_string();
        validate_revision_config(&cfg).expect_err("should reject");
    }

    #[test]
    fn validate_rejects_bogus_checkout_policy() {
        let mut cfg = base_config("project/", true);
        cfg.checkout_under_auto_version = "maybe".to_string();
        validate_revision_config(&cfg).expect_err("should reject");
    }

    #[test]
    fn validate_accepts_all_checkout_policies() {
        for policy in ["allow", "warn", "deny"] {
            let mut cfg = base_config("project/", true);
            cfg.checkout_under_auto_version = policy.to_string();
            validate_revision_config(&cfg).expect("valid");
        }
    }

    #[tokio::test]
    async fn test_no_auto_version_without_config() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        let ph = test_ph(&peer_id, "data/");

        let event = TreeChangeEvent {
            path: "data/foo".to_string(),
            hash: Hash::zero(),
            previous_hash: None,
            new_hash: Some(Hash::zero()),
            change_type: ChangeType::Created,
            context: None,
        };
        let _ = engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await;

        // No config, no version created
        assert!(li.get(&crate::rev_head_path(&peer_id, &ph)).is_none());
    }

    /// Install a revision config in the tree at its hash-addressed path.
    /// `/{peer}/system/revision/{prefix_hash}/config` where prefix_hash is
    /// derived from the resolved absolute prefix.
    fn install_config(
        store: &Arc<MemoryContentStore>,
        li: &Arc<MemoryLocationIndex>,
        peer_id: &str,
        _name: &str,
        cfg: &RevisionConfig,
    ) {
        let cfg_hash = store.put(make_config_entity(cfg)).unwrap();
        let ph = test_ph(peer_id, &cfg.prefix);
        li.set(&crate::rev_config_path(peer_id, &ph), cfg_hash);
    }

    /// Seed the tracked-root binding that the root tracker would normally
    /// produce at position 6, for a configured `prefix`, at the tracker's own
    /// key ([`entity_tree::root_tracker::root_storage_path`]).
    fn seed_tracked_root(li: &Arc<MemoryLocationIndex>, peer_id: &str, prefix: &str, hash: Hash) {
        li.set(
            &entity_tree::root_tracker::root_storage_path(prefix, peer_id),
            hash,
        );
    }

    fn event_for(peer_id: &str, path: &str, hash: Hash) -> TreeChangeEvent {
        TreeChangeEvent {
            path: format!("/{}/{}", peer_id, path),
            hash,
            previous_hash: None,
            new_hash: Some(hash),
            change_type: ChangeType::Created,
            context: None,
        }
    }

    fn sample_hash(byte: u8) -> Hash {
        let mut digest = [0u8; 32];
        digest[0] = byte;
        Hash::new(0, digest)
    }

    #[tokio::test]
    async fn auto_version_creates_entry_from_tracked_root() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        install_config(&store, &li, &peer_id, "main", &cfg);

        let root = sample_hash(0x42);
        seed_tracked_root(&li, &peer_id, "project/", root);

        let evt = event_for(&peer_id, "project/file.txt", sample_hash(0x01));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;

        let ph = test_ph(&peer_id, "project/");
        let head_hash = li
            .get(&crate::rev_head_path(&peer_id, &ph))
            .expect("head set");
        let head_entity = store.load(&head_hash).await.unwrap().unwrap();
        let entry = decode_revision_entry(&head_entity).unwrap();
        assert_eq!(entry.root, root);
        assert!(entry.parents.is_empty());
    }

    /// ⭐ §6.1 under `auto_version`: an unbind is a deletion marker in the next
    /// version, the marker carries forward, and a re-bind is live again. Without
    /// it a delete is *absence*, which v3.1's merge reads as *no opinion* — so no
    /// delete under an auto-versioned prefix ever reached another peer
    /// (found by `entity-browser-rust`'s kept-folder road, `FILES-DELETE-TRAVELS`).
    #[tokio::test]
    async fn auto_version_records_an_unbind_as_a_deletion_marker() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        install_config(
            &store,
            &li,
            &peer_id,
            "main",
            &base_config("project/", true),
        );
        let ph = test_ph(&peer_id, "project/");
        let marker = entity_entity::canonical_deletion_marker_hash();
        let (a, b) = (sample_hash(0x01), sample_hash(0x02));

        let emit = async |bindings: &[(&str, Hash)]| {
            let map: std::collections::BTreeMap<String, Hash> =
                bindings.iter().map(|(p, h)| (p.to_string(), *h)).collect();
            let root = trie::build_trie(store.as_ref(), &map).unwrap();
            seed_tracked_root(&li, &peer_id, "project/", root);
            let _ = engine
                .on_tree_change_async(
                    &event_for(&peer_id, "project/x", sample_hash(0x09)),
                    &mut ExecutionContext::default(),
                )
                .await;
            let head = li.get(&crate::rev_head_path(&peer_id, &ph)).expect("head");
            let entry = decode_revision_entry(&store.load(&head).await.unwrap().unwrap()).unwrap();
            let bound = trie::collect_all_bindings(store.as_ref(), entry.root, "");
            (head, bound)
        };

        let (v1, bound) = emit(&[("a", a), ("b", b)]).await;
        assert_eq!(bound.get("b"), Some(&b));

        let (v2, bound) = emit(&[("a", a)]).await;
        assert_ne!(v1, v2, "the unbind made no version");
        assert_eq!(
            bound.get("b"),
            Some(&marker),
            "the unbind is absence, not a marker"
        );
        assert_eq!(bound.get("a"), Some(&a));

        let (v3, _) = emit(&[("a", a)]).await;
        assert_eq!(
            v2, v3,
            "an unchanged tree after a delete must dedup against the marker version"
        );

        let (_, bound) = emit(&[("a", a), ("c", sample_hash(0x03))]).await;
        assert_eq!(
            bound.get("b"),
            Some(&marker),
            "the marker did not carry forward"
        );

        let (_, bound) = emit(&[("a", a), ("b", b), ("c", sample_hash(0x03))]).await;
        assert_eq!(bound.get("b"), Some(&b), "a re-bind is live again");
    }

    /// K-19. REVISION §1 stores prefixes absolute, so `/{peer}/project/` is the
    /// spelling a stored config carries — and it used to match no write at all,
    /// since `canonicalize_prefix` left the peer id on it and the event path is
    /// peer-relative. It fires exactly as `project/` does, and only under it.
    #[tokio::test]
    async fn an_absolute_prefix_fires_exactly_as_its_relative_spelling() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let absolute = format!("/{}/project/", peer_id);
        install_config(&store, &li, &peer_id, "main", &base_config(&absolute, true));
        seed_tracked_root(&li, &peer_id, "project/", sample_hash(0x42));
        let ph = test_ph(&peer_id, &absolute);
        assert_eq!(
            ph,
            test_ph(&peer_id, "project/"),
            "one config, two spellings"
        );

        let outside = event_for(&peer_id, "other/file.txt", sample_hash(0x02));
        let _ = engine
            .on_tree_change_async(&outside, &mut ExecutionContext::default())
            .await;
        assert!(
            li.get(&crate::rev_head_path(&peer_id, &ph)).is_none(),
            "a write outside the prefix moves nothing"
        );

        let inside = event_for(&peer_id, "project/file.txt", sample_hash(0x01));
        let _ = engine
            .on_tree_change_async(&inside, &mut ExecutionContext::default())
            .await;
        let head = li
            .get(&crate::rev_head_path(&peer_id, &ph))
            .expect("an absolute prefix in this peer's namespace fires");
        let entry = decode_revision_entry(&store.load(&head).await.unwrap().unwrap()).unwrap();
        assert_eq!(entry.root, sample_hash(0x42));
    }

    /// A prefix in another peer's namespace matches no local write, even one
    /// whose first segment happens to spell that peer's id.
    #[tokio::test]
    async fn a_foreign_namespace_prefix_matches_no_local_write() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        let foreign = "/peer-elsewhere/project/";
        install_config(&store, &li, &peer_id, "main", &base_config(foreign, true));
        seed_tracked_root(&li, &peer_id, "peer-elsewhere/project/", sample_hash(0x42));

        let evt = event_for(&peer_id, "peer-elsewhere/project/f", sample_hash(0x01));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;
        let ph = test_ph(&peer_id, foreign);
        assert!(li.get(&crate::rev_head_path(&peer_id, &ph)).is_none());
    }

    /// H-5 rule 1 (`REV-FOREIGN-PREFIX-FIRES`, one-peer half): a configured
    /// foreign prefix versions a write in that namespace — sync delivers it by
    /// `tree:merge`, which binds through this same hook. Its head is in THIS
    /// peer's namespace (§8.7.2), never the owner's. Until cut B the config was
    /// stored and never fired.
    #[tokio::test]
    async fn a_configured_foreign_prefix_fires_and_heads_locally() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        let foreign = "/peer-elsewhere/project/";
        install_config(&store, &li, &peer_id, "main", &base_config(foreign, true));
        seed_tracked_root(&li, &peer_id, foreign, sample_hash(0x42));

        let evt = TreeChangeEvent {
            path: "/peer-elsewhere/project/f".to_string(),
            ..event_for(&peer_id, "x", sample_hash(0x01))
        };
        engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await
            .unwrap();
        let ph = test_ph(&peer_id, foreign);
        let head = li
            .get(&crate::rev_head_path(&peer_id, &ph))
            .expect("a foreign prefix fires where it points");
        assert!(crate::rev_head_path(&peer_id, &ph).starts_with(&format!("/{peer_id}/")));
        let entry = decode_revision_entry(&store.load(&head).await.unwrap().unwrap()).unwrap();
        assert_eq!(entry.root, sample_hash(0x42));
    }

    /// `REV-REQEXCL-*` (H-6 §3b.3), the validator half, judged in this peer's
    /// frame: the required set is five subtrees of the LOCAL namespace, and a
    /// pattern covers one only in the prefix's own frame.
    #[test]
    fn h6_required_excludes_are_judged_in_the_prefixs_frame() {
        let me = test_peer_id();
        let judge = |prefix: &str, ex: &[&str]| {
            let mut c = base_config(prefix, true);
            c.exclude = ex.iter().map(|s| s.to_string()).collect();
            validate_revision_config_for(&c, &me).map_err(|e| e.code)
        };
        let missing = Err("config/missing-required-exclude".to_string());
        let local_system = format!("{me}/system/*");
        let local_all = format!("{me}/*");
        // UNIVERSAL: `system/*` names `/system/…`, which is no address.
        assert_eq!(judge("/", &["system/*"]), missing);
        assert_eq!(judge("/", &[&local_system]), Ok(()));
        assert_eq!(judge("/", &[&local_all]), Ok(()));
        assert_eq!(judge("/", &["*"]), Ok(()));
        // The local namespace: the shorthand is `system/*` there.
        assert_eq!(judge(&format!("/{me}/"), &["system/*"]), Ok(()));
        assert_eq!(judge(&format!("/{me}/"), &[]), missing);
        // PREFIX-FRAME
        let framed = [
            "revision/*",
            "tree/root/*",
            "tree/tracking-config/*",
            "history/*",
            "clock/*",
        ];
        let rooted = [
            "system/revision/*",
            "system/tree/root/*",
            "system/tree/tracking-config/*",
            "system/history/*",
            "system/clock/*",
        ];
        assert_eq!(judge("system/", &framed), Ok(()));
        assert_eq!(judge("system/", &rooted), missing);
        // INSIDE
        assert_eq!(judge("system/history/sub/", &[]), missing);
        assert_eq!(judge("system/history/sub/", &["*"]), Ok(()));
        // FOREIGN: another namespace holds none of this peer's engine paths.
        assert_eq!(judge("/peer-elsewhere/", &[]), Ok(()));
        // An exact or trailing-literal pattern never covers a subtree.
        assert_eq!(judge("system/", &["history", "*history"]), missing);
    }

    /// H-5 rule 4: a prefix that does not end with `/` is refused where it is
    /// configured, `400 invalid_params`.
    #[test]
    fn h5_a_prefix_without_a_trailing_slash_is_refused() {
        let me = test_peer_id();
        for prefix in ["project", "/peer-elsewhere/data", &format!("/{me}")] {
            let e = validate_revision_config_for(&base_config(prefix, false), &me).unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str()),
                (400, "invalid_params"),
                "{prefix:?}"
            );
        }
    }

    /// H-6 rule 3: one subject, every engine. Under `"/"` the dispatch matches
    /// the prefix-relative subject `{local}/system/history/x`, so the config the
    /// validator accepted is the config that runs — and the universal tree
    /// reaches foreign namespaces too.
    #[test]
    fn h6_the_dispatch_matches_the_subject_the_validator_judged() {
        let (store, li) = make_stores();
        let me = test_peer_id();
        let engine = RevisionEngine::new(store, entity_store::Unhooked::over(li), me.clone());
        let mut cfg = base_config("/", true);
        cfg.exclude = vec![format!("{me}/system/*")];
        assert!(validate_revision_config_for(&cfg, &me).is_ok());
        assert!(!engine.config_matches(&format!("/{me}/system/history/x"), &cfg));
        assert!(engine.config_matches(&format!("/{me}/app/x"), &cfg));
        assert!(engine.config_matches("/peer-elsewhere/data/x", &cfg));

        // The local namespace's frame: `system/*` there is the same exclusion.
        let mut local = base_config(&format!("/{me}/"), true);
        local.exclude = vec!["system/*".to_string()];
        assert!(validate_revision_config_for(&local, &me).is_ok());
        assert!(!engine.config_matches(&format!("/{me}/system/history/x"), &local));
        assert!(!engine.config_matches("/peer-elsewhere/data/x", &local));
    }

    #[test]
    fn local_canonical_prefix_resolves_before_it_trims() {
        let me = "peer-me";
        for (prefix, want) in [
            ("project/", Some("project")),
            ("/peer-me/project/", Some("project")),
            ("/peer-me/project/src/", Some("project/src")),
            ("/peer-me/", Some("")),
            ("/peer-me", Some("")),
            ("/", Some("")),
            ("/peer-other/project/", None),
            ("/peer-meow/project/", None),
        ] {
            assert_eq!(
                local_canonical_prefix(prefix, me).as_deref(),
                want,
                "prefix {prefix:?}"
            );
        }
    }

    /// The reentrancy guard (§6.1's required excludes) judged the prefix as
    /// `canonicalize_prefix` spelled it, and `/{peer}/` trims to `{peer}`, which
    /// encompasses no engine path, so the guard never ran. Harmless only while
    /// such a config could not fire; K-19 makes it fire, so it is held to the
    /// same excludes as `/`.
    #[test]
    fn a_peer_qualified_prefix_is_held_to_the_required_excludes() {
        let peer_id = test_peer_id();
        let cfg = base_config(&format!("/{}/", peer_id), true);
        let err = validate_revision_config_for(&cfg, &peer_id)
            .expect_err("the peer's whole namespace encompasses system/revision/");
        assert_eq!(err.code, "config/missing-required-exclude");

        let mut covered = cfg.clone();
        covered.exclude = REQUIRED_EXCLUDES
            .iter()
            .map(|p| format!("{}/*", p))
            .collect();
        validate_revision_config_for(&covered, &peer_id).expect("covered");

        let foreign = base_config("/peer-elsewhere/", true);
        validate_revision_config_for(&foreign, &peer_id)
            .expect("another namespace holds none of this peer's engine paths");
    }

    /// Row 8 (go 11-06-d §3) at the spellings go's row does not drive: the
    /// relative `system/`, the peer-qualified `/{local}/system/`, and a prefix
    /// strictly INSIDE an engine subtree, which encompasses no required path
    /// and so was never checked. Each must exclude what §6.1 requires — for
    /// the inside prefix, `*` and only `*`.
    #[test]
    fn row8_every_spelling_of_an_engine_path_is_held_to_the_required_excludes() {
        let peer_id = test_peer_id();
        for prefix in [
            "system/".to_string(),
            format!("/{peer_id}/system/"),
            "system/revision/sub/".to_string(),
            format!("/{peer_id}/system/history/x/"),
        ] {
            let err = validate_revision_config_for(&base_config(&prefix, true), &peer_id)
                .expect_err(&prefix);
            assert_eq!(err.code, "config/missing-required-exclude", "{prefix}");
        }
        let mut inside = base_config("system/revision/sub/", true);
        inside.exclude = vec!["deeper/*".into()];
        assert!(
            validate_revision_config_for(&inside, &peer_id).is_err(),
            "a sub-subtree exclude leaves the rest of the engine subtree versioned"
        );
        inside.exclude = vec!["*".into()];
        validate_revision_config_for(&inside, &peer_id).expect("control: `*` covers it");
    }

    #[test]
    fn with_prefix_replaces_only_the_prefix() {
        let mut cfg = base_config("project/", true);
        cfg.exclude = vec!["build/*".into()];
        let data = make_config_entity(&cfg).data;
        let out = with_prefix(&data, "/peer-me/project/").unwrap();
        let back = decode_revision_config(&out).unwrap();
        assert_eq!(back.prefix, "/peer-me/project/");
        assert_eq!(back.exclude, cfg.exclude);
        assert_eq!(back.auto_version, cfg.auto_version);
        assert_eq!(
            out,
            entity_ecf::to_ecf(
                &ciborium::from_reader::<ciborium::Value, _>(out.as_slice()).unwrap()
            ),
            "ECF"
        );
    }

    #[tokio::test]
    async fn auto_version_dedups_when_root_unchanged() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        install_config(&store, &li, &peer_id, "main", &cfg);

        let root = sample_hash(0x42);
        seed_tracked_root(&li, &peer_id, "project/", root);

        let ph = test_ph(&peer_id, "project/");
        let evt = event_for(&peer_id, "project/file.txt", sample_hash(0x01));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;
        let first_head = li.get(&crate::rev_head_path(&peer_id, &ph)).unwrap();

        // Same tracked root, another event — must dedup.
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;
        let second_head = li.get(&crate::rev_head_path(&peer_id, &ph)).unwrap();
        assert_eq!(first_head, second_head);
    }

    #[tokio::test]
    async fn auto_version_chains_on_root_change() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        install_config(&store, &li, &peer_id, "main", &cfg);

        let ph = test_ph(&peer_id, "project/");
        seed_tracked_root(&li, &peer_id, "project/", held_root(&store, 0x01));
        let evt = event_for(&peer_id, "project/file.txt", sample_hash(0xaa));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;
        let first_head = li.get(&crate::rev_head_path(&peer_id, &ph)).unwrap();

        let second_root = held_root(&store, 0x02);
        seed_tracked_root(&li, &peer_id, "project/", second_root);
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;
        let second_head = li.get(&crate::rev_head_path(&peer_id, &ph)).unwrap();

        assert_ne!(first_head, second_head);
        let entry =
            decode_revision_entry(&store.load(&second_head).await.unwrap().unwrap()).unwrap();
        assert_eq!(entry.root, second_root);
        assert_eq!(entry.parents, vec![first_head]);
    }

    #[tokio::test]
    async fn auto_version_errors_when_tracked_root_missing() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        install_config(&store, &li, &peer_id, "main", &cfg);

        // No seed — tracking-config invariant violated.
        let ph = test_ph(&peer_id, "project/");
        let evt = event_for(&peer_id, "project/file.txt", sample_hash(0x01));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;

        assert!(li.get(&crate::rev_head_path(&peer_id, &ph)).is_none());
    }

    #[tokio::test]
    async fn auto_version_skips_own_path() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        // Config covers universal tree; reentrancy guard still excludes us.
        let mut cfg = base_config("/", true);
        cfg.exclude = vec!["system/*".to_string()];
        install_config(&store, &li, &peer_id, "universal", &cfg);
        seed_tracked_root(&li, &peer_id, "/", sample_hash(0x11));

        let evt = event_for(
            &peer_id,
            "system/revision/head/something",
            sample_hash(0xff),
        );
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;

        // No head was advanced anywhere — own-path write is ignored.
        assert!(li.list("/").iter().all(|e| !e.path.ends_with("/head")));
    }

    #[tokio::test]
    async fn auto_version_respects_exclude_patterns() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let mut cfg = base_config("project/", true);
        cfg.exclude = vec!["build/*".to_string()];
        install_config(&store, &li, &peer_id, "main", &cfg);
        seed_tracked_root(&li, &peer_id, "project/", sample_hash(0x01));

        let ph = test_ph(&peer_id, "project/");
        let evt = event_for(&peer_id, "project/build/out.bin", sample_hash(0xbb));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;

        assert!(li.get(&crate::rev_head_path(&peer_id, &ph)).is_none());
    }

    /// End-to-end: install both hooks on a NotifyingLocationIndex, write a
    /// revision config, then a tracked-prefix entity, and verify the config-
    /// coordination + auto-version cascade produces a version entry. The
    /// tracked-root step is hand-seeded here since the position-6 root
    /// tracker lives in `core/tree` (outside this crate).
    #[tokio::test]
    async fn end_to_end_cascade_through_notifying_index() {
        use entity_store::NotifyingLocationIndex;

        let peer_id = test_peer_id();
        let inner = Arc::new(MemoryLocationIndex::new());
        let store = Arc::new(MemoryContentStore::new());
        let noop_broadcast: Arc<dyn Fn(TreeChangeEvent) + Send + Sync> = Arc::new(|_| {});
        let notifying = Arc::new(NotifyingLocationIndex::new(inner.clone(), noop_broadcast));

        let coord = Arc::new(ConfigCoordinationHook::new(
            store.clone(),
            notifying.clone(),
            peer_id.clone(),
        ));
        let engine = Arc::new(RevisionEngine::new(
            store.clone(),
            notifying.clone(),
            peer_id.clone(),
        ));
        notifying.register_hook(coord);
        notifying.register_hook(engine);

        let ph = test_ph(&peer_id, "project/");

        // Step 1: write a revision config through the notifying index. This
        // triggers the coord hook, which creates a tracking-config entity.
        let cfg = base_config("project/", true);
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        entity_store::LocationIndex::set(
            notifying.as_ref(),
            &crate::rev_config_path(&peer_id, &ph),
            cfg_hash,
        );
        let tc_path = tracking_config_path_for(&peer_id, "project/");
        assert!(
            inner.get(&tc_path).is_some(),
            "config-coordination hook must have written tracking-config"
        );

        // Step 2: simulate the position-6 root tracker producing a tracked
        // root for the prefix. In the real peer this binding is maintained
        // incrementally by `entity_tree::root_tracker::RootTrackerEngine`.
        let tracked_root = sample_hash(0x99);
        entity_store::LocationIndex::set(
            notifying.as_ref(),
            &entity_tree::root_tracker::root_storage_path("project/", &peer_id),
            tracked_root,
        );

        // Step 3: a tree write under the tracked prefix. The auto-version
        // hook at position 7 reads the tracked root and creates an entry.
        entity_store::LocationIndex::set(
            notifying.as_ref(),
            &format!("/{}/project/file.txt", peer_id),
            sample_hash(0x01),
        );

        let head_hash = inner
            .get(&crate::rev_head_path(&peer_id, &ph))
            .expect("auto-version must have created an entry");
        let entry = decode_revision_entry(&store.load(&head_hash).await.unwrap().unwrap()).unwrap();
        assert_eq!(entry.root, tracked_root);
        assert!(entry.parents.is_empty(), "first version has no parents");
    }

    #[tokio::test]
    async fn auto_version_overlapping_prefixes_each_get_version() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg_outer = base_config("project/", true);
        install_config(&store, &li, &peer_id, "outer", &cfg_outer);
        let cfg_inner = base_config("project/src/", true);
        install_config(&store, &li, &peer_id, "inner", &cfg_inner);

        seed_tracked_root(&li, &peer_id, "project/", sample_hash(0xaa));
        seed_tracked_root(&li, &peer_id, "project/src/", sample_hash(0xbb));

        let ph_outer = test_ph(&peer_id, "project/");
        let ph_inner = test_ph(&peer_id, "project/src/");

        let evt = event_for(&peer_id, "project/src/file.rs", sample_hash(0x11));
        let _ = engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await;

        let outer = li
            .get(&crate::rev_head_path(&peer_id, &ph_outer))
            .expect("outer head");
        let inner = li
            .get(&crate::rev_head_path(&peer_id, &ph_inner))
            .expect("inner head");
        assert_ne!(outer, inner);
        assert_eq!(
            decode_revision_entry(&store.load(&outer).await.unwrap().unwrap())
                .unwrap()
                .root,
            sample_hash(0xaa)
        );
        assert_eq!(
            decode_revision_entry(&store.load(&inner).await.unwrap().unwrap())
                .unwrap()
                .root,
            sample_hash(0xbb)
        );
    }

    // -----------------------------------------------------------------------
    // EXTENSION-REVISION §6.1 D1 — the version root is exclude-filtered on
    // BOTH paths that emit a version. `REV-AUTOVERSION-EXCLUDE-PARITY-1`.
    // -----------------------------------------------------------------------

    /// Bind an entity into the live tree under the peer-qualified path, the way
    /// a `tree:put` would, and return its hash.
    fn put_live(
        store: &Arc<MemoryContentStore>,
        li: &Arc<MemoryLocationIndex>,
        peer_id: &str,
        bare_path: &str,
        entity_type: &str,
        content: &str,
    ) -> Hash {
        let data = entity_ecf::to_ecf(&entity_ecf::text(content));
        let hash = store.put(Entity::new(entity_type, data).unwrap()).unwrap();
        li.set(&format!("/{}/{}", peer_id, bare_path), hash);
        hash
    }

    #[tokio::test]
    async fn rev_autoversion_exclude_parity_1() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let mut cfg = base_config("project/", true);
        cfg.exclude = vec!["build/*".to_string()];
        install_config(&store, &li, &peer_id, "main", &cfg);

        let keep = put_live(
            &store,
            &li,
            &peer_id,
            "project/keep.txt",
            "test/doc",
            "keep",
        );
        let dropped = put_live(
            &store,
            &li,
            &peer_id,
            "project/build/out.bin",
            "test/doc",
            "artifact",
        );

        // The tracked root is EXTENSION-TREE §3.4.1a's structural summary: the
        // trie over every live binding under the prefix, with no filtering
        // stage anywhere in its derivation.
        let tracked = trie::build_trie(
            store.as_ref(),
            &std::collections::BTreeMap::from([
                ("build/out.bin".to_string(), dropped),
                ("keep.txt".to_string(), keep),
            ]),
        )
        .unwrap();
        seed_tracked_root(&li, &peer_id, "project/", tracked);

        let evt = event_for(&peer_id, "project/keep.txt", keep);
        engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await
            .unwrap();

        let ph = test_ph(&peer_id, "project/");
        let head = li.get(&crate::rev_head_path(&peer_id, &ph)).expect("head");
        let emitted = decode_revision_entry(&store.load(&head).await.unwrap().unwrap())
            .unwrap()
            .root;

        assert_ne!(
            emitted, tracked,
            "the raw tracked root still carries build/out.bin — adopting it is the D1 defect"
        );
        let bindings = trie::collect_all_bindings(store.as_ref(), emitted, "");
        assert!(bindings.contains_key("keep.txt"));
        assert!(
            !bindings.contains_key("build/out.bin"),
            "an excluded path must not be IN the emitted trie, not merely fail to trigger it"
        );

        // The parity claim itself: the same live state and config through the
        // explicit `commit` path must produce the same root, because a version
        // entry's identity is its root.
        let (_, commit_root, _) = crate::commit_logic::perform_commit(
            store.as_ref(),
            entity_store::Unhooked::over(li.clone()).as_ref(),
            "project/",
            &peer_id,
        )
        .await
        .unwrap();
        assert_eq!(
            emitted, commit_root,
            "auto-version and commit must agree on the root over identical state"
        );
    }

    #[tokio::test]
    async fn autoversion_exclude_types_reaches_the_trie_too() {
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let mut cfg = base_config("project/", true);
        // Form 3 — `app/*-draft` would be an infix `*` and is refused by V6.
        cfg.exclude_types = vec!["*-draft".to_string()];
        install_config(&store, &li, &peer_id, "main", &cfg);

        let keep = put_live(&store, &li, &peer_id, "project/a", "app/note", "keep");
        let dropped = put_live(&store, &li, &peer_id, "project/b", "app/note-draft", "wip");

        let tracked = trie::build_trie(
            store.as_ref(),
            &std::collections::BTreeMap::from([
                ("a".to_string(), keep),
                ("b".to_string(), dropped),
            ]),
        )
        .unwrap();
        seed_tracked_root(&li, &peer_id, "project/", tracked);

        engine
            .on_tree_change_async(
                &event_for(&peer_id, "project/a", keep),
                &mut ExecutionContext::default(),
            )
            .await
            .unwrap();

        let ph = test_ph(&peer_id, "project/");
        let head = li.get(&crate::rev_head_path(&peer_id, &ph)).expect("head");
        let emitted = decode_revision_entry(&store.load(&head).await.unwrap().unwrap())
            .unwrap()
            .root;
        let bindings = trie::collect_all_bindings(store.as_ref(), emitted, "");
        assert!(bindings.contains_key("a"));
        assert!(!bindings.contains_key("b"), "excluded by type, at the trie");
    }

    /// `exclude_types` classifies by the HEADER: a store that keeps a large
    /// body on disk answers `get` with `None`, which read as *not excluded*
    /// and committed the entity (`DESIGN-2026-11-15-b`, P2b). Both paths —
    /// auto-version and the explicit commit — over a cold store.
    #[tokio::test]
    async fn exclude_types_holds_for_a_body_that_is_not_in_memory() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let li = Arc::new(MemoryLocationIndex::new());
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        let ph = test_ph(&peer_id, "project/");

        let mut cfg = base_config("project/", true);
        cfg.exclude_types = vec!["*-draft".to_string()];
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        li.set(&crate::rev_config_path(&peer_id, &ph), cfg_hash);

        let note = entity_ecf::to_ecf(&entity_ecf::text("keep"));
        let keep = store.put(Entity::new("app/note", note).unwrap()).unwrap();
        li.set(&format!("/{peer_id}/project/a"), keep);
        let large = vec![0u8; entity_store::LARGE_BODY_BYTES + 1];
        let dropped = store
            .put(Entity::new("app/note-draft", large).unwrap())
            .unwrap();
        li.set(&format!("/{peer_id}/project/b"), dropped);
        let loads = cold.loads();
        assert!(store.load(&dropped).await.unwrap().is_some());
        assert!(cold.loads() > loads, "fixture: the draft's body is cold");

        let tracked = trie::build_trie(
            store.as_ref(),
            &std::collections::BTreeMap::from([
                ("a".to_string(), keep),
                ("b".to_string(), dropped),
            ]),
        )
        .unwrap();
        seed_tracked_root(&li, &peer_id, "project/", tracked);
        engine
            .on_tree_change_async(
                &event_for(&peer_id, "project/a", keep),
                &mut ExecutionContext::default(),
            )
            .await
            .unwrap();
        let head = li.get(&crate::rev_head_path(&peer_id, &ph)).expect("head");
        let emitted = decode_revision_entry(&store.load(&head).await.unwrap().unwrap())
            .unwrap()
            .root;
        let bindings = trie::collect_all_bindings(store.as_ref(), emitted, "");
        assert!(bindings.contains_key("a"));
        assert!(
            !bindings.contains_key("b"),
            "auto-version: excluded by type, cold or not"
        );

        let (_, commit_root, _) = crate::commit_logic::perform_commit(
            store.as_ref(),
            entity_store::Unhooked::over(li.clone()).as_ref(),
            "project/",
            &peer_id,
        )
        .await
        .unwrap();
        let committed = trie::collect_all_bindings(store.as_ref(), commit_root, "");
        assert!(committed.contains_key("a"));
        assert!(
            !committed.contains_key("b"),
            "commit: excluded by type, cold or not"
        );
    }

    #[tokio::test]
    async fn autoversion_without_filters_still_adopts_the_tracked_root() {
        // The §6.1 fast path is normative, and it is what keeps auto-version
        // O(1) per put for every config that does not filter.
        let (store, li) = make_stores();
        let peer_id = test_peer_id();
        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        let cfg = base_config("project/", true);
        install_config(&store, &li, &peer_id, "main", &cfg);
        let tracked = sample_hash(0x42);
        seed_tracked_root(&li, &peer_id, "project/", tracked);

        engine
            .on_tree_change_async(
                &event_for(&peer_id, "project/file.txt", sample_hash(0x01)),
                &mut ExecutionContext::default(),
            )
            .await
            .unwrap();

        let ph = test_ph(&peer_id, "project/");
        let head = li.get(&crate::rev_head_path(&peer_id, &ph)).expect("head");
        // `tracked` is not a real trie node — adopting it verbatim is the point:
        // no walk, no rebuild, and no content-store read of the root at all.
        assert_eq!(
            decode_revision_entry(&store.load(&head).await.unwrap().unwrap())
                .unwrap()
                .root,
            tracked
        );
    }

    // -----------------------------------------------------------------------
    // EXTENSION-REVISION §2.4 / §4.4.17 V6 — the closed four-form grammar.
    // The `REV-GLOB-*` conformance vectors, pinned here because the matcher is
    // hash-determining: it decides trie membership, membership decides `root`,
    // `root` is the version entry's identity.
    // -----------------------------------------------------------------------

    #[test]
    fn rev_glob_prefix_1_subtree_form_crosses_slash_at_any_depth() {
        // Form 2 is §5.4's subtree match — this is the §6.1 Reentrancy case,
        // and it needs no second wildcard.
        assert!(glob_match(
            "system/revision/*",
            "system/revision/head/abc/deep/x"
        ));
        assert!(glob_match("system/revision/*", "system/revision/head"));
    }

    #[test]
    fn rev_glob_prefix_2_retained_slash_blocks_the_sibling_prefix() {
        // The `/` is retained when the `*` is dropped, so a sibling whose name
        // merely starts with the literal does NOT match.
        assert!(!glob_match("system/revision/*", "system/revisionary/x"));
        assert!(!glob_match("build/*", "buildings/x"));
    }

    #[test]
    fn rev_glob_suffix_1_and_2_trailing_literal_is_a_whole_subject_suffix() {
        assert!(glob_match("*.cache", "a/b/foo.cache"));
        assert!(glob_match("*.cache", ".cache"));
        // `/` is not special, and the suffix must terminate the subject.
        assert!(!glob_match("*.cache", "a/cache/b"));
        assert!(!glob_match("*.cache", "foo.cache.tmp"));
    }

    #[test]
    fn rev_glob_exact_1_form_four_is_exact_not_a_prefix() {
        assert!(glob_match("docs", "docs"));
        // The pre-§2.4 matcher returned true here — a literal was treated as a
        // path prefix, silently over-excluding every descendant.
        assert!(!glob_match("docs", "docs/x"));
    }

    #[test]
    fn rev_glob_all_1_bare_star_matches_everything() {
        assert!(glob_match("*", "a/b/c"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn rev_glob_types_1_the_same_forms_apply_to_the_type_subject() {
        assert!(glob_match("app/*", "app/note"));
        assert!(!glob_match("app/*", "application/note"));
        assert!(glob_match("*-draft", "app/note-draft"));
        assert!(!glob_match("*-draft", "app/note"));
    }

    #[test]
    fn rev_glob_reject_1_doublestar_is_refused_at_config_write() {
        // The load-bearing vector: a matcher that merely *omits* `**` and one
        // that *rejects* it are indistinguishable until a config carries one.
        assert!(!valid_exclude_pattern("**"));

        let mut cfg = base_config("project/", false);
        cfg.exclude = vec!["**".to_string()];
        let err = validate_revision_config(&cfg).expect_err("`**` must be refused");
        assert_eq!(err.code, "config/invalid-exclude-pattern");
        assert_eq!(err.status, 400);
    }

    #[test]
    fn rev_glob_reject_2_infix_and_multi_star_forms_are_refused() {
        for bad in ["a/**/b", "a*b", "*a*", "**/*.cache", "sys*/x"] {
            assert!(!valid_exclude_pattern(bad), "{bad:?} must be invalid");
            let mut cfg = base_config("project/", false);
            cfg.exclude = vec![bad.to_string()];
            let err = validate_revision_config(&cfg).expect_err("must reject");
            assert_eq!(err.code, "config/invalid-exclude-pattern", "for {bad:?}");
        }
        // …and the same rule binds `exclude_types`, which is the second field
        // §4.4.17 V6 names.
        let mut cfg = base_config("project/", false);
        cfg.exclude_types = vec!["app/**".to_string()];
        let err = validate_revision_config(&cfg).expect_err("must reject");
        assert_eq!(err.code, "config/invalid-exclude-pattern");
        assert!(err.message.contains("exclude_types"), "{}", err.message);
    }

    #[test]
    fn v6_accepts_exactly_the_four_forms() {
        for good in ["*", "system/revision/*", "*.cache", "docs", ""] {
            assert!(valid_exclude_pattern(good), "{good:?} must be valid");
        }
        let mut cfg = base_config("project/", false);
        cfg.exclude = vec![
            "*".into(),
            "system/revision/*".into(),
            "*.cache".into(),
            "docs".into(),
        ];
        cfg.exclude_types = vec!["app/*".into(), "*-draft".into()];
        validate_revision_config(&cfg).expect("the four forms are valid");
    }

    #[test]
    fn v6_runs_before_the_required_exclude_coverage_check() {
        // An invalid pattern must never be *interpreted* by a coverage check on
        // its way to being stored: `system/**` would otherwise be read as
        // covering the required excludes and stored as a pattern we refuse to
        // evaluate.
        let mut cfg = base_config("/", true);
        cfg.exclude = vec!["system/**".to_string()];
        let err = validate_revision_config(&cfg).expect_err("must reject");
        assert_eq!(err.code, "config/invalid-exclude-pattern");
    }

    #[test]
    fn required_exclude_coverage_needs_a_subtree_form() {
        // Form 4 (exact) excludes the node and leaves its descendants
        // versioned, so it does not satisfy §6.1's Reentrancy MUST — the
        // pre-§2.4 code accepted it by treating every literal as a prefix.
        let mut cfg = base_config("/", true);
        cfg.exclude = vec!["system".to_string()];
        let err = validate_revision_config(&cfg).expect_err("exact form is not coverage");
        assert_eq!(err.code, "config/missing-required-exclude");

        cfg.exclude = vec!["system/*".to_string()];
        validate_revision_config(&cfg).expect("the subtree form covers");
    }

    // -----------------------------------------------------------------------
    // The last-burst-write loss, revision half (§6.1 "Contention handling")
    // -----------------------------------------------------------------------

    /// A `LocationIndex` that fires a one-shot injected write the first time a
    /// watched path is read, AFTER sampling the value the caller gets back.
    ///
    /// Sync hooks run under no cross-thread lock — `NotifyingLocationIndex::
    /// set_impl` mutates then dispatches holding nothing — so two writers to one
    /// tracked prefix run two copies of `auto_version_once` concurrently. This
    /// decorator reproduces the losing interleave deterministically in one
    /// thread, which a load test can only do when the scheduler cooperates.
    struct InterleaveOnRead {
        inner: Arc<MemoryLocationIndex>,
        watch_path: String,
        injection: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl InterleaveOnRead {
        fn new(inner: Arc<MemoryLocationIndex>, watch_path: String) -> Arc<Self> {
            Arc::new(Self {
                inner,
                watch_path,
                injection: std::sync::Mutex::new(None),
            })
        }
        fn arm(&self, f: Box<dyn FnOnce() + Send>) {
            *self.injection.lock().unwrap() = Some(f);
        }
    }

    impl entity_store::LocationIndex for InterleaveOnRead {
        fn get(&self, path: &str) -> Option<Hash> {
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
        // Forward the CAS trio — the default trait impls are a non-atomic
        // get+set, which would defeat the thing under test.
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

    /// Build a revision entry, store it, and return its hash.
    fn put_version(store: &Arc<MemoryContentStore>, root: Hash, parents: Vec<Hash>) -> Hash {
        let entry = build_revision_entry(&RevisionEntryData { root, parents }).unwrap();
        store.put(entry).unwrap()
    }

    /// §6.1 — a concurrent emit MUST NOT orphan the version another writer just
    /// advanced the head to.
    ///
    /// Pre-fix the head advance was a plain `set()`, justified by a comment
    /// claiming SyncTreeHooks are serialized. They are not. Two cascades read the
    /// same head, build two entries both chained from it, and both `set`: the
    /// loser's version is orphaned and the head commits to a root missing that
    /// writer's path — terminally, since a burst's last write has no next event.
    ///
    /// **Mutation:** in `auto_version_once_async`, advance the head with a
    /// plain `index.set_async(&head_path, entry_hash, ..)` instead of the CAS
    /// and this goes RED — the racer's version is unreachable from the head
    /// (measured, step 5 (c)). `InterleaveOnRead` sees the awaited road's
    /// `lookup` through the trait's default, which reads through `get`.
    #[tokio::test]
    async fn concurrent_emit_does_not_orphan_the_racing_version() {
        let peer_id = test_peer_id();
        let store = Arc::new(MemoryContentStore::new());
        let raw = Arc::new(MemoryLocationIndex::new());
        let ph = test_ph(&peer_id, "project/");
        let head_path = crate::rev_head_path(&peer_id, &ph);
        let li = InterleaveOnRead::new(raw.clone(), head_path.clone());

        let cfg = base_config("project/", true);
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        raw.set(&crate::rev_config_path(&peer_id, &ph), cfg_hash);
        let tracked_root = held_root(&store, 0xaa);
        raw.set(
            &entity_tree::root_tracker::root_storage_path("project/", &peer_id),
            tracked_root,
        );

        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );

        // The racing writer lands its own version at the head while we are
        // mid-emit, chained from nothing (it got there first).
        let racer_root = held_root(&store, 0xbb);
        let racer_version = put_version(&store, racer_root, Vec::new());
        {
            let raw2 = raw.clone();
            let head2 = head_path.clone();
            li.arm(Box::new(move || {
                raw2.set(&head2, racer_version);
            }));
        }

        let evt = event_for(&peer_id, "project/file.rs", sample_hash(0x11));
        engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await
            .expect("emit must not halt the cascade");

        // The head must reach the racer's version through the parent chain —
        // i.e. our emit chained onto it instead of overwriting it.
        let head = raw.get(&head_path).expect("head");
        let entry = decode_revision_entry(&store.load(&head).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            entry.root, tracked_root,
            "our emit must carry the live root"
        );
        assert!(
            entry.parents.contains(&racer_version),
            "the concurrently-advanced version was orphaned — the head no longer reaches it, \
             so the write it captured is in no version a follower can reach"
        );
    }

    /// §6.1 — the head MUST be read BEFORE the tracked root, and this is the
    /// test that says so.
    ///
    /// Within one writer's cascade the root tracker (position 6) stores the
    /// tracked root strictly before this hook (position 7) advances the head, so
    /// observing another thread's head implies its root store is already
    /// visible. Read the root first and that implication is lost: a thread can
    /// sample a stale root, then read a head another writer has since advanced,
    /// and CAS a version that silently drops the other writer's path — the CAS
    /// succeeds, because the head is exactly what the thread read.
    ///
    /// **Mutation:** move the `let current_head = ...lookup(&head_path)` read
    /// below the `tracked_root` read in `auto_version_once_async` and this goes
    /// RED with the head committing to the stale root (measured, step 5 (c)).
    /// CAS alone does not save it.
    #[tokio::test]
    async fn head_is_read_before_the_tracked_root() {
        let peer_id = test_peer_id();
        let store = Arc::new(MemoryContentStore::new());
        let raw = Arc::new(MemoryLocationIndex::new());
        let ph = test_ph(&peer_id, "project/");
        let head_path = crate::rev_head_path(&peer_id, &ph);
        let root_path = entity_tree::root_tracker::root_storage_path("project/", &peer_id);
        let li = InterleaveOnRead::new(raw.clone(), root_path.clone());

        let cfg = base_config("project/", true);
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        raw.set(&crate::rev_config_path(&peer_id, &ph), cfg_hash);

        // The root as it stands when we sample it — already stale by then.
        let stale_root = held_root(&store, 0xaa);
        raw.set(&root_path, stale_root);

        // The racer's cascade completes entirely inside our read window: it
        // stores the fuller root FIRST (position 6) and advances the head to a
        // version over it SECOND (position 7) — the real hook order.
        let full_root = held_root(&store, 0xbb);
        let racer_version = put_version(&store, full_root, Vec::new());
        {
            let raw2 = raw.clone();
            let root2 = root_path.clone();
            let head2 = head_path.clone();
            li.arm(Box::new(move || {
                raw2.set(&root2, full_root);
                raw2.set(&head2, racer_version);
            }));
        }

        let engine = RevisionEngine::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            peer_id.clone(),
        );
        let evt = event_for(&peer_id, "project/file.rs", sample_hash(0x11));
        engine
            .on_tree_change_async(&evt, &mut ExecutionContext::default())
            .await
            .expect("emit must not halt the cascade");

        let head = raw.get(&head_path).expect("head");
        let entry = decode_revision_entry(&store.load(&head).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            entry.root, full_root,
            "the head committed to a root that predates a write already in the live tree — \
             reading the tracked root before the head loses the happens-before that makes \
             the observed head imply the observed root"
        );
    }

    fn errored(cascade: &entity_store::CascadeResult) -> Vec<(String, u32, String)> {
        cascade
            .consumers_errored
            .iter()
            .map(|h| (h.consumer_name.clone(), h.error_code, h.wire_code.clone()))
            .collect()
    }

    /// ⛔ **An awaited write whose version head cannot be READ halts
    /// auto-version `(500, storage_error)` and leaves the head where it was**
    /// (step 4). Before: the unreadable head entry read as *no head entry*, so
    /// the next version skipped the dedup and the parent's deletion markers
    /// and was CAS'd over the head. Control: the first write over a readable
    /// store versions. Driven through a real `NotifyingLocationIndex` write.
    #[tokio::test]
    async fn an_unreadable_version_head_halts_auto_version_and_keeps_the_head() {
        use entity_store::WritePipeline;
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let inner = Arc::new(MemoryLocationIndex::new());
        let index = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let peer_id = test_peer_id();
        index.register_hook(Arc::new(RevisionEngine::new(
            store.clone(),
            index.clone(),
            peer_id.clone(),
        )));
        let cfg = base_config("project/", true);
        let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
        let ph = test_ph(&peer_id, "project/");
        inner.set(&crate::rev_config_path(&peer_id, &ph), cfg_hash);
        seed_tracked_root(&inner, &peer_id, "project/", sample_hash(0x01));
        let path = format!("/{peer_id}/project/file.txt");

        let first = index
            .set_async(&path, sample_hash(0xaa), ExecutionContext::default())
            .await;
        assert!(first.is_complete(), "control: {first:?}");
        let head_path = crate::rev_head_path(&peer_id, &ph);
        let head = inner.get(&head_path).expect("control: a version");

        cold.make_unreadable(head);
        seed_tracked_root(&inner, &peer_id, "project/", sample_hash(0x02));
        let second = index
            .set_async(&path, sample_hash(0xbb), ExecutionContext::default())
            .await;
        assert!(
            second.binding_committed,
            "a halt never reverses the binding"
        );
        assert_eq!(
            errored(&second),
            vec![(
                "revision/auto-version".to_string(),
                500,
                "storage_error".to_string()
            )],
            "an unreadable head must halt"
        );
        assert_eq!(inner.get(&head_path), Some(head), "the head was moved");
    }

    /// ⛔ **An awaited write whose parent version's snapshot trie cannot be
    /// READ halts auto-version `(500, storage_error)` — an ERRORED halt — and
    /// leaves the head where it was** (step 5 (c): the awaited road walks the
    /// snapshot with `collect_all_bindings_async`). Before: the walk was the
    /// synchronous one, which read the unreadable node as *not held* and
    /// halted `(500, internal_error)` as an invariant violation — the code
    /// that says a peer is broken, not that a read failed. Control: readable,
    /// the second write versions.
    #[tokio::test]
    async fn an_unreadable_parent_snapshot_halts_auto_version_storage_error() {
        use entity_store::WritePipeline;
        for unreadable in [false, true] {
            let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let store: Arc<dyn ContentStore> = cold.clone();
            let inner = Arc::new(MemoryLocationIndex::new());
            let index = Arc::new(entity_store::NotifyingLocationIndex::new(
                inner.clone(),
                Arc::new(|_| {}),
            ));
            let peer_id = test_peer_id();
            index.register_hook(Arc::new(RevisionEngine::new(
                store.clone(),
                index.clone(),
                peer_id.clone(),
            )));
            let cfg = base_config("project/", true);
            let cfg_hash = store.put(make_config_entity(&cfg)).unwrap();
            let ph = test_ph(&peer_id, "project/");
            inner.set(&crate::rev_config_path(&peer_id, &ph), cfg_hash);
            let trie_of = |bindings: &[(&str, Hash)]| {
                let map: std::collections::BTreeMap<String, Hash> =
                    bindings.iter().map(|(p, h)| (p.to_string(), *h)).collect();
                trie::build_trie(store.as_ref(), &map).unwrap()
            };
            let first_root = trie_of(&[("a", sample_hash(0x01))]);
            seed_tracked_root(&inner, &peer_id, "project/", first_root);
            let path = format!("/{peer_id}/project/a");
            let first = index
                .set_async(&path, sample_hash(0xaa), ExecutionContext::default())
                .await;
            assert!(first.is_complete(), "control: {first:?}");
            let head_path = crate::rev_head_path(&peer_id, &ph);
            let head = inner.get(&head_path).expect("control: a version");

            if unreadable {
                cold.make_unreadable(first_root);
            }
            let second_root = trie_of(&[("a", sample_hash(0x01)), ("b", sample_hash(0x02))]);
            seed_tracked_root(&inner, &peer_id, "project/", second_root);
            let second = index
                .set_async(&path, sample_hash(0xbb), ExecutionContext::default())
                .await;
            assert!(
                second.binding_committed,
                "a halt never reverses the binding"
            );
            if !unreadable {
                assert!(second.is_complete(), "control: {second:?}");
                assert_ne!(
                    inner.get(&head_path),
                    Some(head),
                    "control: a second version"
                );
                continue;
            }
            assert_eq!(
                errored(&second),
                vec![(
                    "revision/auto-version".to_string(),
                    500,
                    "storage_error".to_string()
                )],
                "an unreadable snapshot node must halt as a failed read: {second:?}"
            );
            assert_eq!(inner.get(&head_path), Some(head), "the head was moved");
        }
    }

    /// ⛔ **A config whose body cannot be READ halts config coordination
    /// `(500, storage_error)`** (step 4): read as absent, the written config
    /// went unvalidated and its prefix untracked, in silence. Control: the
    /// same config readable is coordinated.
    #[tokio::test]
    async fn an_unreadable_config_halts_coordination() {
        use entity_store::WritePipeline;
        let peer_id = test_peer_id();
        let ph = test_ph(&peer_id, "project/");
        for unreadable in [false, true] {
            let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let store: Arc<dyn ContentStore> = cold.clone();
            let inner = Arc::new(MemoryLocationIndex::new());
            let index = Arc::new(entity_store::NotifyingLocationIndex::new(
                inner.clone(),
                Arc::new(|_| {}),
            ));
            index.register_hook(Arc::new(ConfigCoordinationHook::new(
                store.clone(),
                index.clone(),
                peer_id.clone(),
            )));
            let cfg_hash = store
                .put(make_config_entity(&base_config("project/", true)))
                .unwrap();
            if unreadable {
                cold.make_unreadable(cfg_hash);
            }
            let cascade = index
                .set_async(
                    &crate::rev_config_path(&peer_id, &ph),
                    cfg_hash,
                    ExecutionContext::default(),
                )
                .await;
            let tracking = inner.get(&tracking_config_path_for(&peer_id, "project/"));
            if unreadable {
                assert_eq!(
                    errored(&cascade),
                    vec![(
                        "revision/config-coordination".to_string(),
                        500,
                        "storage_error".to_string()
                    )],
                    "an unreadable config was read as none"
                );
                assert!(tracking.is_none());
            } else {
                assert!(cascade.is_complete(), "control: {cascade:?}");
                assert!(tracking.is_some(), "control: coordinated");
            }
        }
    }
}

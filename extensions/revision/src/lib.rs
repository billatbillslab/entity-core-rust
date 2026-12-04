//! system/revision handler — versioning, merge, and sync operations.
//!
//! Provides 15 operations per EXTENSION-REVISION v2.1 for version DAG management,
//! branch/tag control, three-way merge with configurable strategies, and peer sync.

mod admit;
pub mod dag;
pub mod engine;
pub mod merge;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use entity_entity::Entity;
use entity_handler::{
    ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_GATEWAY,
    STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{CascadeResult, ContentStore, ExecutionContext, LocationIndex};
use entity_tree::trie;

use admit::{refuse_no_principal, version_not_found, Supplied};
use dag::{
    build_revision_entry, check_relationship, decode_revision_entry, detect_oscillation,
    find_common_ancestor, walk_history, Relationship, RevisionEntryData,
};
use merge::{merge_snapshots, store_conflict_async};

/// What an operation's body fails with: a handler error, or ⛔ **a read of
/// something this peer holds that failed** (PLAN-2026-11-18-a step 3, K-41),
/// which `handle` answers `500 storage_error` (or `507`) — never the answer
/// its absence would have given (a shorter log, another merge base, a
/// fast-forward that is not one).
enum RevError {
    Handler(HandlerError),
    Store(entity_store::StoreError),
    /// ⛔ A pipeline write that did not commit, answered with the refusal's
    /// own pair (`write_refusal_result`) — never a success (step 4).
    Refused(Box<HandlerResult>),
}

/// `Err(RevError::Refused)` when `cascade` did not commit.
fn committed(cascade: &CascadeResult, what: &str) -> Result<(), RevError> {
    match entity_handler::write_refusal_result(cascade, what) {
        Some(refused) => Err(RevError::Refused(Box::new(refused))),
        None => Ok(()),
    }
}

impl From<HandlerError> for RevError {
    fn from(e: HandlerError) -> Self {
        RevError::Handler(e)
    }
}

impl From<entity_store::StoreError> for RevError {
    fn from(e: entity_store::StoreError) -> Self {
        RevError::Store(e)
    }
}

impl std::fmt::Debug for RevError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevError::Handler(e) => f.debug_tuple("Handler").field(e).finish(),
            RevError::Store(e) => f.debug_tuple("Store").field(e).finish(),
            RevError::Refused(r) => f.debug_tuple("Refused").field(&r.status).finish(),
        }
    }
}

impl std::fmt::Display for RevError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevError::Handler(e) => e.fmt(f),
            RevError::Store(e) => e.fmt(f),
            RevError::Refused(r) => write!(f, "refused ({})", r.status),
        }
    }
}

// ---------------------------------------------------------------------------
// Prefix hashing and path utilities (EXTENSION-REVISION v3.0 §3.1)
// ---------------------------------------------------------------------------

/// Resolve a bare prefix to absolute form (R2).
/// `project/` → `/{local_peer_id}/project/`; already-absolute paths pass through.
pub fn resolve_prefix(prefix: &str, local_peer_id: &str) -> String {
    if prefix.starts_with('/') {
        prefix.to_string()
    } else {
        format!("/{}/{}", local_peer_id, prefix)
    }
}

/// Compute the hex prefix-hash for a prefix subtree (R1).
/// Input MUST be an absolute prefix (call `resolve_prefix` first).
/// Hash = hex(content_hash(type="system/tree/path", data=ecf_encode(prefix))).
///
/// **This is the width that is legitimately pinned, and it is not an
/// exception to SPECIFICATION-FORMAT §8.4.5.** §8.4.6 rules REVISION
/// §3.1's `prefix_hash` **derive-to-meet**: two peers must independently
/// compute the same path segment from the same prefix, so it is pinned to
/// the ECFv1-SHA-256 floor (`0x00`) and MUST NOT follow the deriving
/// peer's home format. `Hash::compute` is the floor-format constructor
/// (`compute_format` is the home-format one), so the 66 characters follow
/// from the pinned *format* — exactly as the rule requires — rather than
/// being assumed. Do not "fix" the fixed-66 parse in
/// `engine::is_prefix_config_path`; it is reading a floor-pinned segment.
pub fn prefix_hash(absolute_prefix: &str) -> String {
    let ecf_data = entity_ecf::to_ecf(&entity_ecf::text(absolute_prefix));
    let hash = Hash::compute("system/tree/path", &ecf_data);
    hash.to_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub(crate) fn rev_head_path(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/head", pid, ph)
}
pub(crate) fn rev_active_branch_path(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/active-branch", pid, ph)
}
pub(crate) fn rev_branch_path(pid: &str, ph: &str, name: &str) -> String {
    format!("/{}/system/revision/{}/branches/{}", pid, ph, name)
}
fn rev_branches_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/branches/", pid, ph)
}
fn rev_tag_path(pid: &str, ph: &str, name: &str) -> String {
    format!("/{}/system/revision/{}/tags/{}", pid, ph, name)
}
fn rev_tags_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/tags/", pid, ph)
}
fn rev_conflict_path(pid: &str, ph: &str, path: &str) -> String {
    format!("/{}/system/revision/{}/conflicts/{}", pid, ph, path)
}
fn rev_conflicts_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/conflicts/", pid, ph)
}
/// Path to a remote-head binding: `/{pid}/system/revision/{ph}/remotes/{peer_id_hex}`.
/// V7 §1.4 v7.64: the `{peer_id_hex}` segment is lowercase hex of the
/// remote peer's `system/peer` entity content_hash — NOT Base58. Callers
/// receive a Base58 handle in `params.remote` and must pre-convert via
/// [`peer_remote_hex`].
fn rev_remote_path(pid: &str, ph: &str, peer_id_hex: &str) -> String {
    format!("/{}/system/revision/{}/remotes/{}", pid, ph, peer_id_hex)
}

/// Convert a Base58 PeerID (the `remote` field of push/pull params) to
/// its `{peer_id_hex}` form. Identity-form PIDs derive locally; SHA-256
/// form would need a cached `system/peer` entity (not threaded here).
/// Surfaces as `400 invalid_remote` when the conversion fails.
fn peer_remote_hex(remote_b58: &str) -> Result<String, HandlerError> {
    let pid = entity_crypto::PeerId::from(remote_b58);
    pid.identity_hex_local().ok_or_else(|| {
        HandlerError::InvalidParams(format!(
            "cannot derive {{peer_id_hex}} from PeerID {} (v7.64 §1.4: SHA-256-form PeerIDs need a cached `system/peer` entity; not supported here)",
            remote_b58
        ))
    })
}
fn rev_remotes_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/remotes/", pid, ph)
}
pub(crate) fn rev_config_path(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/config", pid, ph)
}

// ---------------------------------------------------------------------------
// Cascade warning collection (PROPOSAL R5/R6)
// ---------------------------------------------------------------------------

/// A cascade warning collected during a bulk tree operation (merge, checkout,
/// cherry-pick, revert).  207 Multi-Status writes (binding committed but a
/// cascade consumer halted) are collected as warnings rather than aborting.
#[derive(Debug, Clone)]
struct CascadeWarning {
    path: String,
    consumer_halted: String,
    error_code: u32,
}

/// Collect cascade warnings from a `CascadeResult`.
/// If `binding_committed` is false, returns `Err(path)` — the caller should
/// stop and report a partial result.  Otherwise appends warnings for any
/// halted consumers and returns `Ok(())`.
/// Why [`RevisionHandler::apply_snapshot_diff`] wrote nothing more.
#[derive(Debug)]
enum ApplyRefusal {
    /// §9.5: the caller may not `put` this path. Checked before any write,
    /// so nothing was written: `403 capability_denied`.
    Denied(String),
    /// A binding the pipeline rejected (not committed), at this path.
    Rejected(String),
}

impl From<String> for ApplyRefusal {
    fn from(path: String) -> Self {
        ApplyRefusal::Rejected(path)
    }
}

impl ApplyRefusal {
    /// The operation's answer: `403 capability_denied` for a denial, an
    /// internal error naming the operation for a rejected binding.
    fn into_answer(self, op: &str) -> Result<HandlerResult, RevError> {
        match self {
            ApplyRefusal::Denied(path) => Ok(error_result(
                403,
                "capability_denied",
                &format!("{op}: the caller's capability does not cover put at {path}"),
            )),
            ApplyRefusal::Rejected(path) => {
                Err(HandlerError::Internal(format!("{op} binding rejected at {path}")).into())
            }
        }
    }
}

fn collect_cascade_warnings(
    cascade: &CascadeResult,
    path: &str,
    warnings: &mut Vec<CascadeWarning>,
) -> Result<(), String> {
    if !cascade.binding_committed {
        return Err(path.to_string());
    }
    for halt in &cascade.consumers_halted {
        warnings.push(CascadeWarning {
            path: path.to_string(),
            consumer_halted: halt.consumer_name.clone(),
            error_code: halt.error_code,
        });
    }
    Ok(())
}

/// Encode collected cascade warnings into an ECF array value suitable for
/// inclusion in a result entity.  Returns `None` when `warnings` is empty.
fn encode_cascade_warnings(warnings: &[CascadeWarning]) -> Option<entity_ecf::Value> {
    if warnings.is_empty() {
        return None;
    }
    let values: Vec<entity_ecf::Value> = warnings
        .iter()
        .map(|w| {
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("consumer_halted"),
                    entity_ecf::text(&w.consumer_halted),
                ),
                (
                    entity_ecf::text("error_code"),
                    entity_ecf::text(w.error_code.to_string()),
                ),
                (entity_ecf::text("path"), entity_ecf::text(&w.path)),
            ])
        })
        .collect();
    Some(entity_ecf::Value::Array(values))
}

/// The revision handler: system/revision with 16 operations.
pub struct RevisionHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    /// Per-prefix mutex for serializing commits.
    prefix_locks: Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    local_peer_id: String,
    qualified_pattern: String,
    /// The frame budget a `fetch-entities` response is built under (the
    /// `deferred` proposal DRAFT 2, D-1).
    fetch_frame_budget: u64,
}

impl RevisionHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/revision", local_peer_id);
        Self {
            content_store,
            location_index,
            prefix_locks: Mutex::new(std::collections::HashMap::new()),
            local_peer_id,
            qualified_pattern,
            fetch_frame_budget: entity_handler::DEFAULT_RESPONSE_FRAME_BUDGET,
        }
    }

    /// Override the frame budget `fetch-entities` responses are built under,
    /// when the transport's configured budget differs from the default.
    pub fn with_frame_budget(mut self, budget: u64) -> Self {
        self.fetch_frame_budget = budget;
        self
    }

    /// Bind `path → hash` through the awaited write (step 4). ⛔ A bind the
    /// pipeline refused before it bound is `RevError::Refused` with that
    /// refusal's pair — never an operation answered as done.
    async fn bind(&self, path: &str, hash: Hash) -> Result<(), RevError> {
        self.bind_as(path, hash, ExecutionContext::default()).await
    }

    /// [`Self::bind`] under `ctx` — a working-tree write names its writer.
    async fn bind_as(&self, path: &str, hash: Hash, ctx: ExecutionContext) -> Result<(), RevError> {
        let cascade = self.location_index.set_async(path, hash, ctx).await;
        committed(&cascade, &format!("system/revision: {path}"))
    }

    /// Unbind `path` through the awaited write; [`Self::bind`]'s rule.
    async fn unbind(&self, path: &str) -> Result<Option<Hash>, RevError> {
        self.unbind_as(path, ExecutionContext::default()).await
    }

    /// [`Self::unbind`] under `ctx`.
    async fn unbind_as(&self, path: &str, ctx: ExecutionContext) -> Result<Option<Hash>, RevError> {
        let (removed, cascade) = self.location_index.remove_async(path, ctx).await;
        committed(&cascade, &format!("system/revision: {path}"))?;
        Ok(removed)
    }

    fn get_prefix_lock(&self, prefix: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.prefix_locks.lock().unwrap();
        locks
            .entry(prefix.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Qualify a bare prefix for tree data operations. Idempotent.
    fn qualify_tree_prefix(&self, prefix: &str) -> String {
        qualify_tree_prefix(prefix, &self.local_peer_id)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for RevisionHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        tracing::debug!(
            request_id = %ctx.request_id,
            operation = %ctx.operation,
            "revision: dispatching"
        );
        let result = match ctx.operation.as_str() {
            "commit" => self.handle_commit(ctx).await,
            "config" => self.handle_config(ctx).await,
            "merge-config" => self.handle_merge_config(ctx).await,
            "log" => self.handle_log(ctx).await,
            "status" => self.handle_status(ctx).await,
            "merge" => self.handle_merge(ctx).await,
            "resolve" => self.handle_resolve(ctx).await,
            "fetch" => self.handle_fetch(ctx).await,
            "pull" => self.handle_pull(ctx).await,
            "push" => self.handle_push(ctx).await,
            "find-ancestor" => self.handle_find_ancestor(ctx).await,
            "branch" => self.handle_branch(ctx).await,
            "checkout" => self.handle_checkout(ctx).await,
            "tag" => self.handle_tag(ctx).await,
            "diff" => self.handle_diff(ctx).await,
            "cherry-pick" => self.handle_cherry_pick(ctx).await,
            "revert" => self.handle_revert(ctx).await,
            "fetch-entities" => self.handle_fetch_entities(ctx).await,
            "fetch-diff" => self.handle_fetch_diff(ctx).await,
            _ => Ok(error_result(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown: {}", ctx.operation),
            )),
        };
        let result = match result {
            Ok(r) => Ok(r),
            Err(RevError::Store(e)) => Ok(entity_handler::store_refusal_result(
                &e,
                &format!("system/revision:{}", ctx.operation),
            )),
            Err(RevError::Handler(e)) => Err(e),
            Err(RevError::Refused(r)) => Ok(*r),
        };
        match &result {
            Ok(r) => tracing::debug!(
                request_id = %ctx.request_id,
                operation = %ctx.operation,
                status = r.status,
                "revision: completed"
            ),
            Err(e) => tracing::warn!(
                request_id = %ctx.request_id,
                operation = %ctx.operation,
                error = %e,
                "revision: error"
            ),
        }
        result
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    /// §9.5 *Serve bound*: caller-authorized binding reads and writes reach
    /// wherever the caller directs, so REVISION MUST declare `max_scope` — tree
    /// `get`/`put` on `/*/*`. It only narrows: the caller's capability must
    /// also cover each path (`authorize_snapshot_diff`). A compiled built-in
    /// has no stored manifest, so this is where it is declared.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree"],
            &["get", "put"],
        ))
    }

    fn name(&self) -> &str {
        "revision"
    }

    fn operations(&self) -> &[&str] {
        &[
            "branch",
            "checkout",
            "cherry-pick",
            "commit",
            "config",
            "diff",
            "fetch",
            "fetch-diff",
            "fetch-entities",
            "find-ancestor",
            "log",
            "merge",
            "merge-config",
            "pull",
            "push",
            "resolve",
            "revert",
            "status",
            "tag",
        ]
    }

    /// ⛔ **`pull` DISPATCHES OUTBOUND, so this handler declares a scope**
    /// (§6.8, revision 14; `K-27`, found by `entity-browser-rust`).
    ///
    /// `handle_pull` (§4.4.8) reaches the remote through `ctx.execute_fn` —
    /// `fetch` once, then `fetch-entities` in rounds while each one makes progress.
    /// Revision 14 gives a handler that declares no scope an EMPTY grant, so
    /// without this the child ceiling was `DispatchCeiling::Handler(None)` and
    /// PD-2 refused every cross-peer `pull` at the PULLING peer, before the
    /// dial, reported to the caller as `502 remote_fetch_failed`.
    ///
    /// - **`operations` is exactly the two this handler sends** — `grep
    ///   'execute_fn('` in this file: `fetch` and `fetch-entities`. Not `pull`
    ///   (local) and not `merge`.
    /// - **`peers` is absent, like every other extension's.** Dimension 4 is
    ///   relaxed by the handshake credential the target minted for us (§1.4
    ///   PD-2), so the remote this peer may pull from is the one that granted
    ///   it. ⚠ That relaxation needs the credential's chain resolvable HERE, and
    ///   the explicit-dial road did not keep it — the second half of `K-27`,
    ///   fixed at `remote::keep_the_held_connection_grant`. A wildcard here
    ///   would have hidden that and deleted the check.
    /// - **`resources` is `/*/*`:** a person may pull any prefix, so it cannot
    ///   be named at bootstrap; the remote bounds what it serves against its
    ///   own grant.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/revision".into()]),
            operations: entity_capability::IdScope::new(vec![
                "fetch".into(),
                "fetch-entities".into(),
            ]),
            resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }])
    }
}

// ---------------------------------------------------------------------------
// Commit (§4.3.1)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_commit(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let prefix = decode_commit_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "commit") {
            return Ok(refused);
        }

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        let (version_hash, root_hash, _parent): (Hash, Hash, Option<Hash>) =
            commit_logic::perform_commit(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &prefix,
                &self.local_peer_id,
            )
            .await?;

        // EXTENSION-REVISION §4.3.1 commit-result (authoritative handler wire
        // spec, line 699):
        //   {type: "system/revision/commit-result",
        //    data: {version: version_hash, root: trie_root_hash}}
        // Field NAMES are `version` and `root` (the VALUES are the version and
        // trie-root hashes). ECF length-then-lex key order: root (4) before
        // version (7). Go + the conformance oracle decode these names. The
        // prior G5 shape ({version_hash, trie_root, parent}) followed the
        // SDK-domain SDK-EXTENSION-OPERATIONS §4 descriptive naming, which
        // contradicts this protocol-domain spec — see docs/SPEC-AMBIGUITIES.md.
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("root"),
                entity_ecf::Value::Bytes(root_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
            ),
        ]));
        let result = Entity::new("system/revision/commit-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Config (PROPOSAL-REVISION-CONFIG-OPERATION §3.1, EXTENSION-REVISION §4.4.17)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_config(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let params = decode_config_params(&ctx.params.data)?;
        // ⛔ H-13 (go `-21-b` §1.3 item 8): `config` has no caller-path check
        // of its own, so with no principal it answered 200 and wrote.
        if let Some(refused) = refuse_no_principal(ctx, "config") {
            return Ok(refused);
        }

        match params.action.as_str() {
            "set" => self.handle_config_set(ctx, &params).await,
            "delete" => self.handle_config_delete(ctx, &params).await,
            _ => Ok(error_result(
                STATUS_BAD_REQUEST,
                "config/invalid-action",
                &format!(
                    "action must be \"set\" or \"delete\", got {:?}",
                    params.action
                ),
            )),
        }
    }

    async fn handle_config_set(
        &self,
        ctx: &HandlerContext,
        params: &ConfigParams,
    ) -> Result<HandlerResult, RevError> {
        let config_data = params.config_data.as_ref().ok_or_else(|| {
            HandlerError::InvalidParams("config field required for action \"set\"".into())
        })?;

        let config = engine::decode_revision_config(config_data).ok_or_else(|| {
            HandlerError::InvalidParams("invalid revision config entity data".into())
        })?;

        if let Err(e) = engine::validate_revision_config_for(&config, &self.local_peer_id) {
            return Ok(error_result(e.status, &e.code, &e.message));
        }

        let abs_prefix = resolve_prefix(&config.prefix, &self.local_peer_id);
        // V7 (H-2): one request, one address — a params `prefix` resolves to the
        // same absolute path as `config.data.prefix`, else two peers could key
        // one request on two configs.
        if let Some(p) = params.prefix.as_deref() {
            if !valid_config_prefix(p) || resolve_prefix(p, &self.local_peer_id) != abs_prefix {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "config/invalid-prefix",
                    &format!(
                        "params prefix {:?} does not resolve to config.data.prefix {:?} \
                         (§4.4.17 V7)",
                        p, config.prefix
                    ),
                ));
            }
        }
        let ph = prefix_hash(&abs_prefix);
        // ⛔ REVISION §1: *"stored and hashed prefixes are always absolute."*
        // A relative prefix is resolved here, at write, so the stored entity
        // never carries one; the bytes are rewritten only when they must be.
        let config_data = if config.prefix == abs_prefix {
            config_data.clone()
        } else {
            engine::with_prefix(config_data, &abs_prefix).ok_or_else(|| {
                HandlerError::InvalidParams("invalid revision config entity data".into())
            })?
        };
        let config_path = rev_config_path(&self.local_peer_id, &ph);

        // CAS guard
        if let Some(ref expected) = params.expected_hash {
            let current = self.location_index.lookup(&config_path).await?;
            if current.as_ref() != Some(expected) {
                return Ok(error_result(
                    STATUS_CONFLICT,
                    "config/concurrent-modification",
                    CAS_CONFLICT_MESSAGE,
                ));
            }
        }

        let previous_hash = self.location_index.lookup(&config_path).await?;
        let was_auto_version = match previous_hash {
            Some(h) => self.content_store.load(&h).await?,
            None => None,
        }
        .and_then(|e| engine::decode_revision_config(&e.data))
        .map(|c| c.auto_version)
        .unwrap_or(false);

        let config_entity = Entity::new("system/revision/config", config_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let config_hash = self
            .content_store
            .put(config_entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        let emit_ctx = build_handler_emit_ctx(ctx, &self.local_peer_id);
        // H-5 rule 1: a foreign prefix is tracked and versioned where it points,
        // so every config has a tracking-config, keyed by its absolute prefix.
        let tracking_path = Some(engine::tracking_config_path_for(
            &self.local_peer_id,
            &config.prefix,
        ));
        let mut tracking_action: Option<String> = None;

        // §6.1 ordering: enable tracking-config FIRST when enabling auto-version
        let enabling = config.auto_version && !was_auto_version;
        if let (true, Some(tracking_path)) = (enabling, tracking_path.as_deref()) {
            let tc = engine::tracking_config_entity_for(&config.prefix, &self.local_peer_id, true)
                .ok_or_else(|| HandlerError::Internal("failed to build tracking-config".into()))?;
            let tc_hash = self
                .content_store
                .put(tc)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            let tc_cascade = self
                .location_index
                .set_async(tracking_path, tc_hash, emit_ctx.clone())
                .await;
            if !tc_cascade.binding_committed {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "config/tracking-config-write-failed",
                    "tracking-config binding rejected",
                ));
            }
            tracking_action = Some(
                if previous_hash.is_some() {
                    "updated"
                } else {
                    "created"
                }
                .into(),
            );
        }

        // Write the config
        let cfg_cascade = self
            .location_index
            .set_async(&config_path, config_hash, emit_ctx.clone())
            .await;
        if !cfg_cascade.binding_committed {
            return Ok(error_result(
                STATUS_INTERNAL_ERROR,
                "config/config-write-failed",
                "config binding rejected",
            ));
        }

        // §6.1 ordering: disable tracking-config AFTER config write
        if let (false, true, Some(tracking_path)) = (
            config.auto_version,
            was_auto_version,
            tracking_path.as_deref(),
        ) {
            let (_, cascade) = self
                .location_index
                .remove_async(tracking_path, emit_ctx.clone())
                .await;
            committed(&cascade, "system/revision:config: the tracking-config")?;
            engine::remove_legacy_tracking_config_async(
                self.location_index.as_ref(),
                &self.local_peer_id,
                &config.prefix,
                &emit_ctx,
            )
            .await?;
            tracking_action = Some("deleted".into());
        }

        Ok(HandlerResult::ok(build_config_result(
            &config_path,
            Some(config_hash),
            previous_hash,
            tracking_path
                .as_deref()
                .filter(|_| tracking_action.is_some()),
            tracking_action.as_deref(),
        )?))
    }

    async fn handle_config_delete(
        &self,
        ctx: &HandlerContext,
        params: &ConfigParams,
    ) -> Result<HandlerResult, RevError> {
        // ⛔ H-2: the address is the request's `prefix`, never `name` (a label).
        // D1, then D2 on the prefix resolved to absolute (§3.1 `prefix_hash`).
        let prefix = match params.prefix.as_deref() {
            Some(p) if valid_config_prefix(p) => p,
            Some(p) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "config/invalid-prefix",
                    &format!("prefix {:?} is not a valid path (§4.4.17 D1)", p),
                ))
            }
            None => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "config/invalid-prefix",
                    "delete requires `prefix`: the address is the prefix, `name` is a label \
                     (§4.4.17 D1)",
                ))
            }
        };
        let abs_prefix = resolve_prefix(prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let config_path = rev_config_path(&self.local_peer_id, &ph);

        let previous_hash = self.location_index.lookup(&config_path).await?;
        let previous_hash = match previous_hash {
            Some(h) => h,
            None => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "config/not-found",
                    &format!(
                        "no config at prefix {:?} (label {:?}; §4.4.17 D2)",
                        prefix, params.name
                    ),
                ))
            }
        };

        if let Some(ref expected) = params.expected_hash {
            if *expected != previous_hash {
                return Ok(error_result(
                    STATUS_CONFLICT,
                    "config/concurrent-modification",
                    CAS_CONFLICT_MESSAGE,
                ));
            }
        }

        let prev_config = self
            .content_store
            .load(&previous_hash)
            .await?
            .and_then(|e| engine::decode_revision_config(&e.data));
        let was_auto_version = prev_config
            .as_ref()
            .map(|c| c.auto_version)
            .unwrap_or(false);

        let emit_ctx = build_handler_emit_ctx(ctx, &self.local_peer_id);
        let mut tracking_action: Option<String> = None;
        let mut tracking_path_out: Option<String> = None;

        // Delete config binding
        let (_, cascade) = self
            .location_index
            .remove_async(&config_path, emit_ctx.clone())
            .await;
        committed(&cascade, "system/revision:config: the config")?;

        // Delete tracking-config if was auto-versioned
        if was_auto_version {
            if let Some(prev) = prev_config.as_ref() {
                let tp = engine::tracking_config_path_for(&self.local_peer_id, &prev.prefix);
                let (_, cascade) = self
                    .location_index
                    .remove_async(&tp, emit_ctx.clone())
                    .await;
                committed(&cascade, "system/revision:config: the tracking-config")?;
                engine::remove_legacy_tracking_config_async(
                    self.location_index.as_ref(),
                    &self.local_peer_id,
                    &prev.prefix,
                    &emit_ctx,
                )
                .await?;
                tracking_path_out = Some(tp);
                tracking_action = Some("deleted".into());
            }
        }

        Ok(HandlerResult::ok(build_config_result(
            &config_path,
            None,
            Some(previous_hash),
            tracking_path_out.as_deref(),
            tracking_action.as_deref(),
        )?))
    }
}

// ---------------------------------------------------------------------------
// Merge-config (EXTENSION-REVISION §2.3 / §5.1)
// ---------------------------------------------------------------------------
//
// Merge-config entities are stored at `system/revision/config/merge/path/{name}`
// (per-path) or `system/revision/config/merge/type/{type_name}` (per-type).
// Spec §2.3: writes MUST reject `deletion_resolution: lww` and
// `deletion_resolution: keep-both` with `invalid_strategy` at config-write
// time. The validation cannot happen on read (the spec explicitly demands
// rejection at write); direct tree.put bypasses validation. This operation
// is the rejection point.

impl RevisionHandler {
    async fn handle_merge_config(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let params = decode_merge_config_params(&ctx.params.data)?;
        // ⛔ H-13 (go `-21-b` §1.3 item 8), as `config`.
        if let Some(refused) = refuse_no_principal(ctx, "merge-config") {
            return Ok(refused);
        }

        // Validate scope.
        let scope_segment = match params.scope.as_str() {
            "path" => "path",
            "type" => "type",
            other => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_scope",
                    &format!("scope must be \"path\" or \"type\", got {:?}", other),
                ));
            }
        };

        let target_path = format!(
            "/{}/system/revision/config/merge/{}/{}",
            self.local_peer_id, scope_segment, params.name
        );

        // CAS guard runs for both set and delete — §4.4.18 algorithm.
        if let Some(ref expected) = params.expected_hash {
            let current = self.location_index.lookup(&target_path).await?;
            if current.as_ref() != Some(expected) {
                return Ok(error_result(
                    STATUS_CONFLICT,
                    "stale_expected_hash",
                    CAS_CONFLICT_MESSAGE,
                ));
            }
        }

        match params.action.as_str() {
            "set" => {
                let config_data = params
                    .config_data
                    .as_ref()
                    .ok_or_else(|| HandlerError::InvalidParams("missing_config".into()))?;

                // EXTENSION-REVISION §2.3 strategy-rejection contract:
                // `deletion_resolution: lww` / `keep-both`, and the `handler`
                // sentinel without its companion path, MUST be rejected with
                // 400 `invalid_strategy` at config-write time.
                if let Some(reason) = validate_merge_config_for_write(config_data) {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_strategy",
                        &reason,
                    ));
                }

                // §4.4.18 V7 — the pattern grammar, path scope only. A
                // distinct code from `invalid_strategy` because §4.4.18 pins
                // one: `config/invalid-merge-pattern`.
                if scope_segment == "path" {
                    if let Some(reason) = validate_merge_pattern_for_write(config_data) {
                        return Ok(error_result(
                            STATUS_BAD_REQUEST,
                            "config/invalid-merge-pattern",
                            &reason,
                        ));
                    }
                }

                let config_entity =
                    Entity::new("system/revision/merge-config", config_data.clone())
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let config_hash = config_entity.content_hash;

                // §4.4.18 idempotency: re-issuing identical content
                // returns status "no_change"; no tree write, no new
                // content-store entry.
                let current_hash = self.location_index.lookup(&target_path).await?;
                if current_hash == Some(config_hash) {
                    return Ok(HandlerResult::ok(build_merge_config_result(
                        &target_path,
                        Some(config_hash),
                        "no_change",
                    )?));
                }

                self.content_store
                    .put(config_entity)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                self.bind(&target_path, config_hash).await?;
                Ok(HandlerResult::ok(build_merge_config_result(
                    &target_path,
                    Some(config_hash),
                    "set",
                )?))
            }
            "delete" => {
                let previous_hash = match self.location_index.lookup(&target_path).await? {
                    Some(h) => h,
                    None => {
                        return Ok(error_result(
                            STATUS_NOT_FOUND,
                            "config/not-found",
                            &format!("no merge-config at {}", target_path),
                        ));
                    }
                };
                let _ = previous_hash;
                self.unbind(&target_path).await?;
                Ok(HandlerResult::ok(build_merge_config_result(
                    &target_path,
                    None,
                    "deleted",
                )?))
            }
            other => Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_action",
                &format!("action must be \"set\" or \"delete\", got {:?}", other),
            )),
        }
    }
}

/// Build a `system/revision/merge-config-result` entity per §4.4.18:
/// fields `path`, `hash` (optional, absent on delete), `status`
/// ("set" | "deleted" | "no_change").
fn build_merge_config_result(
    path: &str,
    hash: Option<Hash>,
    status: &str,
) -> Result<Entity, HandlerError> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
        (entity_ecf::text("path"), entity_ecf::text(path)),
        (entity_ecf::text("status"), entity_ecf::text(status)),
    ];
    if let Some(h) = hash {
        fields.push((
            entity_ecf::text("hash"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    // ECF deterministic key ordering.
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/revision/merge-config-result", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

struct MergeConfigParams {
    scope: String,
    name: String,
    action: String,
    config_data: Option<Vec<u8>>,
    expected_hash: Option<Hash>,
}

fn decode_merge_config_params(data: &[u8]) -> Result<MergeConfigParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("merge-config/invalid-params: {}", e)))?;
    let map = val.as_map().ok_or_else(|| {
        HandlerError::InvalidParams("merge-config/invalid-params: expected map".into())
    })?;

    let mut scope = None;
    let mut name = None;
    let mut action = None;
    let mut config_data = None;
    let mut expected_hash = None;

    for (k, v) in map {
        match k.as_text() {
            Some("scope") => scope = v.as_text().map(|s| s.to_string()),
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("config") => {
                if !v.is_null() {
                    let mut buf = Vec::new();
                    ciborium::into_writer(v, &mut buf).map_err(|e| {
                        HandlerError::InvalidParams(format!("config encode: {}", e))
                    })?;
                    config_data = Some(buf);
                }
            }
            Some("expected_hash") => {
                if let Some(b) = v.as_bytes() {
                    expected_hash = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }
    Ok(MergeConfigParams {
        scope: scope
            .ok_or_else(|| HandlerError::InvalidParams("merge-config/missing-scope".into()))?,
        name: name
            .ok_or_else(|| HandlerError::InvalidParams("merge-config/missing-name".into()))?,
        action: action
            .ok_or_else(|| HandlerError::InvalidParams("merge-config/missing-action".into()))?,
        config_data,
        expected_hash,
    })
}

/// Validate a `system/revision/merge-config` entity's `data` for write.
/// Returns `Some(reason)` when the config MUST be rejected `400
/// invalid_strategy` at config-write time; `None` otherwise. Two rules,
/// both EXTENSION-REVISION §2.3:
///
/// 1. `deletion_resolution: lww` / `keep-both` — explicitly invalid values
///    (v3.1 Amendment 4).
/// 2. `strategy: "handler"` with no companion `handler` path (v3.9's
///    correction: the sentinel names the dispatch, the `handler` field
///    carries the target). Such a config can never dispatch, so accepting
///    it defers the misconfiguration to some later merge on an unrelated
///    path instead of reporting it at the write that caused it.
///
/// Non-sentinel `strategy` values are NOT rejected here: v3.10 rules `lww`
/// accepted-but-unresolvable (it MUST degrade to a conflict entity, §5.1),
/// and the write-time rejection contract is pinned to the two cases above.
fn validate_merge_config_for_write(data: &[u8]) -> Option<String> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;

    let mut strategy = None;
    let mut handler = None;
    for (k, v) in map {
        match k.as_text() {
            Some("deletion_resolution") => {
                if let Some(s) = v.as_text() {
                    if merge::DeletionResolution::is_rejected_at_config_write(s) {
                        return Some(format!(
                            "deletion_resolution: {:?} is not a valid value (see EXTENSION-REVISION \
                             §2.3); use one of preserve-on-conflict | deletion-wins | \
                             three-way-fallthrough | deterministic | <handler-path>",
                            s
                        ));
                    }
                }
            }
            Some("strategy") => strategy = v.as_text(),
            Some("handler") => handler = v.as_text(),
            _ => {}
        }
    }

    if strategy == Some(merge::STRATEGY_HANDLER_SENTINEL)
        && handler.is_none_or(|h| h.trim().is_empty())
    {
        return Some(
            "strategy: \"handler\" is the custom-dispatch sentinel and requires the companion \
             `handler` path (EXTENSION-REVISION §2.3, corrected v3.9); without it the config can \
             never dispatch"
                .to_string(),
        );
    }

    None
}

/// EXTENSION-REVISION §4.4.18 **V7** `[MUST, v3.12]` — a path-scoped
/// merge-config's `pattern` MUST be one of §2.4's four forms.
///
/// Returns the rejection reason, or `None` when the pattern is acceptable.
/// The caller answers `400 config/invalid-merge-pattern` and lands no
/// binding.
///
/// **Same grammar, same reason, and the same write-time site as §4.4.17 V6.**
/// `pattern` selects the merge strategy, the strategy decides the merged
/// bytes, and the merged bytes are the version `root` — so a pattern the peer
/// cannot evaluate under the four rules must not reach the tree. A matcher
/// that merely *omits* `**` and one that *rejects* it are indistinguishable
/// until a config carries one, and then the two peers disagree about which
/// strategy applies. Read-time handling can only collapse the stored value
/// silently.
///
/// **`scope: "type"` is exempt because it carries no `pattern` at all** — a
/// type-scoped config is keyed by the type name in its tree path. Validating
/// it here is what would break the canonical shape, which is the mistake
/// `find_merge_strategy` already made once in the other direction (requiring
/// `pattern` on the type-scoped read path, which skipped Step 1 entirely).
///
/// An **absent** `pattern` under `scope: "path"` is refused by the same
/// clause: §4.4.18's condition is *"is not one of §2.4's four forms"*, and a
/// path-scoped config with no pattern cannot match any path, so it is the
/// sentinel-without-its-companion-field shape one bullet up.
fn validate_merge_pattern_for_write(data: &[u8]) -> Option<String> {
    let pattern = ciborium::from_reader::<ciborium::Value, _>(data)
        .ok()
        .and_then(|v| {
            v.as_map().and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("pattern"))
                    .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
            })
        });

    match pattern {
        None => Some(
            "pattern: a path-scoped merge-config MUST carry a `pattern` — without one it \
             matches no path and can never select a strategy (EXTENSION-REVISION §4.4.18 V7)"
                .to_string(),
        ),
        Some(p) if !engine::valid_exclude_pattern(&p) => Some(format!(
            "pattern: {:?} carries more than one `*`, or a `*` that is neither the whole \
             pattern, the final character after `/`, nor the first character — the closed \
             four-form grammar (EXTENSION-REVISION §2.4, enforced at §4.4.18 V7)",
            p
        )),
        Some(_) => None,
    }
}

struct ConfigParams {
    /// A label (§4.4.17 H-2): it addresses nothing.
    name: String,
    action: String,
    /// The address (H-2): `system/tree/path`, required on `delete` (D1), and on
    /// `set`, if present, the same absolute path as `config.data.prefix` (V7).
    /// A present value of the wrong CBOR type is carried as `Some("")`, which
    /// D1 and V7 both refuse — never read as absent.
    prefix: Option<String>,
    config_data: Option<Vec<u8>>,
    expected_hash: Option<Hash>,
}

/// §4.4.17 D1 (and V1 as amended): a config prefix is a valid path — non-empty,
/// no `./`/`../`, no empty segment, no control character (§1.4). It is resolved
/// to absolute only after this holds. `"/"` is valid: it is the universal prefix.
fn valid_config_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && entity_entity::EntityUri::validate_path_input(prefix).is_ok()
        && entity_entity::path_rules_hold(prefix)
}

fn decode_config_params(data: &[u8]) -> Result<ConfigParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("config/invalid-params: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("config/invalid-params: expected map".into()))?;

    let mut name = None;
    let mut action = None;
    let mut prefix = None;
    let mut config_data = None;
    let mut expected_hash = None;

    for (k, v) in map {
        match k.as_text() {
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("prefix") => prefix = Some(v.as_text().unwrap_or("").to_string()),
            Some("config") => {
                if !v.is_null() {
                    let mut buf = Vec::new();
                    ciborium::into_writer(v, &mut buf).map_err(|e| {
                        HandlerError::InvalidParams(format!("config encode: {}", e))
                    })?;
                    config_data = Some(buf);
                }
            }
            Some("expected_hash") => {
                if !v.is_null() {
                    if let Some(bytes) = v.as_bytes() {
                        expected_hash = Some(Hash::from_bytes(bytes).map_err(|e| {
                            HandlerError::InvalidParams(format!("expected_hash: {}", e))
                        })?);
                    }
                }
            }
            _ => {}
        }
    }

    let name = name.ok_or_else(|| HandlerError::InvalidParams("config/missing-name".into()))?;
    if name.is_empty() {
        return Err(HandlerError::InvalidParams(
            "config/missing-name: name must not be empty".into(),
        ));
    }
    let action = action
        .ok_or_else(|| HandlerError::InvalidParams("config/invalid-action: missing".into()))?;

    Ok(ConfigParams {
        name,
        action,
        prefix,
        config_data,
        expected_hash,
    })
}

fn build_handler_emit_ctx(ctx: &HandlerContext, local_peer_id: &str) -> ExecutionContext {
    let bare_pattern = entity_entity::EntityUri::strip_peer_prefix(&ctx.pattern);
    ExecutionContext {
        chain_id: ctx.bounds.as_ref().and_then(|b| b.chain_id.clone()),
        parent_chain_id: ctx.bounds.as_ref().and_then(|b| b.parent_chain_id.clone()),
        author: ctx.author,
        caller_capability: ctx.capability_hash,
        request_id: Some(ctx.request_id.clone()),
        capability: ctx.capability_hash,
        handler_grant: ctx.handler_grant_hash,
        handler_pattern: Some(bare_pattern.to_string()),
        operation: Some(ctx.operation.clone()),
        cascade_depth: 0,
        clock: None,
        writer: Some(writer_of(ctx, local_peer_id)),
    }
}

/// ⛔ **A revision write is the CALLER's write** (REVISION §9.5 checks a
/// merge, a checkout, a revert as the caller's own `put`), so it names the
/// caller as its writer — the principal a LOCAL-FILES reverse write admits
/// the bytes for (binding-admission Amendment 4 §16.1). These wrote with
/// `writer: None`, and a pulled file record never reached a mounted disk
/// (arch `-28-a` A-28a-5).
fn writer_of(ctx: &HandlerContext, local_peer_id: &str) -> entity_store::WriterAuthority {
    entity_store::WriterAuthority::new(entity_handler::WriterSnapshot::of(ctx, local_peer_id))
}

/// The context of a working-tree write a revision operation makes for its
/// caller: unattributed as before, but naming the caller as the writer.
fn working_tree_ctx(ctx: &HandlerContext, local_peer_id: &str) -> ExecutionContext {
    ExecutionContext {
        writer: Some(writer_of(ctx, local_peer_id)),
        ..ExecutionContext::default()
    }
}

fn build_config_result(
    config_path: &str,
    config_hash: Option<Hash>,
    previous_hash: Option<Hash>,
    tracking_path: Option<&str>,
    tracking_action: Option<&str>,
) -> Result<Entity, HandlerError> {
    use entity_ecf::{text, Value};
    let mut fields = vec![(text("config_path"), text(config_path))];
    if let Some(h) = config_hash {
        fields.push((text("config_hash"), Value::Bytes(h.to_bytes().to_vec())));
    }
    if let Some(h) = previous_hash {
        fields.push((text("previous_hash"), Value::Bytes(h.to_bytes().to_vec())));
    }
    if let Some(tp) = tracking_path {
        fields.push((text("tracking_config_path"), text(tp)));
    }
    if let Some(ta) = tracking_action {
        fields.push((text("tracking_config_action"), text(ta)));
    }
    let data = entity_ecf::to_ecf(&Value::Map(fields));
    Entity::new("system/revision/config-result", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

// ---------------------------------------------------------------------------
// Log (§4.3.2)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_log(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, limit, start_at) = decode_log_params(&ctx.params.data)?;
        let start_at = start_at.filter(|h| !h.is_zero());
        let effective_limit = limit.unwrap_or(50);
        // ⛔ -L Amendment 5 item 2: `log` reads the history from its head.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "log") {
            return Ok(refused);
        }
        // A-67 §3/§14.1: a `start_at` not admitted — not in this prefix's
        // history, or not held — is `404 version_not_found`, one answer for
        // both (it was `200` with no versions).
        if let Some(v) = start_at {
            if self.admit_version(ctx, &prefix, v, None).await?.is_none() {
                return Ok(version_not_found("start_at version"));
            }
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                // No versions yet
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("has_more"), entity_ecf::bool_val(false)),
                    (entity_ecf::text("prefix"), entity_ecf::text(&prefix)),
                    (
                        entity_ecf::text("versions"),
                        entity_ecf::Value::Array(vec![]),
                    ),
                ]));
                let result = Entity::new("system/revision/log-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let envelope = build_envelope_result(result, std::collections::HashMap::new());
                return Ok(HandlerResult::ok(envelope));
            }
        };

        // §4.4.2: `start_at` is an INCLUSIVE anchor — the walk begins AT it and
        // proceeds toward older ancestors, so over v1→v2→v3 a log anchored at
        // v2 returns [v2, v1]. Absent ⇒ begin at HEAD. It is the walk ROOT, not
        // a stop point: passing it as `stop_at` (what the old `since` did) is
        // the exclusive-watermark reading that belongs to `fetch`.
        let walk_root = start_at.unwrap_or(head_hash);
        let history = walk_history(
            self.content_store.as_ref(),
            walk_root,
            effective_limit + 1,
            None,
        )
        .await?;

        let has_more = history.len() > effective_limit;

        // Collect version hashes and include version entities in response
        let mut included = std::collections::HashMap::new();
        let mut version_hash_values = Vec::new();
        for h in history.iter().take(effective_limit) {
            version_hash_values.push(entity_ecf::Value::Bytes(h.to_bytes().to_vec()));
            if let Some(entity) = self.content_store.load(h).await? {
                included.insert(*h, entity);
            }
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("has_more"), entity_ecf::bool_val(has_more)),
            (entity_ecf::text("prefix"), entity_ecf::text(&prefix)),
            (
                entity_ecf::text("versions"),
                entity_ecf::Value::Array(version_hash_values),
            ),
        ]));
        let result = Entity::new("system/revision/log-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }
}

// ---------------------------------------------------------------------------
// Status (§4.3.3)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_status(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let prefix = decode_prefix_only(&ctx.params.data)?;
        // ⛔ A-67 §15.3: `status` discloses the history's references (`head`,
        // `remotes`), so it takes the history gate, before anything is read.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "status") {
            return Ok(refused);
        }
        // ⛔ A-67 §15.3 (-L Amendment 3 item 6): and it answers per path. A
        // path the principal may not `get` is counted neither as a conflict
        // nor as pending.
        let paths = self.path_reader(ctx, &prefix);
        let readable = |b: BTreeMap<String, Hash>| -> BTreeMap<String, Hash> {
            b.into_iter().filter(|(k, _)| paths.may_read(k)).collect()
        };

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = self.location_index.lookup(&head_path).await?;

        // Count conflicts at readable paths (`conflicts/{path}`, `path`
        // relative to the prefix, as `store_conflict_async` writes it).
        let conflict_prefix = rev_conflicts_prefix(&self.local_peer_id, &ph);
        let conflict_count = entity_store::scan_all(self.location_index.as_ref(), &conflict_prefix)
            .await?
            .iter()
            .filter(|e| paths.may_read(e.path.strip_prefix(&conflict_prefix).unwrap_or("")))
            .count();

        // Read remote heads
        let remotes_prefix = rev_remotes_prefix(&self.local_peer_id, &ph);
        let remote_entries =
            entity_store::scan_all(self.location_index.as_ref(), &remotes_prefix).await?;
        let mut remote_pairs = Vec::new();
        for entry in &remote_entries {
            // Path format: /{pid}/system/revision/{ph}/remotes/{peer_id}
            let rest = entry.path.strip_prefix(&remotes_prefix).unwrap_or("");
            if !rest.is_empty() {
                remote_pairs.push((
                    entity_ecf::text(rest),
                    entity_ecf::Value::Bytes(entry.hash.to_bytes().to_vec()),
                ));
            }
        }

        let mut fields = vec![(
            entity_ecf::text("conflicts"),
            entity_ecf::integer(conflict_count as i64),
        )];

        if let Some(h) = head_hash {
            fields.push((
                entity_ecf::text("head"),
                entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
            ));
        }

        // W1: pending = number of path changes since last version
        let pending_count = match head_hash {
            Some(h) => {
                let current = readable(self.compute_snapshot_bindings(&prefix).await?);
                match self.get_version_bindings(h).await.map(readable) {
                    Ok(head_bindings) => {
                        let mut diff = 0usize;
                        for (p, hash) in &current {
                            if head_bindings.get(p) != Some(hash) {
                                diff += 1;
                            }
                        }
                        for p in head_bindings.keys() {
                            if !current.contains_key(p) {
                                diff += 1;
                            }
                        }
                        diff
                    }
                    // ⛔ A head this peer cannot READ is not an absent one (K-41).
                    Err(RevError::Store(e)) => return Err(e.into()),
                    Err(e @ RevError::Refused(_)) => return Err(e),
                    Err(RevError::Handler(_)) => 0,
                }
            }
            None => readable(self.compute_snapshot_bindings(&prefix).await?).len(),
        };
        fields.push((
            entity_ecf::text("pending"),
            entity_ecf::integer(pending_count as i64),
        ));

        fields.push((entity_ecf::text("prefix"), entity_ecf::text(&prefix)));

        if !remote_pairs.is_empty() {
            fields.push((
                entity_ecf::text("remotes"),
                entity_ecf::Value::Map(remote_pairs),
            ));
        }

        // Sort by key for ECF
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/status", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Find ancestor (§4.3.9)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_find_ancestor(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, version_a, version_b) = decode_ancestor_params(&ctx.params.data)?;
        // ⛔ A-67 §15.3: `find-ancestor` walks from the history's references,
        // so it takes the history gate on the capability alone, before either
        // version is admitted (it answered admission's `404`).
        if let Some(refused) = self.history_refusal(ctx, &prefix, "find-ancestor") {
            return Ok(refused);
        }
        // A-67 §3 (G-20a-3, kept by §13.1): `prefix` names the anchor and is
        // required. Each version is admitted in that prefix's history, or the
        // answer is `404 version_not_found` — never *no ancestor* (§14.1:
        // `null` is for two ADMITTED versions only; it was `200` null).
        for v in [version_a, version_b] {
            if self.admit_version(ctx, &prefix, v, None).await?.is_none() {
                return Ok(version_not_found("version"));
            }
        }

        let ancestor =
            find_common_ancestor(self.content_store.as_ref(), version_a, version_b).await?;

        let mut fields = Vec::new();
        if let Some(a) = ancestor {
            fields.push((
                entity_ecf::text("ancestor"),
                entity_ecf::Value::Bytes(a.to_bytes().to_vec()),
            ));
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/ancestor-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Branch (§4.3.10)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_branch(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, action, name, from) = decode_branch_params(&ctx.params.data)?;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        if matches!(action.as_str(), "create" | "delete") {
            if let Some(refused) = refuse_no_principal(ctx, "branch") {
                return Ok(refused);
            }
        }

        match action.as_str() {
            "create" => {
                let branch_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for create".into())
                })?;

                // Default to current head
                let version_hash = if let Some(from_hash) = from {
                    // ⛔ A-67 §2 (branch create, `from`): the pointer write is
                    // the handler's, the hash it writes is the CALLER'S and is
                    // judged as the caller's (-L: *"a hash a principal placed
                    // is never made the peer's own act"*). Not admitted — not
                    // in this history, or not held — is `404
                    // version_not_found`, and no pointer is written. It was
                    // bound unchecked, held or not.
                    if self
                        .admit_version(ctx, &prefix, from_hash, None)
                        .await?
                        .is_none()
                    {
                        return Ok(version_not_found("source version"));
                    }
                    from_hash
                } else {
                    let head_path = rev_head_path(&self.local_peer_id, &ph);
                    self.location_index
                        .lookup(&head_path)
                        .await?
                        .ok_or_else(|| {
                            HandlerError::InvalidParams("no head: cannot create branch".into())
                        })?
                };

                let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);

                // Reject duplicate branch names
                if self.location_index.lookup(&branch_path).await?.is_some() {
                    return Ok(error_result(
                        STATUS_CONFLICT,
                        // **`branch_exists` — allocated, and this is where it
                        // lands** (V-1, arch's
                        // `PROPOSAL-A-STALE-SIGNED-STATEMENT-FAILS-AUTHENTICATION-AND-A-CREATE-NEVER-DESTROYS`
                        // §V-1, `EXTENSION-REVISION` §11.2). The open item this
                        // comment used to record is closed: we emitted the
                        // `409` default because no spec allocated a branch code
                        // and `tag_exists` is the sibling; arch allocated one,
                        // so the *defined more-specific* code now exists and
                        // §3.3 prefers it over the default.
                        "branch_exists",
                        &format!("branch '{}' already exists", branch_name),
                    ));
                }

                self.bind(&branch_path, version_hash).await?;

                // G-22a-2: `create` is not read-gated — and so it discloses no
                // version hash to a caller the history gate would refuse
                // (A-67 §15.3). With no `from` the pointer is the HEAD, which
                // such a caller could not otherwise learn; `version` is
                // optional in `branch-result` and is omitted for it.
                let mut fields = vec![
                    (entity_ecf::text("branch"), entity_ecf::text(&branch_name)),
                    (entity_ecf::text("status"), entity_ecf::text("created")),
                ];
                if self.history_readable(ctx, &prefix) {
                    fields.push((
                        entity_ecf::text("version"),
                        entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
                    ));
                }
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
                let result = Entity::new("system/revision/branch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "list" => {
                // ⛔ A-67 §15.3 (go G-22a-2): `list` discloses the history's
                // version hashes, so it takes the history gate.
                if let Some(refused) = self.history_refusal(ctx, &prefix, "branch list") {
                    return Ok(refused);
                }
                let branch_pfx = rev_branches_prefix(&self.local_peer_id, &ph);
                let entries =
                    entity_store::scan_all(self.location_index.as_ref(), &branch_pfx).await?;

                let branches: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        let name = e.path.strip_prefix(&branch_pfx).unwrap_or(&e.path);
                        (
                            entity_ecf::text(name),
                            entity_ecf::Value::Bytes(e.hash.to_bytes().to_vec()),
                        )
                    })
                    .collect();

                let active_name = self.read_active_branch(&ph).await?;

                let mut fields = vec![];
                if let Some(ref name) = active_name {
                    fields.push((entity_ecf::text("active"), entity_ecf::text(name)));
                }
                fields.push((
                    entity_ecf::text("branches"),
                    entity_ecf::Value::Map(branches),
                ));

                fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
                let result = Entity::new("system/revision/branch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "delete" => {
                let branch_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for delete".into())
                })?;

                // Cannot delete active branch
                let active = self.read_active_branch(&ph).await?;
                if active.as_deref() == Some(branch_name.as_str()) {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "active_branch",
                        "cannot delete the active branch",
                    ));
                }

                let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
                if self.location_index.lookup(&branch_path).await?.is_none() {
                    return Ok(error_result(
                        STATUS_NOT_FOUND,
                        "branch_not_found",
                        &format!("branch '{}' not found", branch_name),
                    ));
                }

                self.unbind(&branch_path).await?;

                let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "branch" => entity_ecf::text(&branch_name),
                    "status" => entity_ecf::text("deleted")
                });
                let result = Entity::new("system/revision/branch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            _ => Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_action",
                &format!("unknown branch action: {}", action),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Tag (§4.3.12)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_tag(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, action, name, version) = decode_tag_params(&ctx.params.data)?;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        if matches!(action.as_str(), "create" | "delete") {
            if let Some(refused) = refuse_no_principal(ctx, "tag") {
                return Ok(refused);
            }
        }

        match action.as_str() {
            "create" => {
                let tag_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for create".into())
                })?;

                let version_hash = if let Some(vh) = version {
                    // ⛔ A-67 §2 (tag create, `version`): as branch's `from`.
                    if self.admit_version(ctx, &prefix, vh, None).await?.is_none() {
                        return Ok(version_not_found("version"));
                    }
                    vh
                } else {
                    let head_path = rev_head_path(&self.local_peer_id, &ph);
                    self.location_index
                        .lookup(&head_path)
                        .await?
                        .ok_or_else(|| {
                            HandlerError::InvalidParams("no head: nothing to tag".into())
                        })?
                };

                let tag_path = rev_tag_path(&self.local_peer_id, &ph, &tag_name);
                if self.location_index.lookup(&tag_path).await?.is_some() {
                    return Ok(error_result(
                        STATUS_CONFLICT,
                        "tag_exists",
                        &format!("tag '{}' already exists (tags are immutable)", tag_name),
                    ));
                }

                self.bind(&tag_path, version_hash).await?;

                // G-22a-2, as `branch create`: no version hash for a caller the
                // history gate would refuse.
                let mut fields = vec![
                    (entity_ecf::text("status"), entity_ecf::text("created")),
                    (entity_ecf::text("tag"), entity_ecf::text(&tag_name)),
                ];
                if self.history_readable(ctx, &prefix) {
                    fields.push((
                        entity_ecf::text("version"),
                        entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
                    ));
                }
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
                let result = Entity::new("system/revision/tag-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "list" => {
                // ⛔ A-67 §15.3 (go G-22a-2): as `branch list`.
                if let Some(refused) = self.history_refusal(ctx, &prefix, "tag list") {
                    return Ok(refused);
                }
                let tag_pfx = rev_tags_prefix(&self.local_peer_id, &ph);
                let entries =
                    entity_store::scan_all(self.location_index.as_ref(), &tag_pfx).await?;

                let tags: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        let name = e.path.strip_prefix(&tag_pfx).unwrap_or(&e.path);
                        (
                            entity_ecf::text(name),
                            entity_ecf::Value::Bytes(e.hash.to_bytes().to_vec()),
                        )
                    })
                    .collect();

                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("tags"),
                    entity_ecf::Value::Map(tags),
                )]));
                let result = Entity::new("system/revision/tag-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "delete" => {
                let tag_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for delete".into())
                })?;

                let tag_path = rev_tag_path(&self.local_peer_id, &ph, &tag_name);
                if self.location_index.lookup(&tag_path).await?.is_none() {
                    return Ok(error_result(
                        STATUS_NOT_FOUND,
                        "tag_not_found",
                        &format!("tag '{}' not found", tag_name),
                    ));
                }

                self.unbind(&tag_path).await?;

                let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "status" => entity_ecf::text("deleted"),
                    "tag" => entity_ecf::text(&tag_name)
                });
                let result = Entity::new("system/revision/tag-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            _ => Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_action",
                &format!("unknown tag action: {}", action),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Checkout (§4.3.11)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_checkout(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, branch, version_hash) = decode_checkout_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "checkout") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // Resolve target version
        let (target_version, target_branch) = if let Some(ref branch_name) = branch {
            let branch_path = rev_branch_path(&self.local_peer_id, &ph, branch_name);
            // A name keeps its own not-held code (A-67 §14.1: *"names keep
            // `branch_not_found`"*); it was `400 invalid_params`.
            let Some(vh) = self.location_index.lookup(&branch_path).await? else {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "branch_not_found",
                    &format!("branch '{}' not found", branch_name),
                ));
            };
            (vh, Some(branch_name.clone()))
        } else if let Some(vh) = version_hash {
            // ⛔ A-67 §1 (checkout by version): admitted in this prefix's
            // history, which the caller may read, or answered as a version
            // not held — `404 version_not_found`, before anything is read or
            // written (it was the version's trie, bound by `put` checks alone).
            if self.admit_version(ctx, &prefix, vh, None).await?.is_none() {
                return Ok(version_not_found("version"));
            }
            (vh, None) // detached HEAD
        } else {
            return Err(
                HandlerError::InvalidParams("must specify branch or version".into()).into(),
            );
        };

        // checkout_under_auto_version policy (PROPOSAL-REVISION-AUTO-VERSION-FIX
        // §6A.4). If auto-version is ON for this prefix, checkout is a state-
        // restoration operation that generates intermediate versions. The policy
        // field lets operators choose allow/warn/deny.
        let (auto_version_on, policy) = self.auto_version_policy_for(&prefix).await?;
        if auto_version_on && policy == "deny" {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "checkout_denied_under_auto_version",
                "checkout is denied while auto_version is enabled for this prefix \
                 (checkout_under_auto_version=\"deny\"); use revision/diff, \
                 revision/log, or revision/fetch for read-only inspection",
            ));
        }

        // Get target bindings via trie
        let target_snap_bindings = self.get_version_bindings(target_version).await?;

        // S1: check for uncommitted changes (advisory warning per §4.4.12)
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let live_tree_bindings = self.compute_snapshot_bindings(&prefix).await?;
        // EXTENSION-REVISION v3.2 §4.4.12 (A.3) version-transcription
        // invariant: checkout's diff baseline MUST be the committed local
        // head trie, NOT the live tree. Live-tree paths not in either
        // version (in-flight writes pending AV capture, untracked paths,
        // prior app state) MUST be preserved. Empty-trie fallback when
        // there is no committed head yet (first-ever sync).
        //
        // ⛔ A head this peer cannot READ is `Err`, never the empty trie: read
        // as empty, every live path counted as uncommitted (K-41).
        let committed_head_bindings = match self.location_index.lookup(&head_path).await? {
            Some(h) => match self.get_version_bindings(h).await {
                Ok(b) => b,
                Err(RevError::Store(e)) => return Err(e.into()),
                Err(e @ RevError::Refused(_)) => return Err(e),
                Err(RevError::Handler(_)) => BTreeMap::new(),
            },
            None => BTreeMap::new(),
        };
        let has_uncommitted = committed_head_bindings != live_tree_bindings;

        // ⛔ §9.5 *"no partial writes"* and H-13 *"refuses … before its first
        // write"*: every path is checked BEFORE the head moves. The check
        // inside `apply_snapshot_diff` ran after the head write below, so a
        // denied checkout answered `403` with the head already at the target.
        if let Err(refusal) = self
            .authorize_snapshot_diff(
                ctx,
                &prefix,
                &committed_head_bindings,
                &target_snap_bindings,
            )
            .await
        {
            return refusal.into_answer("checkout");
        }

        // Advance head and active-branch BEFORE applying bindings (§6A rule).
        // Under auto-version ON, intermediate writes created while applying
        // the target snapshot descend from target_version rather than orphaning.
        self.bind(&head_path, target_version).await?;
        if let Some(ref name) = target_branch {
            self.set_active_branch(&ph, name).await?;
        } else {
            // Detached HEAD — clear active branch.
            let ab_path = rev_active_branch_path(&self.local_peer_id, &ph);
            self.unbind(&ab_path).await?;
        }

        // Apply target snapshot to tree using committed-head trie as
        // baseline (§4.4.12 v3.2). Removable set is exactly paths in
        // committed-head-trie ∧ absent-from-target — live-tree-only
        // paths are preserved.
        let cascade_warnings = match self
            .apply_snapshot_diff(
                ctx,
                &prefix,
                &committed_head_bindings,
                &target_snap_bindings,
            )
            .await
        {
            Ok(w) => w,
            Err(refusal) => return refusal.into_answer("checkout"),
        };

        // Post-op head. Under auto-version OFF it equals target_version; under
        // auto-version ON it is the final intermediate V_N whose root matches
        // target_version.root (§6A.4 "Result structure").
        let final_head = self
            .location_index
            .lookup(&head_path)
            .await?
            .unwrap_or(target_version);

        let mut fields = vec![
            (
                entity_ecf::text("head"),
                entity_ecf::Value::Bytes(final_head.to_bytes().to_vec()),
            ),
            (entity_ecf::text("status"), entity_ecf::text("checked_out")),
            (
                entity_ecf::text("target_version"),
                entity_ecf::Value::Bytes(target_version.to_bytes().to_vec()),
            ),
            // Kept for backward compatibility with callers that look at `version`.
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(target_version.to_bytes().to_vec()),
            ),
        ];
        if auto_version_on && policy == "warn" && final_head != target_version {
            fields.push((
                entity_ecf::text("note"),
                entity_ecf::text(
                    "auto_version produced intermediate versions; head differs from target_version",
                ),
            ));
        }
        if let Some(ref name) = target_branch {
            fields.push((entity_ecf::text("branch"), entity_ecf::text(name)));
        }
        if let Some(warnings_val) = encode_cascade_warnings(&cascade_warnings) {
            fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
        }
        if has_uncommitted {
            fields.push((
                entity_ecf::text("uncommitted_changes"),
                entity_ecf::bool_val(true),
            ));
            fields.push((
                entity_ecf::text("warning"),
                entity_ecf::text(
                    "tree has uncommitted changes that will be overwritten by checkout",
                ),
            ));
        }
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/checkout-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Merge (§4.3.4)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// The wire's `merge`: it supplies nothing (A-67 §14.1 — REVISION `merge`
    /// declares no `source_envelope`, and the request's `included` is not a
    /// source), so its version is admitted from the history alone.
    async fn handle_merge(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        self.merge_supplied(ctx, None).await
    }

    /// `merge` with what this operation SUPPLIED (A-67 §1: *"or it was supplied
    /// in this operation (received by `pull` / `push`)"*): `pull` passes what it
    /// received from the remote, so the version it just fetched is admitted.
    async fn merge_supplied(
        &self,
        ctx: &HandlerContext,
        supplied: Option<&Supplied>,
    ) -> Result<HandlerResult, RevError> {
        let mp = decode_merge_params(&ctx.params.data)?;
        // H-7 (§3c.3 item 4): the per-call rule is validated when it is
        // written, which is now — before the head is read or anything merged.
        let rule = match per_call_rule_or_refusal(
            mp.strategy.as_deref(),
            mp.deletion_resolution.as_deref(),
        ) {
            Ok(rule) => rule,
            Err(refusal) => return Ok(*refusal),
        };
        let prefix = mp.prefix;
        let remote_version = mp.remote_version;
        let dry_run = mp.dry_run;
        if let Some(refused) = refuse_no_principal(ctx, "merge") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // Get local head. `no_head` names no hash the caller chose, so it
        // keeps its place ahead of the admission (the SDK's row pins it).
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let local_head = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "no_head",
                    "no versions exist for this prefix",
                ));
            }
        };

        // ⛔ A-67 §1 (merge, `remote_version`): supplied in this operation, or
        // in this prefix's history, which the caller may read. Otherwise `404
        // version_not_found`, exactly as a version not held — a fast-forward
        // is a merge and is admitted the same way. It was fetched by hash and
        // its trie bound, checked only by `put` on the paths.
        let Some(remote_entry) = self
            .admit_version(ctx, &prefix, remote_version, supplied)
            .await?
        else {
            return Ok(version_not_found("remote version"));
        };
        // ⛔ A version admitted only because it was SUPPLIED admits no trie by
        // itself (-L Amendment 3 items 2 and 5): every node and leaf of its
        // trie was supplied too, or is readable here. One held here for
        // someone else and not supplied answers as a version not held.
        if let Some(sup) = supplied {
            let readable_here = self.history_readable(ctx, &prefix)
                && self.in_history(&prefix, remote_version).await?;
            if sup.contains_key(&remote_version) && !readable_here {
                let local = self.locally_readable(ctx, &prefix).await?;
                if !self.trie_admitted(remote_entry.root, sup, &local).await? {
                    return Ok(version_not_found("remote version"));
                }
            }
        }

        // W6/W7: load config for oscillation_depth and merge_order fallback
        let prefix_config = self.load_prefix_config(&ph).await?;
        let merge_order = mp
            .merge_order
            .as_deref()
            .or_else(|| prefix_config.as_ref().map(|c| c.merge_order.as_str()))
            .unwrap_or(engine::DEFAULT_MERGE_ORDER);

        // Check relationship
        let rel =
            check_relationship(self.content_store.as_ref(), local_head, remote_version).await?;

        match rel {
            Relationship::InSync => {
                return Ok(merge_status_result("already_in_sync", None, &[], 0, 0, &[]));
            }
            Relationship::Ahead => {
                return Ok(merge_status_result("already_ahead", None, &[], 0, 0, &[]));
            }
            Relationship::Behind => {
                if dry_run {
                    return Ok(merge_status_result(
                        "would_merge",
                        Some(remote_version),
                        &[],
                        0,
                        0,
                        &[],
                    ));
                }
                // EXTENSION-REVISION v3.2 §4.4.4 (A.3) version-transcription
                // invariant: fast-forward MUST NOT diff against the live
                // tree. The baseline is the committed local-head trie, so
                // live-tree paths not in either version (in-flight writes
                // pending AV capture, untracked paths, prior app state) are
                // preserved. Captured BEFORE the head advance below.
                let local_head_bindings = self.get_version_bindings(local_head).await?;
                let remote_bindings = self.get_version_bindings(remote_version).await?;
                // §9.5 before the head moves: a denial below the head write
                // would leave head at a version whose bindings never landed.
                if let Err(refusal) = self
                    .authorize_snapshot_diff(ctx, &prefix, &local_head_bindings, &remote_bindings)
                    .await
                {
                    return refusal.into_answer("fast-forward");
                }
                // Fast-forward: just move head to remote
                self.bind(&head_path, remote_version).await?;
                // Also advance active branch pointer
                if let Some(branch_name) = self.read_active_branch(&ph).await? {
                    let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
                    self.bind(&branch_path, remote_version).await?;
                }
                // Apply remote bindings to tree
                let ff_warnings = match self
                    .apply_snapshot_diff(ctx, &prefix, &local_head_bindings, &remote_bindings)
                    .await
                {
                    Ok(w) => w,
                    Err(refusal) => return refusal.into_answer("fast-forward"),
                };

                return Ok(merge_status_result(
                    "fast_forward",
                    Some(remote_version),
                    &[],
                    0,
                    0,
                    &ff_warnings,
                ));
            }
            Relationship::Diverged => {
                // Full three-way merge below
            }
        }

        // Content-identity check: if local and remote have the same root trie, they're converged
        let local_entry = self
            .content_store
            .load(&local_head)
            .await?
            .and_then(|e| decode_revision_entry(&e));
        let remote_entry = self
            .content_store
            .load(&remote_version)
            .await?
            .and_then(|e| decode_revision_entry(&e));

        if let (Some(ref le), Some(ref re)) = (&local_entry, &remote_entry) {
            if le.root == re.root {
                // ⛔ **§4.4.4's tie-break: the head moves to `max(local, remote)`**
                // (browser-rust `-27-d`, K-70). Answered without it, two
                // members holding different versions of one root each kept
                // their own head, and every later pull answered this status
                // again — three members, three heads, for good. One root means
                // one set of bindings, so only the head (and the active branch,
                // as a fast-forward moves it) is written.
                let winner = std::cmp::max(local_head, remote_version);
                if !dry_run && winner != local_head {
                    self.bind(&head_path, winner).await?;
                    if let Some(branch_name) = self.read_active_branch(&ph).await? {
                        let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
                        self.bind(&branch_path, winner).await?;
                    }
                }
                return Ok(merge_status_result(
                    "converged_identical",
                    None,
                    &[],
                    0,
                    0,
                    &[],
                ));
            }
        }

        // Find common ancestor
        let ancestor_hash =
            find_common_ancestor(self.content_store.as_ref(), local_head, remote_version).await?;

        // Get bindings via trie
        let local_bindings = self.get_version_bindings(local_head).await?;
        let remote_bindings = self.get_version_bindings(remote_version).await?;
        let ancestor_bindings = match ancestor_hash {
            Some(ah) => Some(self.get_version_bindings(ah).await?),
            None => None,
        };

        // Apply merge ordering (deterministic mode normalizes sides by hash)
        let (norm_local, norm_remote, norm_local_ver, norm_remote_ver) =
            merge::normalize_merge_sides(
                &local_bindings,
                &remote_bindings,
                local_head,
                remote_version,
                merge_order,
            );

        // Perform merge — under the per-call rule (H-7), which outranks every
        // step of §5.1 for this merge and is never written.
        let mut merge_result = merge::merge_snapshots_with_rule(
            ancestor_bindings.as_ref(),
            norm_local,
            norm_remote,
            &prefix,
            &rule,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            norm_local_ver,
            norm_remote_ver,
            &self.local_peer_id,
        )
        .await?;
        // §5.3: delegate the paths whose strategy names a merge handler.
        self.delegate_to_merge_handlers(ctx, &mut merge_result)
            .await;

        // R4: fold additional_bindings (e.g. KeepBoth) into merged bindings
        for (path, hash) in merge_result.additional_bindings.drain(..) {
            merge_result.merged_bindings.insert(path, hash);
        }

        if dry_run {
            let dry_status = if merge_result.conflicts.is_empty() {
                "would_merge"
            } else {
                "would_conflict"
            };
            let conflict_paths: Vec<String> = merge_result
                .conflicts
                .iter()
                .map(|c| c.path.clone())
                .collect();
            return Ok(merge_status_result(
                dry_status,
                None,
                &conflict_paths,
                merge_result.merged_bindings.len(),
                merge_result.deletions.len(),
                &[],
            ));
        }

        // ⛔ §9.5 *"no partial writes"* / H-13 *"before its first write"*:
        // every path the apply will write is checked BEFORE the version and
        // the head land. The check inside `apply_snapshot_diff` ran after the
        // head write, so a denied merge answered `403` with the head moved.
        {
            let current = self.compute_snapshot_bindings(&prefix).await?;
            if let Err(refusal) = self
                .authorize_snapshot_diff(ctx, &prefix, &current, &merge_result.merged_bindings)
                .await
            {
                return refusal.into_answer("merge");
            }
        }

        // Build trie from merged bindings before applying — the merge version
        // is created and head advanced BEFORE bindings land, so auto-version
        // intermediates produced during binding application descend from the
        // merge version rather than orphaning (PROPOSAL-REVISION-AUTO-VERSION-FIX
        // §6A.1).
        let merged_root =
            trie::build_trie(self.content_store.as_ref(), &merge_result.merged_bindings)
                .map_err(HandlerError::Internal)?;

        // The merge version's identity — root plus sorted parents. Built here
        // rather than after the oscillation check because §4.4.4 invariant (3)
        // compares the *full* identity against recent ancestors.
        let mut parents = vec![local_head, remote_version];
        trie::sorted_parents(&mut parents);

        // Oscillation detection
        // W6: oscillation_depth from config, clamped to min 2
        let osc_depth = prefix_config
            .as_ref()
            .and_then(|c| c.oscillation_depth)
            .map(|d| std::cmp::max(2, d as usize))
            .unwrap_or(8);
        if detect_oscillation(
            self.content_store.as_ref(),
            merged_root,
            &parents,
            local_head,
            osc_depth,
        )
        .await?
        {
            return Ok(merge_status_result(
                "oscillation_detected",
                None,
                &[],
                0,
                0,
                &[],
            ));
        }

        // Create merge version using RevisionEntryData
        let entry_data = RevisionEntryData {
            root: merged_root,
            parents,
        };
        let version_entity = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;
        let version_hash = self
            .content_store
            .put(version_entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // Advance head and active-branch BEFORE applying bindings (§6A
        // structural rule). The active-branch advance here also fixes a
        // pre-existing bug where merge left branches/{name} lagging head
        // (cherry-pick and revert already advanced it; merge did not).
        self.bind(&head_path, version_hash).await?;
        if let Some(branch_name) = self.read_active_branch(&ph).await? {
            let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
            self.bind(&branch_path, version_hash).await?;
        }

        // Apply merged state to tree
        let current_bindings = self.compute_snapshot_bindings(&prefix).await?;
        let mut cascade_warnings = match self
            .apply_snapshot_diff(
                ctx,
                &prefix,
                &current_bindings,
                &merge_result.merged_bindings,
            )
            .await
        {
            Ok(w) => w,
            Err(refusal) => return refusal.into_answer("merge"),
        };

        // Apply deletions (peer-qualified tree paths)
        let del_ctx = ExecutionContext::default();
        for path in &merge_result.deletions {
            let full_path = format!("{}{}", self.qualify_tree_prefix(&prefix), path);
            // ⚠ **A revision operation's SECOND write path, which
            // `apply_snapshot_diff`'s exclusion does not reach.** Each of these
            // operations applies its diff and then unbinds its deletion set
            // separately; routing only the first through S-7 rev 6 (#10) would
            // leave an unbind of a marker, a withdrawal or a signature slot
            // live. *"A routed pointer is a starting point, not the boundary"* —
            // the boundary is **every write the operation makes**, and there
            // are three of these loops (merge, cherry-pick, revert).
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            let (_removed, cascade) = self
                .location_index
                .remove_async(&full_path, del_ctx.clone())
                .await;
            collect_cascade_warnings(&cascade, &full_path, &mut cascade_warnings).map_err(
                |rejected| {
                    HandlerError::Internal(format!("merge deletion rejected at {}", rejected))
                },
            )?;
        }

        // Store conflicts (excluded path — ordering irrelevant for auto-version)
        for conflict in &merge_result.conflicts {
            store_conflict_async(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &ph,
                conflict,
                local_head,
                remote_version,
                &self.local_peer_id,
            )
            .await?;
        }

        let conflict_paths: Vec<String> = merge_result
            .conflicts
            .iter()
            .map(|c| c.path.clone())
            .collect();
        let status = if !conflict_paths.is_empty() {
            "merged_with_conflicts"
        } else {
            "merged"
        };

        Ok(merge_status_result(
            status,
            Some(version_hash),
            &conflict_paths,
            merge_result.merged_bindings.len(),
            merge_result.deletions.len(),
            &cascade_warnings,
        ))
    }
}

// ---------------------------------------------------------------------------
// Resolve (§4.3.5)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_resolve(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, path, resolved_hash) = decode_resolve_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "resolve") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let conflict_path = rev_conflict_path(&self.local_peer_id, &ph, &path);
        if self.location_index.lookup(&conflict_path).await?.is_none() {
            return Ok(error_result(
                STATUS_NOT_FOUND,
                "no_conflict",
                &format!("no conflict at path '{}'", path),
            ));
        }

        let full_path = format!("{}{}", self.qualify_tree_prefix(&prefix), path);

        // ⛔ **`resolve` is not one of the three operations rev 6 (#10) names,
        // and it is guarded anyway.** A merge that excludes a reserved subtree
        // can still have *recorded a conflict* at one, and `resolve` then binds
        // a caller-chosen hash there — which is the displacement of a verified
        // signature slot S-10 forbids outright, arrived at by a second hop.
        // The normative sentence is S-10's *"a verified binding is never
        // displaced"*, which is total; closing only the three named operations
        // would leave the defect in the tree and the rule looking enforced.
        if entity_hash::path_is_revision_reserved(&full_path) {
            return Ok(error_result(
                STATUS_FORBIDDEN,
                "permission_denied",
                "the path is in a reserved subtree — a marker, a withdrawal, a peer \
                 revocation, a succession, a held group or a signature slot is a \
                 statement, and no revision operation delivers one (S-7 rev 6, S-10)",
            ));
        }

        if let Some(hash) = resolved_hash {
            // ⛔ A-67 §1 (resolve): `resolved` is admitted only if it is bound
            // at the conflict's original path or its conflict path and the
            // caller may `get` that path; held anywhere else is answered as
            // not held (`404 resolved_not_found`, one message). New content is
            // written first with `system/tree:put`, then resolved by its hash.
            // It was `has`, then bound — a hash the caller named, bound for it.
            if !self
                .admit_resolved(ctx, &full_path, &conflict_path, hash)
                .await?
            {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "resolved_not_found",
                    "resolved entity hash not found in content store",
                ));
            }
            self.bind_as(&full_path, hash, working_tree_ctx(ctx, &self.local_peer_id))
                .await?;
        } else {
            // R2: resolve-by-deletion — unbind the path
            self.unbind_as(&full_path, working_tree_ctx(ctx, &self.local_peer_id))
                .await?;
        }

        // Remove conflict entry
        self.unbind(&conflict_path).await?;

        // R5: count remaining conflicts for this prefix
        let remaining_prefix = rev_conflicts_prefix(&self.local_peer_id, &ph);
        let remaining_conflicts =
            entity_store::scan_all(self.location_index.as_ref(), &remaining_prefix)
                .await?
                .len();

        let mut fields = vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (
                entity_ecf::text("remaining_conflicts"),
                entity_ecf::integer(remaining_conflicts as i64),
            ),
        ];
        if let Some(hash) = resolved_hash {
            fields.push((
                entity_ecf::text("resolved"),
                entity_ecf::Value::Bytes(hash.to_bytes().to_vec()),
            ));
        }
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/resolve-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Diff (§4.3.13)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_diff(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, base_version, target_version) = decode_diff_params(&ctx.params.data)?;
        // ⛔ A-67 §15.3: `diff` reads the history, so it takes the history
        // gate on the capability alone, before either version is admitted.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "diff") {
            return Ok(refused);
        }

        // ⛔ A-67 §3 (REVISION diff): every version named is admitted — in this
        // prefix's history, which the caller may read — or the answer is the
        // one a version not held gets. `prefix` was decoded and ignored, so a
        // diff of any held pair listed another principal's bindings.
        if self
            .admit_version(ctx, &prefix, base_version, None)
            .await?
            .is_none()
        {
            return Ok(version_not_found("base version"));
        }
        if self
            .admit_version(ctx, &prefix, target_version, None)
            .await?
            .is_none()
        {
            return Ok(version_not_found("target version"));
        }

        let base_bindings = self.get_version_bindings(base_version).await?;
        let target_bindings = self.get_version_bindings(target_version).await?;

        // Compute diff using added/changed/removed maps + unchanged count
        let mut added = Vec::new();
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        let mut unchanged: usize = 0;

        let mut all_paths: Vec<String> = Vec::new();
        for p in base_bindings.keys().chain(target_bindings.keys()) {
            if !all_paths.contains(p) {
                all_paths.push(p.clone());
            }
        }
        all_paths.sort();

        // ⛔ A-67 §15.3 (-L Amendment 3 item 6): within an admitted history,
        // `diff` answers per path. A path the principal may not `get` appears
        // in none of `added`, `removed`, `changed` and is not counted in
        // `unchanged`; an emptied readable set is `200` with what it may read,
        // never a withheld count (§15.8). It returned every path after the
        // prefix-level gate alone: the caller's `exclude` did nothing.
        let paths = self.path_reader(ctx, &prefix);
        all_paths.retain(|p| paths.may_read(p));

        for path in &all_paths {
            let base_hash = base_bindings.get(path);
            let target_hash = target_bindings.get(path);

            match (base_hash, target_hash) {
                (None, Some(t)) => {
                    added.push((
                        entity_ecf::text(path),
                        entity_ecf::Value::Bytes(t.to_bytes().to_vec()),
                    ));
                }
                (Some(b), None) => {
                    removed.push((
                        entity_ecf::text(path),
                        entity_ecf::Value::Bytes(b.to_bytes().to_vec()),
                    ));
                }
                (Some(b), Some(t)) if b != t => {
                    changed.push((
                        entity_ecf::text(path),
                        entity_ecf::Value::Map(vec![
                            (
                                entity_ecf::text("base"),
                                entity_ecf::Value::Bytes(b.to_bytes().to_vec()),
                            ),
                            (
                                entity_ecf::text("target"),
                                entity_ecf::Value::Bytes(t.to_bytes().to_vec()),
                            ),
                        ]),
                    ));
                }
                (Some(_), Some(_)) => {
                    unchanged += 1;
                }
                _ => {}
            }
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("added"), entity_ecf::Value::Map(added)),
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(base_version.to_bytes().to_vec()),
            ),
            (entity_ecf::text("changed"), entity_ecf::Value::Map(changed)),
            (entity_ecf::text("removed"), entity_ecf::Value::Map(removed)),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(target_version.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("unchanged"),
                entity_ecf::integer(unchanged as i64),
            ),
        ]));
        let result = Entity::new("system/tree/diff", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Cherry-pick (§4.3.14)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_cherry_pick(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let vop = decode_version_op_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "cherry-pick") {
            return Ok(refused);
        }
        let prefix = vop.prefix;
        let version_hash = vop.version;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // ⛔ A-67 §1 (cherry-pick): the version is admitted — in this prefix's
        // history, which the caller may read — or answered as a version not
        // held, `404 version_not_found` (it was `400` for not held and the
        // version's trie for held). The parent ladder below then answers about
        // an ADMITTED version only, whose parents are history (§3's row).
        let Some(entry) = self.admit_version(ctx, &prefix, version_hash, None).await? else {
            return Ok(version_not_found("version"));
        };

        // Need parent to compute diff
        if entry.parents.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "no_parent",
                "cannot cherry-pick initial version (no parents)",
            ));
        }

        // Per C7 (EXTENSION-REVISION v2.2 §4.4.15): parent selection
        let parent_hash = if let Some(specified) = vop.parent {
            // Validate that specified parent is in the version's parent list
            if !entry.parents.contains(&specified) {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_parent",
                    "specified parent is not in version's parent list",
                ));
            }
            specified
        } else if entry.parents.len() > 1 {
            // Merge version with multiple parents requires explicit parent selection
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "ambiguous_parent",
                "merge version has multiple parents — specify which parent to diff against",
            ));
        } else {
            entry.parents[0]
        };

        // Get local head
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let local_head = self
            .location_index
            .lookup(&head_path)
            .await?
            .ok_or_else(|| HandlerError::InvalidParams("no head for this prefix".into()))?;

        // Three-way merge: ancestor = version's parent bindings, local = current, remote = version's bindings
        let ancestor_bindings = self.get_version_bindings(parent_hash).await?;
        let local_bindings = self.get_version_bindings(local_head).await?;
        let version_bindings = self.get_version_bindings(version_hash).await?;

        let mut merge_result = merge_snapshots(
            Some(&ancestor_bindings),
            &local_bindings,
            &version_bindings,
            &prefix,
            None,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            local_head,
            version_hash,
            &self.local_peer_id,
        )
        .await?;
        // §5.3: delegate the paths whose strategy names a merge handler.
        self.delegate_to_merge_handlers(ctx, &mut merge_result)
            .await;

        // R4: fold additional_bindings into merged bindings
        for (path, hash) in merge_result.additional_bindings.drain(..) {
            merge_result.merged_bindings.insert(path, hash);
        }

        // ⛔ §9.5 *"no partial writes"* / H-13 *"before its first write"*:
        // every path the apply will write is checked BEFORE the version and
        // the head land. The check inside `apply_snapshot_diff` ran after the
        // head write, so a denied cherry-pick answered `403` with the head moved.
        {
            let current = self.compute_snapshot_bindings(&prefix).await?;
            if let Err(refusal) = self
                .authorize_snapshot_diff(ctx, &prefix, &current, &merge_result.merged_bindings)
                .await
            {
                return refusal.into_answer("cherry-pick");
            }
        }

        // Build trie from merged bindings and create new revision entry
        // BEFORE applying bindings (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A.2).
        let merged_root =
            trie::build_trie(self.content_store.as_ref(), &merge_result.merged_bindings)
                .map_err(HandlerError::Internal)?;

        let mut parents = vec![local_head];
        trie::sorted_parents(&mut parents);

        let entry_data = RevisionEntryData {
            root: merged_root,
            parents,
        };
        let ve = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;
        let new_vh = self
            .content_store
            .put(ve)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // Advance head and active-branch BEFORE applying bindings (§6A rule).
        self.bind(&head_path, new_vh).await?;
        if let Some(branch_name) = self.read_active_branch(&ph).await? {
            let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
            self.bind(&branch_path, new_vh).await?;
        }

        // Apply merged state to tree.
        let current_bindings = self.compute_snapshot_bindings(&prefix).await?;
        let mut cascade_warnings = match self
            .apply_snapshot_diff(
                ctx,
                &prefix,
                &current_bindings,
                &merge_result.merged_bindings,
            )
            .await
        {
            Ok(w) => w,
            Err(refusal) => return refusal.into_answer("cherry-pick"),
        };
        let del_ctx = ExecutionContext::default();
        for path in &merge_result.deletions {
            let full_path = format!("{}{}", self.qualify_tree_prefix(&prefix), path);
            // ⚠ **A revision operation's SECOND write path, which
            // `apply_snapshot_diff`'s exclusion does not reach.** Each of these
            // operations applies its diff and then unbinds its deletion set
            // separately; routing only the first through S-7 rev 6 (#10) would
            // leave an unbind of a marker, a withdrawal or a signature slot
            // live. *"A routed pointer is a starting point, not the boundary"* —
            // the boundary is **every write the operation makes**, and there
            // are three of these loops (merge, cherry-pick, revert).
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            let (_removed, cascade) = self
                .location_index
                .remove_async(&full_path, del_ctx.clone())
                .await;
            collect_cascade_warnings(&cascade, &full_path, &mut cascade_warnings).map_err(
                |rejected| {
                    HandlerError::Internal(format!("cherry-pick deletion rejected at {}", rejected))
                },
            )?;
        }
        for conflict in &merge_result.conflicts {
            store_conflict_async(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &ph,
                conflict,
                local_head,
                version_hash,
                &self.local_peer_id,
            )
            .await?;
        }

        let status = if merge_result.conflicts.is_empty() {
            "cherry_picked"
        } else {
            "cherry_picked_with_conflicts"
        };

        let mut fields = vec![
            (
                entity_ecf::text("source"),
                entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("status"), entity_ecf::text(status)),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(new_vh.to_bytes().to_vec()),
            ),
        ];
        if let Some(warnings_val) = encode_cascade_warnings(&cascade_warnings) {
            fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
        }
        if !merge_result.conflicts.is_empty() {
            fields.push((
                entity_ecf::text("conflicts"),
                entity_ecf::integer(merge_result.conflicts.len() as i64),
            ));
        }
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/cherry-pick-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Revert (§4.3.15)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_revert(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let vop = decode_version_op_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "revert") {
            return Ok(refused);
        }
        let prefix = vop.prefix;
        let version_hash = vop.version;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // ⛔ A-67 §1 (revert), as cherry-pick.
        let Some(entry) = self.admit_version(ctx, &prefix, version_hash, None).await? else {
            return Ok(version_not_found("version"));
        };

        if entry.parents.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "no_parent",
                "cannot revert initial version (no parents)",
            ));
        }

        // R1: parent selection — mirror cherry-pick validation
        let parent_hash = if let Some(specified) = vop.parent {
            if !entry.parents.contains(&specified) {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_parent",
                    "specified parent is not in version's parent list",
                ));
            }
            specified
        } else if entry.parents.len() > 1 {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "ambiguous_parent",
                "merge version has multiple parents — specify which parent to diff against",
            ));
        } else {
            entry.parents[0]
        };

        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let local_head = self
            .location_index
            .lookup(&head_path)
            .await?
            .ok_or_else(|| HandlerError::InvalidParams("no head for this prefix".into()))?;
        let ancestor_bindings = self.get_version_bindings(version_hash).await?;
        let local_bindings = self.get_version_bindings(local_head).await?;
        let parent_bindings_raw = self.get_version_bindings(parent_hash).await?;

        // EXTENSION-REVISION v3.1 §4.4.4 Amendment 3 + cross-impl
        // absorption (Rust SPEC-AMBIGUITIES Q2 → validator
        // `revert_file_removed` FAIL). Revert swaps merge roles —
        // ancestor = V_revert (the version being undone), remote = V_target
        // (the parent we're restoring to). Under v3.1 absence-is-preserve
        // semantics, paths V_revert added (present in ancestor, absent
        // from remote) would be preserved instead of unbound — the bug.
        // Fix: augment the remote view (V_target's bindings) with the
        // canonical deletion marker at every path V_revert added. The
        // merge classifier then sees "remote = marker" (intentional
        // delete signal) and routes the path through deletion_resolution.
        // Parallels Go's `revert.go::augmentTrieWithDeletionMarkers`.
        let parent_bindings = augment_bindings_with_markers(
            parent_bindings_raw,
            &ancestor_bindings,
            self.content_store.as_ref(),
        );

        let mut merge_result = merge_snapshots(
            Some(&ancestor_bindings),
            &local_bindings,
            &parent_bindings,
            &prefix,
            None,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            local_head,
            version_hash,
            &self.local_peer_id,
        )
        .await?;
        // §5.3: delegate the paths whose strategy names a merge handler.
        self.delegate_to_merge_handlers(ctx, &mut merge_result)
            .await;

        // R4: fold additional_bindings into merged bindings
        for (path, hash) in merge_result.additional_bindings.drain(..) {
            merge_result.merged_bindings.insert(path, hash);
        }

        // ⛔ §9.5 *"no partial writes"* / H-13 *"before its first write"*:
        // every path the apply will write is checked BEFORE the version and
        // the head land. The check inside `apply_snapshot_diff` ran after the
        // head write, so a denied revert answered `403` with the head moved.
        {
            let current = self.compute_snapshot_bindings(&prefix).await?;
            if let Err(refusal) = self
                .authorize_snapshot_diff(ctx, &prefix, &current, &merge_result.merged_bindings)
                .await
            {
                return refusal.into_answer("revert");
            }
        }

        // Build trie from merged bindings and create new revision entry
        // BEFORE applying bindings (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A.3).
        let merged_root =
            trie::build_trie(self.content_store.as_ref(), &merge_result.merged_bindings)
                .map_err(HandlerError::Internal)?;

        let mut parents = vec![local_head];
        trie::sorted_parents(&mut parents);

        let entry_data = RevisionEntryData {
            root: merged_root,
            parents,
        };
        let ve = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;
        let new_vh = self
            .content_store
            .put(ve)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // Advance head and active-branch BEFORE applying bindings (§6A rule).
        self.bind(&head_path, new_vh).await?;
        if let Some(branch_name) = self.read_active_branch(&ph).await? {
            let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
            self.bind(&branch_path, new_vh).await?;
        }

        // Apply merged state to tree.
        let current_bindings = self.compute_snapshot_bindings(&prefix).await?;
        let mut cascade_warnings = match self
            .apply_snapshot_diff(
                ctx,
                &prefix,
                &current_bindings,
                &merge_result.merged_bindings,
            )
            .await
        {
            Ok(w) => w,
            Err(refusal) => return refusal.into_answer("revert"),
        };
        let del_ctx = ExecutionContext::default();
        for path in &merge_result.deletions {
            let full_path = format!("{}{}", self.qualify_tree_prefix(&prefix), path);
            // ⚠ **A revision operation's SECOND write path, which
            // `apply_snapshot_diff`'s exclusion does not reach.** Each of these
            // operations applies its diff and then unbinds its deletion set
            // separately; routing only the first through S-7 rev 6 (#10) would
            // leave an unbind of a marker, a withdrawal or a signature slot
            // live. *"A routed pointer is a starting point, not the boundary"* —
            // the boundary is **every write the operation makes**, and there
            // are three of these loops (merge, cherry-pick, revert).
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            let (_removed, cascade) = self
                .location_index
                .remove_async(&full_path, del_ctx.clone())
                .await;
            collect_cascade_warnings(&cascade, &full_path, &mut cascade_warnings).map_err(
                |rejected| {
                    HandlerError::Internal(format!("revert deletion rejected at {}", rejected))
                },
            )?;
        }
        for conflict in &merge_result.conflicts {
            store_conflict_async(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &ph,
                conflict,
                local_head,
                version_hash,
                &self.local_peer_id,
            )
            .await?;
        }

        let status = if merge_result.conflicts.is_empty() {
            "reverted"
        } else {
            "reverted_with_conflicts"
        };

        let mut fields = vec![
            (
                entity_ecf::text("reverted"),
                entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("status"), entity_ecf::text(status)),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(new_vh.to_bytes().to_vec()),
            ),
        ];
        if let Some(warnings_val) = encode_cascade_warnings(&cascade_warnings) {
            fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
        }
        if !merge_result.conflicts.is_empty() {
            fields.push((
                entity_ecf::text("conflicts"),
                entity_ecf::integer(merge_result.conflicts.len() as i64),
            ));
        }
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/revert-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Fetch (§4.3.6) — read local head + walk history
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_fetch(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, depth, since) = decode_fetch_walk_params(&ctx.params.data)?;
        let effective_depth = depth.unwrap_or(50);
        // ⛔ -L Amendment 5 item 2 (go `-21-b` §1.3 item 4): `fetch` reads the
        // history from its head, so a caller without `get` on the prefix
        // itself is `403` — before the head is read.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "fetch") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                // No head — nothing to fetch
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("has_more"), entity_ecf::bool_val(false)),
                    (
                        entity_ecf::text("versions"),
                        entity_ecf::Value::Array(vec![]),
                    ),
                ]));
                let result = Entity::new("system/revision/fetch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let envelope = build_envelope_result(result, std::collections::HashMap::new());
                return Ok(HandlerResult::ok(envelope));
            }
        };

        // W2: walk history with since stop-point
        let history = walk_history(
            self.content_store.as_ref(),
            head_hash,
            effective_depth + 1,
            since,
        )
        .await?;
        let has_more = history.len() > effective_depth;

        // Collect version entities + root trie node entities in included.
        // ⛔ A-67 §14.1 (G-20d-4, *a mixed node*): a root with ANY binding
        // beneath it at a path the caller may not `get` is withheld — it
        // answers as not held, and a follower asking `fetch-entities` for it
        // is answered `missing`. A caller whose `get` covers the prefix gets
        // every root, as before.
        let mut included = std::collections::HashMap::new();
        let mut version_hash_values = Vec::new();
        let mut versions = Vec::new();
        for h in history.iter().take(effective_depth) {
            version_hash_values.push(entity_ecf::Value::Bytes(h.to_bytes().to_vec()));
            if let Some(entity) = self.content_store.load(h).await? {
                let root = decode_revision_entry(&entity).map(|e| e.root);
                versions.push((*h, entity, root));
            }
        }
        let roots: Vec<Hash> = versions.iter().filter_map(|(_, _, r)| *r).collect();
        let servable = self.servable(ctx, &prefix, &roots).await?;
        for (h, entity, root) in versions {
            if let Some(root) = root.filter(|r| servable.serves(r)) {
                if let Some(root_entity) = self.content_store.load(&root).await? {
                    included.insert(root, root_entity);
                }
            }
            included.insert(h, entity);
        }

        let mut fields = vec![
            (entity_ecf::text("has_more"), entity_ecf::bool_val(has_more)),
            (
                entity_ecf::text("head"),
                entity_ecf::Value::Bytes(head_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("versions"),
                entity_ecf::Value::Array(version_hash_values),
            ),
        ];
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/fetch-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }
}

// ---------------------------------------------------------------------------
// Push (§4.3.8)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_push(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, remote) = decode_push_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "push") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let local_head = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                return Ok(push_status_result("nothing_to_push", 0));
            }
        };

        let remote_hex = peer_remote_hex(&remote)?;
        let remote_head_path = rev_remote_path(&self.local_peer_id, &ph, &remote_hex);
        let remote_head = self.location_index.lookup(&remote_head_path).await?;

        if let Some(rh) = remote_head {
            let rel = check_relationship(self.content_store.as_ref(), rh, local_head).await?;
            match rel {
                Relationship::InSync => {
                    return Ok(push_status_result("nothing_to_push", 0));
                }
                Relationship::Ahead => {
                    return Ok(push_status_result("rejected_behind", 0));
                }
                Relationship::Diverged => {
                    // R3: MUST reject diverged — caller must pull/merge first
                    return Ok(push_status_result("diverged", 0));
                }
                Relationship::Behind => {
                    // Local is ahead of remote — fall through to push
                }
            }
        }

        // Count versions to push
        let versions = if let Some(rh) = remote_head {
            let history =
                walk_history(self.content_store.as_ref(), local_head, 1000, Some(rh)).await?;
            history.len()
        } else {
            let history = walk_history(self.content_store.as_ref(), local_head, 1000, None).await?;
            history.len()
        };

        // Update remote head pointer
        self.bind(&remote_head_path, local_head).await?;

        Ok(push_status_result("pushed", versions))
    }
}

// ---------------------------------------------------------------------------
// Fetch-entities (new operation)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_fetch_entities(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, snapshot_root, hashes) = decode_fetch_entities_params(&ctx.params.data)?;

        // ⛔ I3, as A-67 §12.3 and §14.1 restate it: the snapshot is admitted
        // first — the root of a version reachable from a reference of this
        // prefix's history, which the caller may read — or the answer is a
        // snapshot not held's: `404 snapshot_not_found`, one answer per object.
        // It was `400` for a root outside the history and `404 no_head` for a
        // prefix with none, and it walked the head alone. `missing` is per
        // hash, inside an admitted snapshot only.
        if !self
            .admit_snapshot_root(ctx, &prefix, snapshot_root)
            .await?
        {
            return Ok(error_result(
                STATUS_NOT_FOUND,
                "snapshot_not_found",
                "snapshot not found",
            ));
        }

        // Collect all valid hashes from the trie. ⛔ K-41: a node held and
        // unreadable is `storage_error`, never its subtree's hashes answered
        // `missing` (*"not in content store"*, §4.4.7).
        let valid_hashes = match trie::collect_all_hashes_async(
            self.content_store.as_ref(),
            snapshot_root,
        )
        .await
        {
            Ok(hashes) => hashes,
            Err(e) => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "storage_error",
                    &format!("a node of the snapshot trie could not be read: {e}"),
                ))
            }
        };

        // ⛔ Readability (A-67 §14.1, G-20d-4; -L Amendment 3 item 6): a leaf
        // is served only if the caller may `get` a path it is bound at in this
        // trie, and a node only if it may read EVERY binding beneath it. An
        // unservable hash is answered exactly as a hash not in the trie —
        // `missing`, never a refusal of its own.
        let servable = match self.servable(ctx, &prefix, &[snapshot_root]).await {
            Ok(s) => s,
            Err(RevError::Store(e)) => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "storage_error",
                    &format!("a node of the snapshot trie could not be read: {e}"),
                ))
            }
            Err(e) => return Err(e),
        };

        let mut found = Vec::new();
        let mut missing = Vec::new();
        let mut deferred = Vec::new();
        let mut too_large = Vec::new();
        let mut included = std::collections::HashMap::new();
        let wire = |h: &Hash| entity_ecf::Value::Bytes(h.to_bytes().to_vec());

        // ⛔ The frame budget (the `deferred` proposal DRAFT 2, D-1, D-2, D-5):
        // §4.4.7 states none, and an unbounded response is one the receiver
        // must refuse (core §4.10 (a)). Every requested hash lands in exactly
        // one of `found`, `missing` or `deferred`; a hash not served is
        // `missing` at every budget, and is never placed. Each is costed by
        // its header, so a value kept on disk is read only if it is included.
        let served: Vec<Option<u64>> = hashes
            .iter()
            .map(|h| {
                (valid_hashes.contains(h) && servable.serves(h))
                    .then(|| self.content_store.header(h))
                    .flatten()
                    .map(|header| entity_handler::included_entry_cost(&header))
            })
            .collect();
        let placed = entity_handler::response_budget::plan(self.fetch_frame_budget, &served);

        for (h, placement) in hashes.iter().zip(placed) {
            match placement {
                None => {
                    missing.push(wire(h));
                    continue;
                }
                Some(entity_handler::Placement::Include) => {}
                Some(entity_handler::Placement::Defer) => {
                    deferred.push(wire(h));
                    continue;
                }
                Some(entity_handler::Placement::TooLarge) => {
                    missing.push(wire(h));
                    too_large.push(wire(h));
                    continue;
                }
            }
            match self.content_store.load(h).await {
                Ok(Some(entity)) => {
                    found.push(wire(h));
                    included.insert(*h, entity);
                }
                Ok(None) => missing.push(wire(h)),
                // ⛔ K-41: `missing` is *"not in content store (GC'd)"*
                // (§4.4.7); held and unreadable is core §3.3's
                // `storage_error`, so a pull is not told the value is gone.
                Err(e) => {
                    return Ok(error_result(
                        STATUS_INTERNAL_ERROR,
                        "storage_error",
                        &format!("{h} is held and could not be read: {e}"),
                    ))
                }
            }
        }

        // `deferred` and `too_large` are optional and absent when empty (one
        // value, one encoding).
        let mut fields = vec![
            (entity_ecf::text("found"), entity_ecf::Value::Array(found)),
            (
                entity_ecf::text("missing"),
                entity_ecf::Value::Array(missing),
            ),
        ];
        if !deferred.is_empty() {
            fields.push((
                entity_ecf::text("deferred"),
                entity_ecf::Value::Array(deferred),
            ));
        }
        if !too_large.is_empty() {
            fields.push((
                entity_ecf::text("too_large"),
                entity_ecf::Value::Array(too_large),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/fetch-entities-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }
}

// ---------------------------------------------------------------------------
// Fetch-diff (§4.4.19) — incremental closure transport rooted at base.
// EXTENSION-REVISION v3.4. Replaces the withdrawn tree:extract.since.
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_fetch_diff(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        // EXTENSION-REVISION v3.6 §4.4.19: fetch-diff is unambiguously
        // executor-local under any dispatch shape — the implicit target is
        // the executor peer's current head, the base lookup is in the
        // executor's content store. Cross-peer dispatch is well-defined and
        // implementations MUST NOT reject it. Both call patterns are valid:
        // local follow chain (cross-peer dispatched at the leader) and
        // cross-peer pull reconcile (caller pulls executor's diff for merge).
        // Shape B (single-dynamic-field, chain-expressible): target is the
        // handler peer's current head for `prefix`; caller supplies `base`
        // (the version they already have, or zero for full closure).
        let (prefix, base) = match decode_fetch_diff_params(&ctx.params.data) {
            Ok(p) => p,
            Err(_) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    "could not decode fetch-diff params",
                ));
            }
        };
        if prefix.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_params",
                "prefix is required",
            ));
        }

        // ⛔ -L Amendment 5 item 2 (go `-21-b` §1.3 item 4): `fetch-diff`
        // reads the history from its head, so a caller without `get` on the
        // prefix itself is `403`, with a base and without one. Without a base
        // such a caller was served `200` with every leaf withheld, and a
        // follower converged to nothing (workbench-go `-21-b` §3).
        if let Some(refused) = self.history_refusal(ctx, &prefix, "fetch-diff") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        // Resolve local head → version entry → trie root (target).
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "no_local_state",
                    &format!("no revision head bound for prefix: {}", abs_prefix),
                ));
            }
        };
        let target_root = match self
            .content_store
            .load(&head_hash)
            .await?
            .and_then(|e| decode_revision_entry(&e))
        {
            Some(entry) => entry.root,
            None => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "revision head version entry missing or undecodable",
                ));
            }
        };

        // Resolve base. Zero/absent → full closure (empty skip set).
        //
        // ⛔ A-67 §3/§14.1 (fetch-diff, `base`): admitted only as a version of
        // this prefix's history, which the caller may read. Anything else —
        // not held, held for another history, or held and not a version — is
        // `404 base_not_found`, one answer for all three. **`base_not_a_version`
        // is retired**: beside `base_not_found` it was a three-valued oracle
        // over the store.
        let mut skip: std::collections::HashSet<Hash> = std::collections::HashSet::new();
        if let Some(base_hash) = base.filter(|h| !h.is_zero()) {
            let Some(base_entry) = self.admit_version(ctx, &prefix, base_hash, None).await? else {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "base_not_found",
                    "the specified base version is not held for this prefix's history; omit \
                     base for the full closure",
                ));
            };
            // ⛔ K-41: a base node held and unreadable is `storage_error`,
            // never a smaller *receiver already has* set (a larger diff
            // would be harmless; the read failing is not).
            skip =
                match trie::collect_all_hashes_async(self.content_store.as_ref(), base_entry.root)
                    .await
                {
                    Ok(hashes) => hashes,
                    Err(e) => return Ok(fetch_diff_unreadable("base", &e)),
                };
        }

        // ⛔ Readability, then completeness (A-67 §14.1: G-20d-4 and G-20d-8).
        // What the caller may not read — a leaf at no path it may `get`, a node
        // with any such binding beneath it — is withheld, which is answered as
        // the receiver already holding it: it joins `skip`, so it is neither
        // carried nor demanded. Everything else the closure must carry, and
        // one not held is `502 incomplete_walk`, declared by its node (the
        // head version for the root) — never a shorter envelope (§3.8 R1).
        // Judged AFTER the readable filter, so a leaf withheld from the caller
        // and one not held here answer alike (-L Amendment 3 item 5).
        let servable = match self.servable(ctx, &prefix, &[target_root]).await {
            Ok(s) => s,
            Err(RevError::Store(e)) => return Ok(fetch_diff_unreadable("target", &e)),
            Err(e) => return Err(e),
        };
        skip.extend(servable.withheld().iter().copied());
        let included_btree = match trie::collect_trie_entities_except_complete_async(
            self.content_store.as_ref(),
            target_root,
            head_hash,
            &skip,
        )
        .await
        {
            Ok(Ok(collected)) => collected,
            Ok(Err(walk)) => return Ok(incomplete_walk_result("fetch-diff", &walk)?),
            Err(e) => return Ok(fetch_diff_unreadable("target", &e)),
        };

        // The envelope root is a thin snapshot wrapper pointing at the
        // target trie root (matches tree:extract's wire shape).
        let snapshot_ent = build_snapshot_pointer(target_root)?;
        let included: std::collections::HashMap<Hash, Entity> =
            included_btree.into_iter().collect();
        let envelope = build_envelope_result(snapshot_ent, included);
        Ok(HandlerResult::ok(envelope))
    }
}

/// `fetch-diff`'s refusal for a trie it could not read to the end.
fn fetch_diff_unreadable(which: &str, e: &entity_store::StoreError) -> HandlerResult {
    error_result(
        STATUS_INTERNAL_ERROR,
        "storage_error",
        &format!("a node of the {which} version's trie could not be read: {e}"),
    )
}

/// ⛔ **`502 incomplete_walk`** (EXTENSION-TREE §3.8 R1/R3; A-67 §14.1
/// G-20d-8): a node or leaf the transfer must carry did not resolve. It names
/// `missing_hash` and `declared_by` (the cut point), and its message is a
/// function of those two and `op` alone, so a hash held for someone else and
/// one not held answer byte-identically (core -L L2).
fn incomplete_walk_result(
    op: &str,
    w: &trie::IncompleteWalk,
) -> Result<HandlerResult, HandlerError> {
    let entity = error_entity_with(
        "incomplete_walk",
        &format!(
            "{op}: {} declared by {} did not resolve",
            w.missing_hash, w.declared_by
        ),
        vec![
            (
                entity_ecf::text("missing_hash"),
                entity_ecf::Value::Bytes(w.missing_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("declared_by"),
                entity_ecf::Value::Bytes(w.declared_by.to_bytes().to_vec()),
            ),
        ],
    )?;
    Ok(HandlerResult::error(STATUS_BAD_GATEWAY, entity))
}

/// A `system/protocol/error` with members beyond `{code, message}`.
fn error_entity_with(
    code: &str,
    message: &str,
    extra: Vec<(entity_ecf::Value, entity_ecf::Value)>,
) -> Result<Entity, HandlerError> {
    let mut fields = vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ];
    fields.extend(extra);
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_ERROR, data).map_err(|e| HandlerError::Internal(e.to_string()))
}

fn build_snapshot_pointer(root: Hash) -> Result<Entity, HandlerError> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("root"),
        entity_ecf::Value::Bytes(root.to_bytes().to_vec()),
    )]));
    Entity::new(entity_types::TYPE_TREE_SNAPSHOT, data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

fn decode_fetch_diff_params(data: &[u8]) -> Result<(String, Option<Hash>), HandlerError> {
    if data.is_empty() {
        return Err(HandlerError::InvalidParams("params empty".into()));
    }
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut base = None;
    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("base") => {
                if let ciborium::Value::Bytes(b) = v {
                    if !b.is_empty() {
                        base = Hash::from_bytes(b).ok();
                    }
                }
            }
            _ => {}
        }
    }
    let prefix = prefix.unwrap_or_default();
    Ok((prefix, base))
}

// ---------------------------------------------------------------------------
// Pull (§4.4.8) — convenience composition: cross-peer fetch + iterative
// fetch-entities trie walk + local merge. Folds the multi-round closure
// transport into a single op so the operation is chain-expressible
// (continuation transforms cannot iterate on the caller side; the
// iteration moves inside the handler).
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_pull(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (params, strategy, deletion_resolution) = decode_pull_params(&ctx.params.data)?;
        if params.prefix.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_params",
                "prefix is required",
            ));
        }
        let remote = match params.remote.as_deref() {
            Some(r) if !r.is_empty() => r.to_string(),
            _ => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    "remote peer-id is required for pull",
                ));
            }
        };
        // H-7 (§3c.3 item 4): a per-call rule outside §2.3's tables is refused
        // HERE, before the outbound fetch — the merge below would refuse it
        // too, but only after the remote had been dialled and its versions
        // ingested. The validated values are forwarded unchanged (item 1).
        if let Err(refusal) =
            per_call_rule_or_refusal(strategy.as_deref(), deletion_resolution.as_deref())
        {
            return Ok(*refusal);
        }
        // H-13: a pull serving no principal binds nothing — refused before any
        // outbound act.
        if let Some(refused) = refuse_no_principal(ctx, "pull") {
            return Ok(refused);
        }
        let local_prefix = resolve_prefix(&params.prefix, &self.local_peer_id);

        let execute_fn = match ctx.execute_fn.as_ref() {
            Some(f) => f.clone(),
            None => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "handler context missing execute_fn (required for outbound cross-peer dispatch)",
                ));
            }
        };

        // 1. Outbound fetch against the remote.
        let remote_uri = format!("entity://{}/system/revision", remote);
        let remote_pull_prefix = params
            .remote_prefix
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| params.prefix.clone());

        let remote_fetch_params_entity = build_fetch_params_entity(
            &remote_pull_prefix,
            params.remote_prefix.as_deref(),
            params.since,
            params.depth,
        )?;

        let fetch_resp = match execute_fn(
            remote_uri.clone(),
            "fetch".to_string(),
            remote_fetch_params_entity,
            ExecuteOptions::default(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                return Ok(error_result(
                    STATUS_BAD_GATEWAY,
                    "remote_fetch_failed",
                    &format!("revision/fetch on {}: {}", remote, e),
                ));
            }
        };
        if fetch_resp.status >= 400 {
            return Ok(error_result(
                STATUS_BAD_GATEWAY,
                "remote_fetch_failed",
                &format!(
                    "revision/fetch on {}: status={} {}",
                    remote,
                    fetch_resp.status,
                    remote_error_code(&fetch_resp.result)
                ),
            ));
        }
        if fetch_resp.result.entity_type != entity_types::TYPE_ENVELOPE {
            return Ok(error_result(
                STATUS_BAD_GATEWAY,
                "remote_fetch_failed",
                &format!(
                    "expected {} from remote fetch; got {}",
                    entity_types::TYPE_ENVELOPE,
                    fetch_resp.result.entity_type
                ),
            ));
        }

        // 2. Ingest envelope.included → local store, each recorded as
        //    RECEIVED in this operation under the hash this peer computes (A-67
        //    §1: what a pull received is *supplied*, and nothing else is).
        let (fetch_root, fetch_included) = match decode_envelope(&fetch_resp.result.data) {
            Ok(p) => p,
            Err(e) => {
                return Ok(error_result(
                    STATUS_BAD_GATEWAY,
                    "remote_fetch_failed",
                    &format!("decode remote fetch envelope: {}", e),
                ));
            }
        };
        let mut received = Supplied::new();
        for (_, ent) in fetch_included {
            // Ignore individual put failures — content-addressed, idempotent;
            // missing entities surface as a closure gap in the next walk round
            // and produce a refetch.
            ingest_received(self.content_store.as_ref(), &mut received, ent);
        }
        let head = match decode_fetch_result_head(&fetch_root.data) {
            Some(h) if !h.is_zero() => h,
            Some(_) | None => {
                // §4.4.8 `[MUST]` (v3.13) — **an empty remote is a result, not
                // an error.** A zero head means the remote has nothing at this
                // prefix; nothing failed here, and *"a peer that answers `500
                // remote_empty` tells a caller its own machinery broke when the
                // honest answer is that the remote has nothing to send."*
                //
                // The criterion is the one `EXTENSION-TYPE` Appendix A applies
                // and the one this seat argued for there — ***can the declared
                // result type carry the outcome?*** `merge-result.status` is
                // exactly that field, and `version` is already specified absent
                // for the outcomes that produce no merge. So the same rule that
                // keeps `validate` at a 200 keeps `pull` at one, and the same
                // rule sends `compare`'s unresolvable type to a 404: it is
                // about the result type, not about how bad the outcome feels.
                //
                // Pull-only, per the vocabulary comment on `merge-result`.
                return Ok(merge_status_result("remote_empty", None, &[], 0, 0, &[]));
            }
        };

        // 3. ⛔ **The trie of every version this pull makes reachable is
        //    admitted before the merge binds anything** (-L Amendment 5 item 1;
        //    A-67 §13.1/§14.1, the `pull` row): walk parent links from the
        //    received head over the version entries held now, stopping at this
        //    prefix's history as it stood, and for each version run
        //    `fetch-entities` rounds until every node and leaf of its trie was
        //    RECEIVED in this operation or is readable here. ⛔ A node held here
        //    for someone else is fetched, never skipped (-L Amendment 3 item 2):
        //    *held* admits nothing (L3). A trie the remote will not complete is
        //    `502 remote_fetch_failed`, never a merge over a partial closure.
        if self
            .content_store
            .load(&head)
            .await?
            .and_then(|e| decode_revision_entry(&e))
            .is_none()
        {
            return Ok(error_result(
                STATUS_INTERNAL_ERROR,
                "internal_error",
                "version entity missing after fetch ingest",
            ));
        }
        let history = self.history_set(&local_prefix).await?;
        let local = self.locally_readable(ctx, &local_prefix).await?;
        for root in self.versions_to_admit(head, &history).await? {
            // ⛔ **Rounds are bounded by progress, not by a count** (the
            // `deferred` proposal DRAFT 2, D-2 and D-4): a responder that stops
            // at the frame budget defers the rest, so the rounds a closure
            // takes grow with its size over the budget. Each round receives a
            // hash it asked for or ends the transfer, and a received hash is
            // admitted and never asked for again, so the walk over one root's
            // trie terminates. A fixed cap failed a large closure over a small
            // frame as `502`. This re-asks by what is still lacking, which
            // covers `deferred` without reading it.
            let mut whole = false;
            let mut round = 0usize;
            loop {
                round += 1;
                let admitted = |h: &Hash| received.contains_key(h) || local.contains(h);
                let missing =
                    collect_missing_pull_hashes(self.content_store.as_ref(), root, &admitted)
                        .await?;
                if missing.is_empty() {
                    whole = true;
                    break;
                }
                let fe_params =
                    build_fetch_entities_params_entity(&remote_pull_prefix, root, &missing)?;
                let fe_resp = match execute_fn(
                    remote_uri.clone(),
                    "fetch-entities".to_string(),
                    fe_params,
                    ExecuteOptions::default(),
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        return Ok(error_result(
                            STATUS_BAD_GATEWAY,
                            "remote_fetch_failed",
                            &format!(
                                "revision/fetch-entities round {} on {}: {}",
                                round, remote, e
                            ),
                        ));
                    }
                };
                if fe_resp.status >= 400 {
                    return Ok(error_result(
                        STATUS_BAD_GATEWAY,
                        "remote_fetch_failed",
                        &format!(
                            "revision/fetch-entities round {} on {}: status={} {}",
                            round,
                            remote,
                            fe_resp.status,
                            remote_error_code(&fe_resp.result)
                        ),
                    ));
                }
                if fe_resp.result.entity_type != entity_types::TYPE_ENVELOPE {
                    break;
                }
                let (fe_root, included) = match decode_envelope(&fe_resp.result.data) {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let asked: std::collections::HashSet<Hash> = missing.iter().copied().collect();
                let mut got = 0usize;
                for (_, ent) in included {
                    let h = ent.content_hash;
                    if ingest_received(self.content_store.as_ref(), &mut received, ent)
                        && asked.contains(&h)
                    {
                        got += 1;
                    }
                }
                // ⛔ D-5: an entity larger by itself than this connection's
                // frame budget is terminal ON THIS CONNECTION. The trie cannot
                // arrive whole without it, so the pull ends now and says why,
                // rather than asking again and reporting the trie incomplete.
                if let Some(h) = hash_list_field(&fe_root.data, "too_large")
                    .into_iter()
                    .find(|h| asked.contains(h))
                {
                    // ⛔ DRAFT 3 D-5: `502 entity_too_large`, never the
                    // `remote_fetch_failed` a sweep retries.
                    return Ok(error_result(
                        STATUS_BAD_GATEWAY,
                        entity_handler::CODE_ENTITY_TOO_LARGE,
                        &format!(
                            "revision/fetch-entities on {}: {} is too large to fetch over this \
                             connection (larger by itself than its frame budget)",
                            remote, h
                        ),
                    ));
                }
                if got == 0 {
                    // A round that receives nothing it asked for ends the
                    // transfer: the remote does not hold, or withholds, what
                    // its own version names.
                    break;
                }
            }
            if !whole {
                return Ok(error_result(
                    STATUS_BAD_GATEWAY,
                    "remote_fetch_failed",
                    &format!(
                        "revision/fetch-entities on {}: the trie of {} did not arrive whole",
                        remote, root
                    ),
                ));
            }
        }

        // 4. Local merge against the freshly-fetched remote head, carrying the
        //    per-call rule unchanged (H-7 §3c.3 item 1): a value absent on the
        //    `pull` is absent on the `merge`.
        let mut merge_fields = vec![
            (entity_ecf::text("prefix"), entity_ecf::text(&local_prefix)),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(head.to_bytes().to_vec()),
            ),
        ];
        if let Some(s) = &strategy {
            merge_fields.push((entity_ecf::text("strategy"), entity_ecf::text(s)));
        }
        if let Some(dr) = &deletion_resolution {
            merge_fields.push((
                entity_ecf::text("deletion_resolution"),
                entity_ecf::text(dr),
            ));
        }
        let merge_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(merge_fields));
        let merge_params_entity = Entity::new("system/revision/merge-params", merge_params_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let merge_ctx = clone_ctx_with(ctx, merge_params_entity, "merge".to_string());
        self.merge_supplied(&merge_ctx, Some(&received)).await
    }
}

/// Encode a `system/revision/fetch-params` entity for outbound pull dispatch.
fn build_fetch_params_entity(
    prefix: &str,
    remote_prefix: Option<&str>,
    since: Option<Hash>,
    depth: Option<usize>,
) -> Result<Entity, HandlerError> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
    if let Some(d) = depth {
        fields.push((entity_ecf::text("depth"), entity_ecf::integer(d as i64)));
    }
    fields.push((entity_ecf::text("prefix"), entity_ecf::text(prefix)));
    if let Some(rp) = remote_prefix {
        if !rp.is_empty() {
            fields.push((entity_ecf::text("remote_prefix"), entity_ecf::text(rp)));
        }
    }
    if let Some(h) = since {
        fields.push((
            entity_ecf::text("since"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/revision/fetch-params", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Encode a `system/revision/fetch-entities-params` entity for outbound pull dispatch.
fn build_fetch_entities_params_entity(
    prefix: &str,
    snapshot: Hash,
    hashes: &[Hash],
) -> Result<Entity, HandlerError> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
        (
            entity_ecf::text("hashes"),
            entity_ecf::Value::Array(
                hashes
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (entity_ecf::text("prefix"), entity_ecf::text(prefix)),
        (
            entity_ecf::text("snapshot"),
            entity_ecf::Value::Bytes(snapshot.to_bytes().to_vec()),
        ),
    ];
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/revision/fetch-entities-params", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Decode an envelope's CBOR data into (root, included) pairs. The result
/// entity at `root` is reconstructed from the inline `{type, data, content_hash}`
/// shape produced by `build_envelope_result`/`entity_to_inline`.
fn decode_envelope(data: &[u8]) -> Result<(Entity, Vec<(Hash, Entity)>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::Internal(format!("envelope decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::Internal("envelope not a map".into()))?;

    let mut root = None;
    let mut included: Vec<(Hash, Entity)> = Vec::new();
    for (k, v) in map {
        match k.as_text() {
            Some("root") => {
                root = Some(inline_to_entity(v)?);
            }
            Some("included") => {
                if let Some(inc_map) = v.as_map() {
                    for (ik, iv) in inc_map {
                        let hash_bytes = ik.as_bytes().ok_or_else(|| {
                            HandlerError::Internal("envelope included key not bytes".into())
                        })?;
                        let h = Hash::from_bytes(hash_bytes)
                            .map_err(|e| HandlerError::Internal(e.to_string()))?;
                        included.push((h, inline_to_entity(iv)?));
                    }
                }
            }
            _ => {}
        }
    }
    let root = root.ok_or_else(|| HandlerError::Internal("envelope missing root".into()))?;
    Ok((root, included))
}

/// Reconstruct an Entity from the inline `{content_hash, data, type}` CBOR
/// shape produced by `entity_to_inline`.
fn inline_to_entity(v: &ciborium::Value) -> Result<Entity, HandlerError> {
    let m = v
        .as_map()
        .ok_or_else(|| HandlerError::Internal("inline entity not a map".into()))?;
    let mut entity_type: Option<String> = None;
    let mut data_value: Option<&ciborium::Value> = None;
    for (k, vv) in m {
        match k.as_text() {
            Some("type") => entity_type = vv.as_text().map(|s| s.to_string()),
            Some("data") => data_value = Some(vv),
            _ => {}
        }
    }
    let entity_type =
        entity_type.ok_or_else(|| HandlerError::Internal("inline entity missing type".into()))?;
    let data_value =
        data_value.ok_or_else(|| HandlerError::Internal("inline entity missing data".into()))?;
    let mut data_bytes = Vec::new();
    ciborium::into_writer(data_value, &mut data_bytes)
        .map_err(|e| HandlerError::Internal(format!("inline data encode: {}", e)))?;
    Entity::new(&entity_type, data_bytes).map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Decode `head` from a `system/revision/fetch-result` entity's CBOR data.
fn decode_fetch_result_head(data: &[u8]) -> Option<Hash> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("head") {
            if let ciborium::Value::Bytes(b) = v {
                return Hash::from_bytes(b).ok();
            }
        }
    }
    None
}

/// The `system/hash` array at `key` of a result's CBOR map; empty when the key
/// is absent (one value, one encoding) or not an array of hashes.
fn hash_list_field(data: &[u8], key: &str) -> Vec<Hash> {
    let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(data) else {
        return Vec::new();
    };
    let Some(map) = val.as_map() else {
        return Vec::new();
    };
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
                .collect()
        })
        .unwrap_or_default()
}

/// Walk the trie at `root`, collecting trie-node hashes the local store
/// doesn't have AND leaf binding hashes the local store doesn't have.
/// Mirrors Go's `collectMissingPullHashes` (entity-core-go/ext/revision/pull.go).
///
/// ⛔ **A trie node this peer holds and cannot READ is `Err`**, never a node
/// with nothing under it: skipping it requested none of its children, and the
/// pull completed over a closure it never had (K-41). The walk is the same
/// depth-first pre-order as before, kept on an explicit stack so it can wait.
async fn collect_missing_pull_hashes(
    store: &dyn ContentStore,
    root: Hash,
    admitted: &(dyn Fn(&Hash) -> bool + Sync),
) -> Result<Vec<Hash>, entity_store::StoreError> {
    if root.is_zero() {
        return Ok(Vec::new());
    }
    let mut seen: std::collections::HashSet<Hash> = std::collections::HashSet::new();
    let mut missing: Vec<Hash> = Vec::new();
    /// Enter node `h`: its entries to walk, or none (already seen, not held —
    /// recorded missing —, a leaf, or not a node).
    async fn enter(
        store: &dyn ContentStore,
        h: Hash,
        admitted: &(dyn Fn(&Hash) -> bool + Sync),
        seen: &mut std::collections::HashSet<Hash>,
        missing: &mut Vec<Hash>,
    ) -> Result<Option<Vec<trie::Entry>>, entity_store::StoreError> {
        if h.is_zero() || !seen.insert(h) {
            return Ok(None);
        }
        // ⛔ Held is not admitted (-L L3): a node held here for someone else
        // and neither received nor readable is requested like a missing one.
        let header = if admitted(&h) { store.header(&h) } else { None };
        let Some(header) = header else {
            // Trie node not local yet (or not admitted) — request it.
            missing.push(h);
            return Ok(None);
        };
        if header.entity_type != trie::TYPE_TREE_SNAPSHOT_NODE {
            // Leaf data entity already present; nothing to walk, and its body
            // (which may be large) is not read.
            return Ok(None);
        }
        let Some(node_ent) = store.load(&h).await? else {
            return Ok(None);
        };
        Ok(trie::SnapshotNodeData::from_cbor(&node_ent.data).map(|nd| nd.data))
    }
    // HAMT v4.0 walk: each entry in `data` is either a bucket of
    // [key, value_hash] tuples (leaf-level) or a link to a sub-node.
    // Buckets contribute value-entity hashes; links descend.
    let mut stack: Vec<std::vec::IntoIter<trie::Entry>> = Vec::new();
    if let Some(entries) = enter(store, root, admitted, &mut seen, &mut missing).await? {
        stack.push(entries.into_iter());
    }
    while let Some(top) = stack.last_mut() {
        match top.next() {
            None => {
                stack.pop();
            }
            Some(trie::Entry::Bucket(tuples)) => {
                for (_, value_hash) in tuples {
                    if !value_hash.is_zero() && (!admitted(&value_hash) || !store.has(&value_hash))
                    {
                        missing.push(value_hash);
                    }
                }
            }
            Some(trie::Entry::Link(child)) => {
                if let Some(entries) =
                    enter(store, child, admitted, &mut seen, &mut missing).await?
                {
                    stack.push(entries.into_iter());
                }
            }
        }
    }
    Ok(missing)
}

/// Store an entity a remote sent in this operation and record it as
/// RECEIVED, under the hash this peer computed — `false` when it is malformed
/// or the store refused it (then it supplies nothing).
fn ingest_received(store: &dyn ContentStore, received: &mut Supplied, ent: Entity) -> bool {
    if ent.validate().is_err() {
        return false;
    }
    let h = ent.content_hash;
    if store.put(ent.clone()).is_err() {
        return false;
    }
    received.insert(h, ent);
    true
}

impl RevisionHandler {
    /// ⛔ K-34, EXTENSION-REVISION §5.3: **a path whose strategy names a merge
    /// handler is delegated to it before its conflict is recorded.** The merge
    /// (`merge::merge_snapshots*`) is pure and cannot dispatch, so it records the
    /// path as a conflict carrying its handler; this replaces each such conflict
    /// with the handler's entity when — and only when — it resolves. Every other
    /// outcome leaves the conflict entity, never a failed merge (go's A-6 E4
    /// dispositions 2 and 3, matched).
    async fn delegate_to_merge_handlers(
        &self,
        ctx: &HandlerContext,
        result: &mut merge::MergeResult,
    ) {
        if !result.conflicts.iter().any(|c| c.handler.is_some()) {
            return;
        }
        let mut kept = Vec::with_capacity(result.conflicts.len());
        for conflict in std::mem::take(&mut result.conflicts) {
            let resolved = match &conflict.handler {
                Some(handler) => self.dispatch_merge_handler(ctx, handler, &conflict).await,
                None => None,
            };
            match resolved {
                Some(hash) => {
                    result.merged_bindings.insert(conflict.path.clone(), hash);
                }
                None => kept.push(conflict),
            }
        }
        result.conflicts = kept;
    }

    /// One §5.3 delegation: `EXECUTE <handler> merge` with a
    /// `system/revision/merge-request`, read back a `merge-response`. `None` is
    /// *did not resolve*, for every reason.
    ///
    /// ⛔ **Authority `[MUST, v3.11]`: the merge handler runs under the CALLER's
    /// capability, never the revision handler's grant.** So the caller's own
    /// capability must authorize `merge` at `handler` (checked here, not left to
    /// the ceiling: a merge handler is handed hashes, not paths, so no path
    /// check inside it would ever read the principal), and it is presented as
    /// the child's §6.8 row-1 principal — verified again by the dispatcher
    /// before it is spent. The revision handler's ceiling still bounds the
    /// dispatch, so the result is the intersection: never wider than the
    /// caller. A peer-root merge is the peer acting as owner (§6.8 row 3). A
    /// merge serving NO caller (row 2: no principal, not peer-root) has no
    /// authority §5.3 accepts, so it does not delegate.
    async fn dispatch_merge_handler(
        &self,
        ctx: &HandlerContext,
        handler: &str,
        conflict: &merge::ConflictInfo,
    ) -> Option<Hash> {
        let (Some(local), Some(remote)) = (conflict.local, conflict.remote) else {
            return None;
        };
        let execute_fn = ctx.execute_fn.as_ref()?;
        let presented = if ctx.peer_root {
            None
        } else {
            let Some(principal) = ctx.principal_capability.as_ref() else {
                tracing::info!(path = %conflict.path, handler, "§5.3: a merge serving no caller does not delegate — conflict entity");
                return None;
            };
            if !entity_capability::check_permission(
                "merge",
                handler,
                &self.local_peer_id,
                None,
                principal,
                &self.local_peer_id,
            ) {
                tracing::info!(path = %conflict.path, handler, "§5.3: the caller's capability does not reach this merge handler — conflict entity");
                return None;
            }
            Some(principal.to_entity().ok()?)
        };
        let mut fields = vec![
            (
                entity_ecf::text("local"),
                entity_ecf::Value::Bytes(local.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("remote"),
                entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
            ),
        ];
        // `base` is optional (*"null if no ancestor"*): absent, never null.
        if let Some(base) = conflict.base {
            fields.push((
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(base.to_bytes().to_vec()),
            ));
        }
        let request = Entity::new(
            entity_types::TYPE_REVISION_MERGE_REQUEST,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .ok()?;
        let opts = entity_handler::ExecuteOptions {
            capability: presented,
            ..Default::default()
        };
        let response = match execute_fn(handler.to_string(), "merge".to_string(), request, opts)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(path = %conflict.path, handler, error = %e, "§5.3: the merge handler could not be reached — conflict entity");
                return None;
            }
        };
        if response.status != STATUS_OK
            || response.result.entity_type != entity_types::TYPE_REVISION_MERGE_RESPONSE
        {
            tracing::info!(path = %conflict.path, handler, status = response.status, "§5.3: the merge handler did not answer a merge-response — conflict entity");
            return None;
        }
        let (resolved, entity) = decode_merge_response(&response.result.data)?;
        let hash = entity.filter(|_| resolved)?;
        // A hash the store cannot resolve never reaches the merged tree: a
        // handler claiming a merge it cannot produce must not bind one.
        if !self.content_store.has(&hash) {
            tracing::warn!(path = %conflict.path, handler, entity = %hash, "§5.3: the merge handler resolved to an entity this peer does not hold — conflict entity");
            return None;
        }
        Some(hash)
    }
}

/// `system/revision/merge-response`'s `{resolved, entity}`; `None` when it
/// does not decode as one (*did not resolve*).
fn decode_merge_response(data: &[u8]) -> Option<(bool, Option<Hash>)> {
    let value: ciborium::Value = ciborium::from_reader(data).ok()?;
    let mut resolved = None;
    let mut entity = None;
    for (k, v) in value.as_map()? {
        match k.as_text() {
            Some("resolved") => resolved = v.as_bool(),
            Some("entity") => entity = Some(Hash::from_bytes(v.as_bytes()?).ok()?),
            _ => {}
        }
    }
    Some((resolved?, entity))
}

/// Construct a synthetic HandlerContext for an internal handler-to-handler
/// invocation (e.g., pull invoking merge). All cap/auth/identity fields are
/// inherited from the parent context; only `params` and `operation` change.
fn clone_ctx_with(parent: &HandlerContext, params: Entity, operation: String) -> HandlerContext {
    HandlerContext {
        handler_grant: parent.handler_grant.clone(),
        caller_capability: parent.caller_capability.clone(),
        // §6.8 row 1's two authorities ride along unchanged, and that is right
        // **because this is not a new dispatch**: it is the same handler, the
        // same caller and the same serve bound, with one field (`operation`)
        // rewritten. A fresh dispatch re-derives both at the seam in
        // `connection.rs`; this one must not, or `pull`'s inner `merge` would
        // lose the principal that authorized `pull`.
        principal_capability: parent.principal_capability.clone(),
        serve_bound: parent.serve_bound.clone(),
        peer_root: parent.peer_root,
        execute: parent.execute.clone(),
        params,
        pattern: parent.pattern.clone(),
        suffix: parent.suffix.clone(),
        resource_target: parent.resource_target.clone(),
        author: parent.author,
        session_peer_id: parent.session_peer_id.clone(),
        request_id: parent.request_id.clone(),
        operation,
        execute_fn: parent.execute_fn.clone(),
        included: parent.included.clone(),
        matching_grant: parent.matching_grant.clone(),
        capability_hash: parent.capability_hash,
        handler_grant_hash: parent.handler_grant_hash,
        bounds: parent.bounds.clone(),
        // PROPOSAL-CONVERGENT-MIRRORING §2.3 D4: propagate the parent's
        // external-origin flag so receiver-local-op rejection still fires
        // for inner ops dispatched from a wire-originated chain.
        is_external: parent.is_external,
        // reactive_trigger is per-dispatch (never inherited onto an onward
        // chain); a revision inner-op clone carries the parent's value
        // unchanged — neutral, since revision ops are never reactive triggers.
        reactive_trigger: parent.reactive_trigger,
        admit_carried: None,
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// Read active branch name for a prefix hash. ⛔ `Err` when the pointer
    /// cannot be READ: answered as none, a commit or merge left the branch
    /// behind its head (K-41).
    async fn read_active_branch(
        &self,
        ph: &str,
    ) -> Result<Option<String>, entity_store::StoreError> {
        let ab_path = rev_active_branch_path(&self.local_peer_id, ph);
        let Some(hash) = self.location_index.lookup(&ab_path).await? else {
            return Ok(None);
        };
        let Some(entity) = self.content_store.load(&hash).await? else {
            return Ok(None);
        };
        Ok(engine::decode_active_branch_name(&entity))
    }

    /// Look up the effective auto-version + checkout policy for a prefix.
    /// Direct O(1) lookup at `/{pid}/system/revision/{ph}/config`.
    ///
    /// `ph` is the prefix hash (call `prefix_hash(resolve_prefix(...))` first).
    ///
    /// ⛔ `Err` when the config cannot be READ: answered as none, the prefix
    /// read as not auto-versioned with the default policies (K-41).
    async fn load_prefix_config(
        &self,
        ph: &str,
    ) -> Result<Option<engine::RevisionConfig>, entity_store::StoreError> {
        let cfg_path = rev_config_path(&self.local_peer_id, ph);
        let Some(hash) = self.location_index.lookup(&cfg_path).await? else {
            return Ok(None);
        };
        Ok(self
            .content_store
            .load(&hash)
            .await?
            .and_then(|entity| engine::decode_revision_config(&entity.data)))
    }

    async fn auto_version_policy_for(
        &self,
        prefix: &str,
    ) -> Result<(bool, String), entity_store::StoreError> {
        let abs_prefix = resolve_prefix(prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        Ok(if let Some(cfg) = self.load_prefix_config(&ph).await? {
            (cfg.auto_version, cfg.checkout_under_auto_version)
        } else {
            (false, engine::DEFAULT_CHECKOUT_POLICY.to_string())
        })
    }

    /// Set the active branch name for a prefix hash. ⛔ A bind the pipeline
    /// refused is `RevError::Refused`: a checkout is not answered as on a
    /// branch it is not on.
    async fn set_active_branch(&self, ph: &str, name: &str) -> Result<(), RevError> {
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "name" => entity_ecf::text(name)
        });
        if let Ok(entity) = Entity::new("system/revision/active-branch", data) {
            if let Ok(hash) = self.content_store.put(entity) {
                let ab_path = rev_active_branch_path(&self.local_peer_id, ph);
                self.bind(&ab_path, hash).await?;
            }
        }
        Ok(())
    }

    /// Compute snapshot bindings for a prefix from the current tree (relative paths).
    ///
    /// Accepts a bare prefix (e.g., `"data/"`) — qualifies idempotently.
    async fn compute_snapshot_bindings(
        &self,
        prefix: &str,
    ) -> Result<BTreeMap<String, Hash>, RevError> {
        snapshot_bindings_from_tree(self.location_index.as_ref(), prefix, &self.local_peer_id).await
    }

    /// Get version's bindings from store via trie.
    ///
    /// Loads revision entry -> gets root hash -> flattens trie to bindings.
    ///
    /// ⛔ `RevError::Store` when the version cannot be READ (K-41); not held is
    /// the `HandlerError` it was.
    async fn get_version_bindings(
        &self,
        version_hash: Hash,
    ) -> Result<BTreeMap<String, Hash>, RevError> {
        let version_entity = self
            .content_store
            .load(&version_hash)
            .await?
            .ok_or_else(|| {
                HandlerError::Internal(format!("version entity not found: {}", version_hash))
            })?;
        let entry = decode_revision_entry(&version_entity)
            .ok_or_else(|| HandlerError::Internal("failed to decode revision entry".into()))?;

        // ⛔ Whole or refused (K-58): a partial snapshot made `checkout` unbind
        // the head's paths and answer `200`.
        Ok(
            trie::collect_all_bindings_async(self.content_store.as_ref(), entry.root)
                .await
                .map_err(entity_store::StoreError::from)?,
        )
    }

    /// ⛔ **§9.5: a binding write into the data namespace is the CALLER'S,
    /// checked per path, and one denial fails the whole operation**
    /// (G-20c-1 item 3). *"The handler MUST verify the caller's capability
    /// covers each write path, with the handler's serve bound as the ceiling,
    /// using `check_caller_path("put", path, …, "system/tree", …)` … If any
    /// path is denied, the entire operation MUST fail — no partial writes."*
    /// [`Self::apply_snapshot_diff`] wrote straight to the index with no check
    /// at all, so a caller holding revision rights could checkout, merge,
    /// cherry-pick or revert into paths it may not `put`.
    ///
    /// Every path the diff would remove or set is checked, with the filters
    /// the apply uses, BEFORE any write: a check inside the apply's loops would
    /// leave the paths ahead of the denied one written. `apply_snapshot_diff`
    /// calls this first, so no road applies unchecked; a caller that writes
    /// anything ahead of the apply (fast-forward's head) calls it before that
    /// write too. A peer-root dispatch is the owner (§6.8 row 3): no check.
    async fn authorize_snapshot_diff(
        &self,
        hctx: &HandlerContext,
        prefix: &str,
        current: &BTreeMap<String, Hash>,
        target: &BTreeMap<String, Hash>,
    ) -> Result<(), ApplyRefusal> {
        if hctx.peer_root {
            return Ok(());
        }
        let tree_prefix = self.qualify_tree_prefix(prefix);
        let marker_hash = entity_entity::canonical_deletion_marker_hash();
        let removes = current
            .keys()
            .filter(|rel| !target.contains_key(*rel) || target.get(*rel) == Some(&marker_hash));
        let sets = target
            .iter()
            .filter(|(_, h)| **h != marker_hash)
            .map(|(rel, _)| rel);
        for rel_path in removes.chain(sets) {
            let full_path = format!("{}{}", tree_prefix, rel_path);
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            if hctx
                .check_caller_path("put", &full_path, "system/tree", &self.local_peer_id)
                .is_err()
            {
                return Err(ApplyRefusal::Denied(full_path));
            }
        }
        Ok(())
    }

    /// Apply diff between current and target bindings to the tree.
    ///
    /// Accepts a bare prefix (e.g., `"data/"`) and qualifies it with `local_peer_id`
    /// for tree operations. Idempotent — already-qualified prefixes are not double-qualified.
    ///
    /// Uses the pipeline's `set_async`/`remove_async` so cascade consumers fire.
    /// Returns collected cascade warnings (207 halts where the binding still
    /// committed).  If a write is rejected (binding NOT committed), returns
    /// `Err(rejected_path)`.
    async fn apply_snapshot_diff(
        &self,
        hctx: &HandlerContext,
        prefix: &str,
        current: &BTreeMap<String, Hash>,
        target: &BTreeMap<String, Hash>,
    ) -> Result<Vec<CascadeWarning>, ApplyRefusal> {
        let tree_prefix = self.qualify_tree_prefix(prefix);
        let ctx = working_tree_ctx(hctx, &self.local_peer_id);
        let mut warnings = Vec::new();
        // EXTENSION-REVISION v3.1 §4.4.4 deletion-marker apply translation:
        // when a path's bound entity in `target` is the canonical
        // deletion marker (NATIVE-TYPE-SYSTEM §4.9), the operation MUST
        // translate the binding to a live-tree unbind. Live-tree never
        // contains marker entities.
        let marker_hash = entity_entity::canonical_deletion_marker_hash();

        // ⛔ **S-7 rev 6 (#10): a revision operation LEAVES every reserved
        // subtree as it is, in BOTH directions `[MUST]`.**
        //
        // *"A revision snapshot is not a delivery path for a statement."* A
        // marker, a withdrawal, a peer revocation, a succession, a group the
        // operator bound and a **verified signature slot** are each a statement
        // someone made, not state a branch carries — so neither loop below may
        // touch one: not the remove loop (a checkout to a version predating a
        // revocation would unbind the marker and resurrect what it revoked),
        // and not the set loop (a checkout to an older version would restore an
        // older signature slot, **displacing a verified binding**, which S-10
        // forbids outright).
        //
        // ⚠ **This was OUR A-1 ask, and arch ruled against the narrower
        // reading we offered.** We asked whether routing these writes through
        // the tree handler — which already enforces the grow-only reservation —
        // would suffice. It would not: a **merge** through the tree handler
        // binds the *other branch's* signatures, and two peers then hold
        // different slots after the same merge. The exclusion has to be here,
        // at the operation, not at the write primitive.
        // ⚠ **The test runs on the QUALIFIED path, never the relative one.**
        // These keys are relative to `prefix`, so a snapshot taken at prefix
        // `system/capability/` has the key `revocations/{hex}` — which does not
        // contain `system/capability/revocations/` and would sail through a
        // relative test. Qualifying first is what makes the exclusion total
        // over the prefix a caller may choose.
        let reserved =
            |rel: &str| entity_hash::path_is_revision_reserved(&format!("{}{}", tree_prefix, rel));

        // §9.5: every path checked before the first write (see the function).
        self.authorize_snapshot_diff(hctx, prefix, current, target)
            .await?;

        // Remove paths not in target, plus paths whose target binding
        // is the canonical deletion marker.
        for rel_path in current.keys() {
            let full_path = format!("{}{}", tree_prefix, rel_path);
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            let should_remove =
                !target.contains_key(rel_path) || target.get(rel_path) == Some(&marker_hash);
            if should_remove {
                let (_removed, cascade) = self
                    .location_index
                    .remove_async(&full_path, ctx.clone())
                    .await;
                collect_cascade_warnings(&cascade, &full_path, &mut warnings)?;
            }
        }
        // Set/update paths in target — skip deletion markers (handled above)
        // and every reserved subtree (see the note on the remove loop).
        for (rel_path, hash) in target {
            if *hash == marker_hash || reserved(rel_path) {
                continue;
            }
            let full_path = format!("{}{}", tree_prefix, rel_path);
            let cascade = self
                .location_index
                .set_async(&full_path, *hash, ctx.clone())
                .await;
            collect_cascade_warnings(&cascade, &full_path, &mut warnings)?;
        }
        Ok(warnings)
    }
}

// ---------------------------------------------------------------------------
// Shared commit logic module
// ---------------------------------------------------------------------------

/// Augment `target` bindings with the canonical deletion marker at every
/// path present in `added_relative_to` but absent from `target`. Used by
/// operations that want to turn an additive-set difference into an
/// explicit deletion signal (currently: `revert`, per EXTENSION-REVISION
/// v3.1 §4.4.4 Amendment 3). Under v3.1 absence-is-preserve semantics,
/// the standard three-way merge would interpret "target absent at P" as
/// "no opinion" and preserve `local`'s binding — defeating the
/// caller's intent. Injecting markers makes those paths explicit
/// deletion signals, routing them correctly through the merge
/// classifier's deletion-vs-entity branch.
///
/// Idempotent: re-puts the canonical marker entity (same content hash);
/// no-op if `target` already has every path `added_relative_to` has.
fn augment_bindings_with_markers(
    target: BTreeMap<String, Hash>,
    added_relative_to: &BTreeMap<String, Hash>,
    content_store: &dyn ContentStore,
) -> BTreeMap<String, Hash> {
    let mut augmented = target;
    // Find paths in added_relative_to that aren't in target.
    let any_to_add = added_relative_to.keys().any(|p| !augmented.contains_key(p));
    if !any_to_add {
        return augmented;
    }
    // Ensure the canonical marker entity is in the content store.
    let _ = content_store.put(entity_entity::canonical_deletion_marker_entity());
    let marker_hash = entity_entity::canonical_deletion_marker_hash();
    for path in added_relative_to.keys() {
        augmented.entry(path.clone()).or_insert(marker_hash);
    }
    augmented
}

pub(crate) mod commit_logic {
    use super::*;

    /// Core commit logic shared by handler and engine.
    ///
    /// Snapshots the tree at `prefix`, builds a trie, creates a revision entry,
    /// updates head and active branch pointer.
    ///
    /// `prefix` is the bare prefix for version entity storage (interop).
    /// Tree data is looked up at `{local_peer_id}/{prefix}` (peer-qualified).
    ///
    /// Returns `(version_hash, root_hash, parent)`. `parent` is the prior
    /// HEAD of the returned version entry — `None` for first commit and
    /// for dedup short-circuits when the existing HEAD entry has no
    /// parents.
    ///
    /// ⛔ **Every read is `load`, and a failed one is `RevError::Store`**
    /// (PLAN-2026-11-18-a step 3, K-41) — each was a decision: an unreadable
    /// config committed the paths it excludes, an unreadable parent dropped
    /// its deletion markers, an unreadable head wrote a duplicate version, and
    /// an unreadable active-branch pointer left the branch behind. The branch
    /// pointer is read before anything is written, so a refusal writes nothing.
    pub(crate) async fn perform_commit(
        content_store: &dyn ContentStore,
        location_index: &dyn entity_store::WritePipeline,
        prefix: &str,
        local_peer_id: &str,
    ) -> Result<(Hash, Hash, Option<Hash>), RevError> {
        let abs_prefix = crate::resolve_prefix(prefix, local_peer_id);
        let ph = crate::prefix_hash(&abs_prefix);

        let raw_bindings =
            snapshot_bindings_from_tree(location_index, prefix, local_peer_id).await?;

        // S2: apply exclude/exclude_types filters from config
        let bindings = {
            let cfg_path = crate::rev_config_path(local_peer_id, &ph);
            let config = match location_index.lookup(&cfg_path).await? {
                Some(hash) => content_store
                    .load(&hash)
                    .await?
                    .and_then(|entity| crate::engine::decode_revision_config(&entity.data)),
                None => None,
            };
            if let Some(ref cfg) = config {
                let mut filtered = BTreeMap::new();
                for (path, hash) in &raw_bindings {
                    if cfg
                        .exclude
                        .iter()
                        .any(|pat| crate::engine::glob_match(pat, path))
                    {
                        continue;
                    }
                    if !cfg.exclude_types.is_empty() {
                        // The header, not the body: a cold large body is
                        // `None` to `get`, which would read as *not excluded*.
                        if let Some(header) = content_store.header(hash) {
                            // REV-GLOB-TYPES-1: §2.4's four forms apply to the
                            // type-name subject too — `app/*` and `*-draft` both
                            // match here. This was an exact comparison, which
                            // silently ignored every patterned exclude_types
                            // entry a peer had stored.
                            if cfg
                                .exclude_types
                                .iter()
                                .any(|pat| crate::engine::glob_match(pat, &header.entity_type))
                            {
                                continue;
                            }
                        }
                    }
                    filtered.insert(path.clone(), *hash);
                }
                filtered
            } else {
                raw_bindings
            }
        };

        // Get current head as parent
        let head_path = crate::rev_head_path(local_peer_id, &ph);
        let current_head = location_index.lookup(&head_path).await?;

        // EXTENSION-REVISION v3.1 §6.1 + v3.3 D3 deletion-marker emission.
        // Every path bound in the parent version's trie MUST have an
        // explicit entry in the new version's trie: a live binding if
        // still bound, or the canonical deletion marker (NATIVE-TYPE-
        // SYSTEM §4.9) if unbound between parent and commit. Markers are
        // canonical (same hash everywhere) so deletion-vs-deletion is
        // not divergent; carry-forward is automatic via the trie's
        // content-addressed dedup. v3.3 D3: augmentation MUST run BEFORE
        // the §6.2 dedup-against-prior-head check below.
        let bindings = if let Some(parent_hash) = current_head {
            let parent_root = content_store
                .load(&parent_hash)
                .await?
                .and_then(|e| decode_revision_entry(&e))
                .map(|e| e.root);
            if let Some(root) = parent_root {
                // Whole or refused (K-58): a lost parent subtree would be
                // committed as deletions.
                let parent_bindings = trie::collect_all_bindings_async(content_store, root)
                    .await
                    .map_err(entity_store::StoreError::from)?;
                crate::augment_bindings_with_markers(bindings, &parent_bindings, content_store)
            } else {
                bindings
            }
        } else {
            bindings
        };

        // Build trie from bindings (replaces flat snapshot)
        let root_hash =
            trie::build_trie(content_store, &bindings).map_err(HandlerError::Internal)?;

        // §6.2 dedup (MUST per M4): if the current head already records this root,
        // return it without creating a redundant entry.
        if let Some(head_hash) = current_head {
            if let Some(head_entry) = content_store
                .load(&head_hash)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            {
                if head_entry.root == root_hash {
                    // `parent` field of CommitResult = the parent of the
                    // returned version entry. In the dedup path we're
                    // returning the existing HEAD, so its parent is the
                    // first entry in its `parents` list (or None).
                    let parent = head_entry.parents.first().copied();
                    return Ok((head_hash, root_hash, parent));
                }
            }
        }

        let mut parents = match current_head {
            Some(h) => vec![h],
            None => vec![],
        };
        trie::sorted_parents(&mut parents);

        let entry_data = RevisionEntryData {
            root: root_hash,
            parents,
        };
        let version_entity = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;

        // The active branch, read before anything is written.
        let ab_path = crate::rev_active_branch_path(local_peer_id, &ph);
        let active_branch = match location_index.lookup(&ab_path).await? {
            Some(ab_hash) => content_store
                .load(&ab_hash)
                .await?
                .and_then(|ab_entity| crate::engine::decode_active_branch_name(&ab_entity)),
            None => None,
        };

        let version_hash = content_store
            .put(version_entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // Update head. ⛔ A head or branch bind the pipeline refused is that
        // refusal's answer, never a commit reported that no head names.
        let cascade = location_index
            .set_async(&head_path, version_hash, ExecutionContext::default())
            .await;
        committed(&cascade, "system/revision:commit: the head")?;

        // Update active branch pointer if one exists (read above).
        if let Some(branch_name) = active_branch {
            let branch_path = crate::rev_branch_path(local_peer_id, &ph, &branch_name);
            let cascade = location_index
                .set_async(&branch_path, version_hash, ExecutionContext::default())
                .await;
            committed(&cascade, "system/revision:commit: the branch")?;
        }

        Ok((version_hash, root_hash, current_head))
    }
}

// ---------------------------------------------------------------------------
// Param decoders
// ---------------------------------------------------------------------------

fn decode_commit_params(data: &[u8]) -> Result<String, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;

    for (k, v) in map {
        if let Some("prefix") = k.as_text() {
            prefix = v.as_text().map(|s| s.to_string());
        }
    }

    prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))
}

/// Decoded `system/revision/fetch-params` (also used by `pull`, §4.4.8).
///
/// Per EXTENSION-REVISION §4.1 spec line 558, both `fetch` and `pull`
/// consume this type. The `remote` field is consumed by `pull` (§4.4.8)
/// to identify the peer to pull from; `fetch` itself ignores it — the
/// remote is implicit in the EXECUTE target URI for plain fetch.
struct FetchParams {
    prefix: String,
    remote_prefix: Option<String>,
    remote: Option<String>,
    since: Option<Hash>,
    depth: Option<usize>,
}

fn decode_fetch_params(data: &[u8]) -> Result<FetchParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut remote_prefix = None;
    let mut remote = None;
    let mut since = None;
    let mut depth = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("remote_prefix") => remote_prefix = v.as_text().map(|s| s.to_string()),
            Some("remote") => remote = v.as_text().map(|s| s.to_string()),
            Some("since") => {
                if let ciborium::Value::Bytes(b) = v {
                    since = Hash::from_bytes(b).ok();
                }
            }
            Some("depth") | Some("limit") => {
                depth = v.as_integer().map(|i| i128::from(i) as usize);
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok(FetchParams {
        prefix,
        remote_prefix,
        remote,
        since,
        depth,
    })
}

/// `system/revision/pull-params` (H-7, §3c.3 item 1): every field of
/// `fetch-params` with the same meaning — read by the one fetch-params decoder,
/// so the two cannot drift — plus the per-call `strategy` and
/// `deletion_resolution`, returned as received for `pull` to validate and
/// forward. A `fetch-params` entity decodes here with both absent.
fn decode_pull_params(
    data: &[u8],
) -> Result<(FetchParams, Option<String>, Option<String>), HandlerError> {
    let fetch = decode_fetch_params(data)?;
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;
    let mut strategy = None;
    let mut deletion_resolution = None;
    for (k, v) in map {
        match k.as_text() {
            Some("strategy") => strategy = Some(per_call_text(v, "strategy")?),
            Some("deletion_resolution") => {
                deletion_resolution = Some(per_call_text(v, "deletion_resolution")?)
            }
            _ => {}
        }
    }
    Ok((fetch, strategy, deletion_resolution))
}

/// `system/revision/log-params` (§4.4.2): `prefix`, optional `limit`, optional
/// `start_at`.
///
/// **`start_at`, never `since`.** The two operations that carried the name
/// `since` meant opposite directions with it, and their result sets are not
/// off-by-one — they are disjoint: `fetch(since: v2)` returns `[v3]` (newer
/// than the anchor, exclusive — a watermark), `log(since: v2)` returned
/// `[v2, v1]` (older, inclusive — a cursor). Both readings are right for their
/// own operation, so the collision is removed rather than adjudicated:
/// `fetch` keeps `since` (§4.4.6), `log` takes `start_at`, an INCLUSIVE anchor
/// that walks toward older versions.
///
/// A stray `since` on `log` is a **400**, not a silently-ignored key — there is
/// no installed base to migrate, and ignoring it would answer a watermark
/// question with a cursor's disjoint result set. §4.4.2: *"Implementations MUST
/// NOT accept `since` on `log`."*
fn decode_log_params(data: &[u8]) -> Result<(String, Option<usize>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut limit = None;
    let mut start_at = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("limit") | Some("depth") => {
                limit = v.as_integer().map(|i| i128::from(i) as usize);
            }
            Some("start_at") => {
                if let ciborium::Value::Bytes(b) = v {
                    start_at = Hash::from_bytes(b).ok();
                }
            }
            Some("since") => {
                return Err(HandlerError::InvalidParams(
                    "log does not accept 'since'; use 'start_at' (an inclusive anchor that \
                     walks toward older versions)"
                        .into(),
                ));
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok((prefix, limit, start_at))
}

/// `system/revision/fetch-params` as consumed by the local `fetch` walk
/// (§4.4.6): `prefix`, optional `depth`/`limit`, optional `since`.
///
/// `fetch` keeps `since` — an EXCLUSIVE watermark ("I have up to v2, send what
/// I lack"), which is why it stops the walk rather than anchoring it. It shared
/// `decode_log_params` until `log` was renamed; the two are separate decoders
/// now precisely because one field name meaning two directions is the defect
/// §4.4.2 removed.
fn decode_fetch_walk_params(
    data: &[u8],
) -> Result<(String, Option<usize>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut depth = None;
    let mut since = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("limit") | Some("depth") => {
                depth = v.as_integer().map(|i| i128::from(i) as usize);
            }
            Some("since") => {
                if let ciborium::Value::Bytes(b) = v {
                    since = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok((prefix, depth, since))
}

fn decode_prefix_only(data: &[u8]) -> Result<String, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    for (k, v) in map {
        if k.as_text() == Some("prefix") {
            if let Some(s) = v.as_text() {
                return Ok(s.to_string());
            }
        }
    }
    Err(HandlerError::InvalidParams("missing 'prefix'".into()))
}

/// `system/revision/ancestor-params`: `{prefix, version_a, version_b}`, all
/// three required. ⚠ **`prefix` is new** (A-67 DRAFT 3 §12.2, G-20a-3; kept by
/// Amendment 1 §13.1 as *"a breaking change"*): it names the history both
/// versions are admitted in. An absent or empty one is `400 invalid_params`.
fn decode_ancestor_params(data: &[u8]) -> Result<(String, Hash, Hash), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut a = None;
    let mut b = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("version_a") => {
                if let ciborium::Value::Bytes(bytes) = v {
                    a = Hash::from_bytes(bytes).ok();
                }
            }
            Some("version_b") => {
                if let ciborium::Value::Bytes(bytes) = v {
                    b = Hash::from_bytes(bytes).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix
        .filter(|p| !p.is_empty())
        .ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let a = a.ok_or_else(|| HandlerError::InvalidParams("missing 'version_a'".into()))?;
    let b = b.ok_or_else(|| HandlerError::InvalidParams("missing 'version_b'".into()))?;
    Ok((prefix, a, b))
}

fn decode_branch_params(
    data: &[u8],
) -> Result<(String, String, Option<String>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut action = None;
    let mut name = None;
    let mut from = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("from") => {
                if let ciborium::Value::Bytes(b) = v {
                    from = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let action = action.ok_or_else(|| HandlerError::InvalidParams("missing 'action'".into()))?;
    Ok((prefix, action, name, from))
}

fn decode_tag_params(
    data: &[u8],
) -> Result<(String, String, Option<String>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut action = None;
    let mut name = None;
    let mut version = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("version") => {
                if let ciborium::Value::Bytes(b) = v {
                    version = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let action = action.ok_or_else(|| HandlerError::InvalidParams("missing 'action'".into()))?;
    Ok((prefix, action, name, version))
}

fn decode_checkout_params(
    data: &[u8],
) -> Result<(String, Option<String>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut branch = None;
    let mut version = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("branch") => branch = v.as_text().map(|s| s.to_string()),
            Some("version") => {
                if let ciborium::Value::Bytes(b) = v {
                    version = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok((prefix, branch, version))
}

/// Decoded merge parameters.
struct MergeParams {
    prefix: String,
    remote_version: Hash,
    strategy: Option<String>,
    /// H-7 (§3c.3 item 2): the delete-against-edit half of a per-call rule.
    deletion_resolution: Option<String>,
    dry_run: bool,
    merge_order: Option<String>,
}

fn decode_merge_params(data: &[u8]) -> Result<MergeParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut remote_version = None;
    let mut strategy = None;
    let mut deletion_resolution = None;
    let mut dry_run = false;
    let mut merge_order = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("remote_version") => {
                if let ciborium::Value::Bytes(b) = v {
                    remote_version = Hash::from_bytes(b).ok();
                }
            }
            Some("strategy") => strategy = Some(per_call_text(v, "strategy")?),
            Some("deletion_resolution") => {
                deletion_resolution = Some(per_call_text(v, "deletion_resolution")?)
            }
            Some("dry_run") => dry_run = v.as_bool().unwrap_or(false),
            Some("merge_order") => merge_order = v.as_text().map(|s| s.to_string()),
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let remote_version = remote_version
        .ok_or_else(|| HandlerError::InvalidParams("missing 'remote_version'".into()))?;
    Ok(MergeParams {
        prefix,
        remote_version,
        strategy,
        deletion_resolution,
        dry_run,
        merge_order,
    })
}

/// A per-call rule member (H-7) is a `primitive/string`. Any other CBOR type is
/// a malformed member, `400 invalid_params` — never read as absent, which would
/// resolve the merge by the cascade the caller asked to override.
fn per_call_text(v: &ciborium::Value, member: &str) -> Result<String, HandlerError> {
    v.as_text()
        .map(|s| s.to_string())
        .ok_or_else(|| HandlerError::InvalidParams(format!("'{member}' must be a string")))
}

/// §3c.3 item 4, as `merge` and `pull` answer it: a per-call rule outside
/// §2.3's tables is `400 invalid_strategy`. One function, called first by both
/// operations, so the refusal precedes every fetch, merge and binding.
fn per_call_rule_or_refusal(
    strategy: Option<&str>,
    deletion_resolution: Option<&str>,
) -> Result<merge::PerCallRule, Box<HandlerResult>> {
    merge::PerCallRule::from_call(strategy, deletion_resolution).map_err(|reason| {
        Box::new(error_result(
            STATUS_BAD_REQUEST,
            "invalid_strategy",
            &reason,
        ))
    })
}

fn decode_resolve_params(data: &[u8]) -> Result<(String, String, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut path = None;
    let mut resolved = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("path") => path = v.as_text().map(|s| s.to_string()),
            Some("resolved") => {
                if let ciborium::Value::Bytes(b) = v {
                    resolved = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let path = path.ok_or_else(|| HandlerError::InvalidParams("missing 'path'".into()))?;
    Ok((prefix, path, resolved))
}

fn decode_diff_params(data: &[u8]) -> Result<(String, Hash, Hash), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut base = None;
    let mut target = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("base") => {
                if let ciborium::Value::Bytes(b) = v {
                    base = Hash::from_bytes(b).ok();
                }
            }
            Some("target") => {
                if let ciborium::Value::Bytes(b) = v {
                    target = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let base = base.ok_or_else(|| HandlerError::InvalidParams("missing 'base'".into()))?;
    let target = target.ok_or_else(|| HandlerError::InvalidParams("missing 'target'".into()))?;
    Ok((prefix, base, target))
}

/// Decoded params for cherry-pick and revert: {prefix, version, parent?}
struct VersionOpParams {
    prefix: String,
    version: Hash,
    parent: Option<Hash>,
}

/// Decode params for cherry-pick and revert: {prefix, version, parent?}
fn decode_version_op_params(data: &[u8]) -> Result<VersionOpParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut version = None;
    let mut parent = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("version") => {
                if let ciborium::Value::Bytes(b) = v {
                    version = Hash::from_bytes(b).ok();
                }
            }
            Some("parent") => {
                if let ciborium::Value::Bytes(b) = v {
                    parent = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let version = version.ok_or_else(|| HandlerError::InvalidParams("missing 'version'".into()))?;
    Ok(VersionOpParams {
        prefix,
        version,
        parent,
    })
}

/// Decode params for push: {prefix, remote}
fn decode_push_params(data: &[u8]) -> Result<(String, String), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut remote = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("remote") => remote = v.as_text().map(|s| s.to_string()),
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let remote = remote.ok_or_else(|| HandlerError::InvalidParams("missing 'remote'".into()))?;
    Ok((prefix, remote))
}

/// Decode params for fetch-entities: {snapshot, hashes}
fn decode_fetch_entities_params(data: &[u8]) -> Result<(String, Hash, Vec<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut snapshot = None;
    let mut hashes = Vec::new();

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("snapshot") => {
                if let ciborium::Value::Bytes(b) = v {
                    snapshot = Hash::from_bytes(b).ok();
                }
            }
            Some("hashes") => {
                if let ciborium::Value::Array(arr) = v {
                    for item in arr {
                        if let ciborium::Value::Bytes(b) = item {
                            if let Ok(h) = Hash::from_bytes(b) {
                                hashes.push(h);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let snapshot =
        snapshot.ok_or_else(|| HandlerError::InvalidParams("missing 'snapshot'".into()))?;
    Ok((prefix, snapshot, hashes))
}

// ---------------------------------------------------------------------------
// Response builders
// ---------------------------------------------------------------------------

/// Build a `system/envelope` entity wrapping a domain result entity and its
/// included entities.  This replaces the old pattern of putting domain entities
/// directly in `HandlerResult.included`.
/// Encode an Entity as an inline CBOR value for embedding in a system/envelope.
///
/// Go's Entity struct uses `cbor.RawMessage` for data — the raw CBOR value is
/// written directly (NOT wrapped in a byte string). We must match: decode the
/// entity's data bytes back to a CBOR Value so it embeds as the native type
/// (typically a map), not as a byte string containing CBOR.
fn entity_to_inline(entity: &Entity) -> entity_ecf::Value {
    let data_value: entity_ecf::Value =
        ciborium::from_reader(entity.data.as_slice()).unwrap_or(entity_ecf::Value::Null);
    entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("content_hash"),
            entity_ecf::Value::Bytes(entity.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("data"), data_value),
        (
            entity_ecf::text("type"),
            entity_ecf::text(&entity.entity_type),
        ),
    ])
}

fn build_envelope_result(
    root: Entity,
    included: std::collections::HashMap<Hash, Entity>,
) -> Entity {
    let included_entries: Vec<_> = included
        .iter()
        .map(|(hash, entity)| {
            (
                entity_ecf::Value::Bytes(hash.to_bytes().to_vec()),
                entity_to_inline(entity),
            )
        })
        .collect();

    let mut envelope_fields = vec![(entity_ecf::text("root"), entity_to_inline(&root))];
    if !included.is_empty() {
        envelope_fields.push((
            entity_ecf::text("included"),
            entity_ecf::Value::Map(included_entries),
        ));
    }

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(envelope_fields));
    Entity::new(entity_types::TYPE_ENVELOPE, data)
        .expect("envelope entity creation should not fail")
}

/// The remote peer's error `code`, rendered for a proxy-failure message
/// (empty when the body is not a `system/protocol/error`).
///
/// R-7 extractor audit (2026-08-12): the two remote-fetch failure paths
/// reported `status=NNN` and discarded `result`, so a `403
/// capability_denied` from the far peer and a `404 not_found` read
/// identically to whoever debugs the 502 we return in their place.
fn remote_error_code(result: &Entity) -> String {
    match entity_handler::decode_error_entity(result) {
        Some((Some(code), _)) => code,
        _ => String::new(),
    }
}

/// ⛔ **A CAS refusal names no current hash** (G-20c-1 item 2's rule, at REVISION's
/// three config CAS guards). A caller allowed to write a config is not thereby
/// allowed to read the one bound there; one that may `get` the path asks
/// `system/tree:get` for it.
const CAS_CONFLICT_MESSAGE: &str = "the bound value is not the expected hash";

fn error_result(status: u32, code: &str, message: &str) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    // ENTITY-NATIVE-TYPE-SYSTEM canonical error type is `system/protocol/error`
    // (matches Go's `TypeError`). Cross-impl SDKs (Go's entitysdk/errors.go
    // and Python's analog) only read `{code, message}` from the result entity
    // when its type matches; mismatch falls back to status-default codes
    // (404→"not_found", etc), masking spec-pinned codes like `base_not_found`.
    let result = Entity::new(entity_types::TYPE_ERROR, data).unwrap();
    HandlerResult {
        status,
        result,
        included: std::collections::HashMap::new(),
    }
}

fn merge_status_result(
    status: &str,
    version: Option<Hash>,
    conflict_paths: &[String],
    merged_count: usize,
    deleted_count: usize,
    warnings: &[CascadeWarning],
) -> HandlerResult {
    let mut fields = Vec::new();

    if let Some(warnings_val) = encode_cascade_warnings(warnings) {
        fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
    }
    if !conflict_paths.is_empty() {
        fields.push((
            entity_ecf::text("conflicts"),
            entity_ecf::Value::Array(conflict_paths.iter().map(entity_ecf::text).collect()),
        ));
    }
    if deleted_count > 0 {
        fields.push((
            entity_ecf::text("deleted_count"),
            entity_ecf::integer(deleted_count as i64),
        ));
    }
    if merged_count > 0 {
        fields.push((
            entity_ecf::text("merged_count"),
            entity_ecf::integer(merged_count as i64),
        ));
    }
    fields.push((entity_ecf::text("status"), entity_ecf::text(status)));
    if let Some(h) = version {
        fields.push((
            entity_ecf::text("version"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }

    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let result = Entity::new("system/revision/merge-result", data).unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    }
}

fn push_status_result(status: &str, versions: usize) -> HandlerResult {
    let mut fields = vec![(entity_ecf::text("status"), entity_ecf::text(status))];
    if versions > 0 {
        fields.push((
            entity_ecf::text("versions"),
            entity_ecf::integer(versions as i64),
        ));
    }
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let result = Entity::new("system/revision/push-result", data).unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    }
}

// ---------------------------------------------------------------------------
// Shared free functions for tree-prefix qualification and snapshot computation
// ---------------------------------------------------------------------------

/// Qualify a bare prefix for tree data operations. Idempotent — already-qualified
/// prefixes are not double-qualified.
/// The tree prefix a revision prefix names: resolved to absolute, in whatever
/// namespace it names (H-5). Was `/{local}/` + anything not already
/// `/{local}/`-qualified, which made `"/"` into `/{local}//` and a foreign
/// `/{X}/d/` into `/{local}//{X}/d/` — so a `commit` over either listed nothing.
fn qualify_tree_prefix(prefix: &str, local_peer_id: &str) -> String {
    entity_tree::root_tracker::absolute_prefix(prefix, local_peer_id)
}

/// Compute snapshot bindings from the tree for a given prefix.
///
/// Accepts bare or qualified prefix (idempotent). Returns relative paths as keys.
/// Filters out `system/revision/*` paths.
///
/// ⛔ `RevError::Store` when the listing could not be read — never a
/// snapshot missing what it could not list (a commit that records deletions
/// nobody made).
async fn snapshot_bindings_from_tree(
    location_index: &dyn LocationIndex,
    prefix: &str,
    local_peer_id: &str,
) -> Result<BTreeMap<String, Hash>, RevError> {
    let tree_prefix = qualify_tree_prefix(prefix, local_peer_id);
    let entries = entity_store::scan_all(location_index, &tree_prefix).await?;
    let mut bindings = BTreeMap::new();
    let revision_prefix = format!("/{}/system/revision/", local_peer_id);
    for entry in entries {
        if entry.path.starts_with(&revision_prefix) {
            continue;
        }
        let relative = entry.path.strip_prefix(&tree_prefix).unwrap_or(&entry.path);
        if !relative.is_empty() {
            bindings.insert(relative.to_string(), entry.hash);
        }
    }
    Ok(bindings)
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

/// Compare ECF map keys by length-first then lexicographic (CBOR deterministic key ordering).
fn ecf_key_cmp(a: &entity_ecf::Value, b: &entity_ecf::Value) -> std::cmp::Ordering {
    let a_text = if let entity_ecf::Value::Text(s) = a {
        s.as_str()
    } else {
        ""
    };
    let b_text = if let entity_ecf::Value::Text(s) = b {
        s.as_str()
    } else {
        ""
    };
    a_text
        .len()
        .cmp(&b_text.len())
        .then_with(|| a_text.cmp(b_text))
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
    use entity_handler::HandlerContext;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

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

    fn test_ph(prefix: &str) -> String {
        prefix_hash(&resolve_prefix(prefix, &test_peer_id()))
    }

    fn make_handler(
        store: Arc<MemoryContentStore>,
        li: Arc<MemoryLocationIndex>,
    ) -> RevisionHandler {
        RevisionHandler::new(store, entity_store::Unhooked::over(li), test_peer_id())
    }

    fn make_params(prefix: &str, extra_fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
        let mut fields: Vec<_> = extra_fields
            .into_iter()
            .map(|(k, v)| (entity_ecf::text(k), v))
            .collect();
        fields.push((entity_ecf::text("prefix"), entity_ecf::text(prefix)));
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new("system/revision/params", data).unwrap()
    }

    /// The owner acting (§6.8 row 3): a peer-root dispatch takes no row-1
    /// check. For rows about a revision operation's MECHANICS, which a
    /// hand-built context with no principal would now refuse at §9.5's
    /// per-path check (`authorize_snapshot_diff`), as it should.
    fn owner_ctx(operation: &str, params: Entity) -> HandlerContext {
        let mut ctx = make_ctx(operation, params);
        ctx.peer_root = true;
        ctx
    }

    /// Arm §6.8 row 1 as the dispatcher does: `principal` as the caller's
    /// capability and REVISION's declared `max_scope` as the ceiling.
    fn arm_row1(ctx: &mut HandlerContext, mut principal: entity_capability::CapabilityToken) {
        ctx.peer_root = false;
        // Row 1 resolves the principal's granter from the envelope (PR-8): the
        // local peer here, as `test_peer_id`'s key.
        let granter = entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_entity()
            .unwrap();
        principal.granter = entity_capability::Granter::Single(granter.content_hash);
        ctx.included.insert(granter.content_hash, granter);
        ctx.serve_bound = Some(entity_capability::ServeBound::from_manifest_or_declared(
            None,
            Some(entity_capability::serve_bound_scope(
                &["system/tree"],
                &["get", "put"],
            )),
            &principal,
        ));
        ctx.principal_capability = Some(principal);
    }

    fn make_ctx(operation: &str, params: Entity) -> HandlerContext {
        let peer_id = test_peer_id();
        let qualified = format!("/{}/system/revision", peer_id);
        // Create a minimal EXECUTE entity for the context
        let exec_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "handler" => entity_ecf::text(&qualified),
            "operation" => entity_ecf::text(operation)
        });
        let execute = Entity::new("system/protocol/execute", exec_data).unwrap();

        HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute,
            params,
            pattern: qualified,
            suffix: String::new(),
            resource_target: None,
            author: Some(Hash::zero()),
            session_peer_id: None,
            request_id: "test-req".to_string(),
            operation: operation.to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        }
    }

    fn put_entity(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        path: &str,
        content: &str,
    ) -> Hash {
        let data = entity_ecf::to_ecf(&entity_ecf::text(content));
        let entity = Entity::new("test/type", data).unwrap();
        let hash = store.put(entity).unwrap();
        // Peer-qualify bare paths so they land under the test peer's tree
        // and are visible to perform_commit's snapshot_bindings_from_tree.
        let full = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}/{}", test_peer_id(), path)
        };
        li.set(&full, hash);
        hash
    }

    /// If the result is a system/envelope, unwrap to get the root entity.
    /// Otherwise return the entity as-is.
    fn unwrap_envelope(entity: &Entity) -> Entity {
        if entity.entity_type == entity_types::TYPE_ENVELOPE {
            let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
            let map = val.as_map().unwrap();
            let root = map
                .iter()
                .find(|(k, _)| k.as_text() == Some("root"))
                .unwrap()
                .1
                .as_map()
                .unwrap();
            let entity_type = root
                .iter()
                .find(|(k, _)| k.as_text() == Some("type"))
                .unwrap()
                .1
                .as_text()
                .unwrap()
                .to_string();
            let data_value = &root
                .iter()
                .find(|(k, _)| k.as_text() == Some("data"))
                .unwrap()
                .1;
            let mut buf = Vec::new();
            ciborium::into_writer(data_value, &mut buf).unwrap();
            Entity::new(&entity_type, buf).unwrap()
        } else {
            entity.clone()
        }
    }

    fn decode_result_field(entity: &Entity, field: &str) -> Option<ciborium::Value> {
        let unwrapped = unwrap_envelope(entity);
        let val: ciborium::Value = ciborium::from_reader(unwrapped.data.as_slice()).ok()?;
        let map = val.as_map()?;
        for (k, v) in map {
            if k.as_text() == Some(field) {
                return Some(v.clone());
            }
        }
        None
    }

    /// ⛔ K-41: `fetch-entities`' `missing` is *"not in content store (GC'd)"*
    /// (§4.4.7). A value held and unreadable went there, so a pull was told it
    /// was gone; it is core §3.3's `500 storage_error`.
    #[tokio::test]
    async fn fetch_entities_answers_storage_error_for_a_held_value_it_cannot_read() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = RevisionHandler::new(
            cold.clone() as Arc<dyn ContentStore>,
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        );
        let value = put_entity(cold.as_ref(), li.as_ref(), "data/foo", "unreadable");
        let committed = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(committed.status, STATUS_OK);
        let root = match decode_result_field(&committed.result, "root") {
            Some(ciborium::Value::Bytes(b)) => Hash::from_bytes(&b).unwrap(),
            other => panic!("commit root: {other:?}"),
        };
        cold.make_unreadable(value);
        let params = build_fetch_entities_params_entity("data/", root, &[value]).unwrap();
        let result = handler
            .handle(&owner_ctx("fetch-entities", params))
            .await
            .unwrap();
        assert_eq!(
            (
                result.status,
                entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c)
            ),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "a held, unreadable value was reported missing"
        );
    }

    /// A revision handler over a store whose bodies a row can make
    /// unreadable, with `data/` committed over `n` leaves: the handler, the
    /// store, the index, and the commit's root.
    async fn committed_over_cold(
        n: usize,
    ) -> (
        RevisionHandler,
        Arc<entity_store::testing::ColdBodiesStore>,
        Arc<MemoryLocationIndex>,
        Hash,
    ) {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = RevisionHandler::new(
            cold.clone() as Arc<dyn ContentStore>,
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        );
        for i in 0..n {
            put_entity(
                cold.as_ref(),
                li.as_ref(),
                &format!("data/leaf-{i:02}"),
                &format!("v0-{i}"),
            );
        }
        let root = commit_root(&handler).await;
        (handler, cold, li, root)
    }

    async fn commit_root(handler: &RevisionHandler) -> Hash {
        let committed = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(committed.status, STATUS_OK, "control: the commit lands");
        match decode_result_field(&committed.result, "root") {
            Some(ciborium::Value::Bytes(b)) => Hash::from_bytes(&b).unwrap(),
            other => panic!("commit root: {other:?}"),
        }
    }

    fn status_and_code(result: &HandlerResult) -> (u32, Option<String>) {
        (
            result.status,
            entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c),
        )
    }

    /// ⛔ Step 5 (d1), K-41: **a node of the snapshot trie `fetch-entities`
    /// validates against, held and unreadable, is `500 storage_error`.** The
    /// walk read the trie through the synchronous `get`, so the node read as
    /// absent and every hash beneath it was answered `missing` (*"not in
    /// content store"*, §4.4.7) — a pull told its values were gone.
    #[tokio::test]
    async fn fetch_entities_answers_storage_error_for_a_trie_node_it_cannot_read() {
        let (handler, cold, li, root) = committed_over_cold(3).await;
        let value = li
            .get(&format!("/{}/data/leaf-00", test_peer_id()))
            .expect("control: bound");
        let params = build_fetch_entities_params_entity("data/", root, &[value]).unwrap();
        let control = handler
            .handle(&owner_ctx("fetch-entities", params.clone()))
            .await
            .unwrap();
        assert_eq!(
            control.status, STATUS_OK,
            "control: a readable trie answers"
        );
        cold.make_unreadable(root);
        let result = handler
            .handle(&owner_ctx("fetch-entities", params))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&result),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "an unreadable trie node was read as absent"
        );
    }

    /// ⛔ Step 5 (d1), K-41: **a node of the TARGET trie `fetch-diff` walks,
    /// held and unreadable, is `500 storage_error`**, never a `200` envelope
    /// that lacks it and everything beneath it.
    #[tokio::test]
    async fn fetch_diff_answers_storage_error_for_a_target_trie_node_it_cannot_read() {
        let (handler, cold, _li, root) = committed_over_cold(3).await;
        let params = fetch_diff_params("data/", None);
        let control = handler
            .handle(&owner_ctx("fetch-diff", params.clone()))
            .await
            .unwrap();
        assert_eq!(
            control.status, STATUS_OK,
            "control: a readable trie answers"
        );
        cold.make_unreadable(root);
        let result = handler
            .handle(&owner_ctx("fetch-diff", params))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&result),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "an unreadable target node was left out of a 200 diff"
        );
    }

    /// ⛔ Step 5 (d1), K-41: **a node of the BASE version's trie, held and
    /// unreadable, is `500 storage_error`**, never a smaller *receiver
    /// already has* set answered as if the base were whole.
    #[tokio::test]
    async fn fetch_diff_answers_storage_error_for_a_base_trie_node_it_cannot_read() {
        let (handler, cold, li, base_root) = committed_over_cold(10).await;
        let base = li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .expect("control: a head");
        put_entity(cold.as_ref(), li.as_ref(), "data/leaf-05", "v1");
        let target_root = commit_root(&handler).await;
        assert_ne!(base_root, target_root, "control: the target differs");
        let params = fetch_diff_params("data/", Some(base));
        let control = handler
            .handle(&owner_ctx("fetch-diff", params.clone()))
            .await
            .unwrap();
        assert_eq!(
            control.status, STATUS_OK,
            "control: a readable base answers"
        );
        cold.make_unreadable(base_root);
        let result = handler
            .handle(&owner_ctx("fetch-diff", params))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&result),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "an unreadable base node was read as absent"
        );
    }

    #[tokio::test]
    async fn test_commit_creates_version() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Put some data in the tree
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "hello");
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "world");

        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, "system/revision/commit-result");

        // Check root is present in result (EXTENSION-REVISION §4.3.1)
        let root = decode_result_field(&result.result, "root");
        assert!(root.is_some());

        // Head should now be set
        assert!(li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .is_some());
    }

    fn make_merge_config_params(
        scope: &str,
        name: &str,
        action: &str,
        pattern: Option<&str>,
        strategy: Option<&str>,
        deletion_resolution: Option<&str>,
    ) -> Entity {
        let mut config_fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
        if let Some(p) = pattern {
            config_fields.push((entity_ecf::text("pattern"), entity_ecf::text(p)));
        }
        if let Some(s) = strategy {
            config_fields.push((entity_ecf::text("strategy"), entity_ecf::text(s)));
        }
        if let Some(dr) = deletion_resolution {
            config_fields.push((
                entity_ecf::text("deletion_resolution"),
                entity_ecf::text(dr),
            ));
        }
        let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("scope"), entity_ecf::text(scope)),
            (entity_ecf::text("name"), entity_ecf::text(name)),
            (entity_ecf::text("action"), entity_ecf::text(action)),
        ];
        if action == "set" {
            fields.push((
                entity_ecf::text("config"),
                entity_ecf::Value::Map(config_fields),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new("system/revision/merge-config-params", data).unwrap()
    }

    #[tokio::test]
    async fn merge_config_set_rejects_deletion_resolution_lww() {
        // EXTENSION-REVISION v3.1 §2.3: `deletion_resolution: lww` MUST be
        // rejected at config-write time with `invalid_strategy`.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params = make_merge_config_params(
            "path",
            "test",
            "set",
            Some("*"),
            Some("three-way"),
            Some("lww"),
        );
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST, "lww must be rejected");
        // The error entity carries the canonical `invalid_strategy` code.
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let code = map
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert_eq!(code, "invalid_strategy");
        // Binding MUST NOT have landed.
        let path = format!("/{}/system/revision/config/merge/path/test", test_peer_id());
        assert!(
            li.get(&path).is_none(),
            "rejected config MUST NOT be bound at the merge-config path"
        );
    }

    /// ⛔ **A config CAS conflict names no current hash** (G-20c-1 item 2's
    /// rule): `config` set, `config` delete and `merge-config` each answer `409`
    /// with the bound hash nowhere in the response, raw or as text.
    #[tokio::test]
    async fn a_config_cas_conflict_names_no_current_hash() {
        let wrong = Hash::compute("t", b"not the bound one");
        let with_expected = |e: Entity| -> Entity {
            let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let ciborium::Value::Map(mut fields) = v else {
                panic!("map")
            };
            fields.push((
                ciborium::Value::Text("expected_hash".into()),
                ciborium::Value::Bytes(wrong.to_bytes().to_vec()),
            ));
            let mut data = Vec::new();
            ciborium::into_writer(&ciborium::Value::Map(fields), &mut data).unwrap();
            Entity::new(&e.entity_type, data).unwrap()
        };
        let leaks = |r: &HandlerResult, bound: &Hash| -> bool {
            let bytes = &r.result.data;
            let raw = bound.to_bytes();
            bytes.windows(raw.len()).any(|w| w == raw.as_slice())
                || String::from_utf8_lossy(bytes).contains(&bound.to_hex())
                || String::from_utf8_lossy(bytes).contains(&format!("{:?}", bound))
        };
        let peer = test_peer_id();

        // config: set, then set and delete against a stale expected hash.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params("p", "set", Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let bound = li
            .get(&rev_config_path(&peer, &test_ph("project/")))
            .expect("bound");
        for action in ["set", "delete"] {
            // `delete` names its config by `prefix` (H-2), under the label.
            let p = if action == "set" {
                config_params("p", action, Some("project/"))
            } else {
                config_params_at("p", action, None, Some("project/"))
            };
            let r = handler
                .handle(&owner_ctx("config", with_expected(p)))
                .await
                .unwrap();
            assert_eq!(
                (r.status, error_code_of(&r).as_str()),
                (409, "config/concurrent-modification"),
                "config {action}"
            );
            assert!(
                !leaks(&r, &bound),
                "config {action}: the 409 named the bound hash"
            );
            assert_eq!(
                li.get(&rev_config_path(&peer, &test_ph("project/"))),
                Some(bound),
                "nothing moved"
            );
        }

        // merge-config: set, then set against a stale expected hash.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let set =
            || make_merge_config_params("path", "test", "set", Some("*"), Some("three-way"), None);
        let r = handler
            .handle(&owner_ctx("merge-config", set()))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let path = format!("/{}/system/revision/config/merge/path/test", peer);
        let bound = li.get(&path).expect("bound");
        let r = handler
            .handle(&owner_ctx("merge-config", with_expected(set())))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code_of(&r).as_str()),
            (409, "stale_expected_hash")
        );
        assert!(
            !leaks(&r, &bound),
            "merge-config: the 409 named the bound hash"
        );
        assert_eq!(li.get(&path), Some(bound), "nothing moved");
    }

    /// Extract the `code` field of an error-entity result.
    fn error_code_of(result: &HandlerResult) -> String {
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        v.as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    }

    /// `MERGE-PATTERN-REJECT-1` (§4.4.18 **V7**, `[MUST, v3.12]`) — a
    /// path-scoped `pattern` outside §2.4's four forms is
    /// `400 config/invalid-merge-pattern` and **no binding lands**.
    ///
    /// This is V6's rule at V7's site, and the load-bearing half of the
    /// grammar: a peer that drops `**` from its *matcher* and a peer that
    /// rejects `**` at config *write* are indistinguishable until a config
    /// carries one — and then the two disagree about which strategy resolves
    /// a conflict, which decides the merged bytes, which are the version
    /// `root`.
    #[tokio::test]
    async fn merge_pattern_reject_1_rejects_patterns_outside_the_four_forms() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        for bad in ["**", "a/**/b", "a*b", "*a*"] {
            let params = make_merge_config_params(
                "path",
                "reject-me",
                "set",
                Some(bad),
                Some("three-way"),
                None,
            );
            let ctx = owner_ctx("merge-config", params);
            let result = handler.handle(&ctx).await.unwrap();
            assert_eq!(result.status, STATUS_BAD_REQUEST, "pattern {bad:?}");
            assert_eq!(
                error_code_of(&result),
                "config/invalid-merge-pattern",
                "pattern {bad:?}"
            );
            let path = format!(
                "/{}/system/revision/config/merge/path/reject-me",
                test_peer_id()
            );
            assert!(li.get(&path).is_none(), "no binding may land for {bad:?}");
        }

        // Control (required) — a rejection row without its acceptance control
        // passes trivially against a peer that rejects everything
        // (GUIDE-CONFORMANCE §2.4a).
        let params = make_merge_config_params(
            "path",
            "accept-me",
            "set",
            Some("docs/*"),
            Some("three-way"),
            None,
        );
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, entity_handler::STATUS_OK, "control accepted");
        let path = format!(
            "/{}/system/revision/config/merge/path/accept-me",
            test_peer_id()
        );
        assert!(li.get(&path).is_some(), "control config MUST bind");
    }

    /// V7's `scope: "path"` guard is not decoration: a **type**-scoped config
    /// is keyed by the type name in its tree path and carries no `pattern` at
    /// all, so running the pattern rule against it would refuse the canonical
    /// shape. This is the same shape `find_merge_strategy` got wrong once in
    /// the other direction, by *requiring* `pattern` on the type-scoped read
    /// path and thereby skipping Step 1 entirely.
    #[tokio::test]
    async fn merge_pattern_v7_does_not_bind_type_scoped_configs() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params =
            make_merge_config_params("type", "app/doc", "set", None, Some("three-way"), None);
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status,
            entity_handler::STATUS_OK,
            "a type-scoped config carries no pattern and MUST still be accepted"
        );
    }

    #[tokio::test]
    async fn merge_config_set_rejects_deletion_resolution_keep_both() {
        // EXTENSION-REVISION v3.1 §2.3: `deletion_resolution: keep-both` MUST
        // be rejected at config-write time.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params = make_merge_config_params(
            "path",
            "test",
            "set",
            Some("*"),
            Some("three-way"),
            Some("keep-both"),
        );
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let code = map
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert_eq!(code, "invalid_strategy");
    }

    #[tokio::test]
    async fn merge_config_set_accepts_valid_deletion_resolution() {
        // Valid values (`preserve-on-conflict`, `deletion-wins`,
        // `three-way-fallthrough`, `deterministic`) MUST be accepted.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        for dr in [
            "preserve-on-conflict",
            "deletion-wins",
            "three-way-fallthrough",
            "deterministic",
        ] {
            let params = make_merge_config_params(
                "path",
                "test",
                "set",
                Some("*"),
                Some("three-way"),
                Some(dr),
            );
            let ctx = owner_ctx("merge-config", params);
            let result = handler.handle(&ctx).await.unwrap();
            assert_eq!(
                result.status, STATUS_OK,
                "deletion_resolution={:?} MUST be accepted",
                dr
            );
        }
        // Binding is present at the canonical path.
        let path = format!("/{}/system/revision/config/merge/path/test", test_peer_id());
        assert!(li.get(&path).is_some());
    }

    /// Build merge-config params carrying the sentinel's companion `handler`
    /// field, which `make_merge_config_params` does not model.
    fn make_handler_config_params(name: &str, handler: Option<&str>) -> Entity {
        let mut config_fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("pattern"), entity_ecf::text(name)),
            (entity_ecf::text("strategy"), entity_ecf::text("handler")),
        ];
        if let Some(h) = handler {
            config_fields.push((entity_ecf::text("handler"), entity_ecf::text(h)));
        }
        let fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("scope"), entity_ecf::text("path")),
            (entity_ecf::text("name"), entity_ecf::text(name)),
            (entity_ecf::text("action"), entity_ecf::text("set")),
            (
                entity_ecf::text("config"),
                entity_ecf::Value::Map(config_fields),
            ),
        ];
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new("system/revision/merge-config-params", data).unwrap()
    }

    #[tokio::test]
    async fn merge_config_rejects_handler_sentinel_without_companion_path() {
        // EXTENSION-REVISION §2.3 (corrected v3.9): `strategy: "handler"` is
        // the sentinel; the companion `handler` field carries the target. A
        // sentinel with no target can never dispatch, so accepting it defers
        // the misconfiguration to some later merge on an unrelated path
        // instead of reporting it at the write that caused it.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let ctx = owner_ctx("merge-config", make_handler_config_params("nopath", None));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_BAD_REQUEST,
            "sentinel without its companion path MUST be rejected at config-write time"
        );
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert_eq!(code, "invalid_strategy");
        let path = format!(
            "/{}/system/revision/config/merge/path/nopath",
            test_peer_id()
        );
        assert!(li.get(&path).is_none(), "rejected config MUST NOT be bound");
    }

    #[tokio::test]
    async fn merge_config_accepts_handler_sentinel_with_companion_path() {
        // The control for the row above: the same write with the companion
        // field present MUST be accepted, so the rejection is attributable to
        // the missing path and not to the sentinel itself.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let ctx = owner_ctx(
            "merge-config",
            make_handler_config_params("withpath", Some("app/merge/text")),
        );
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let path = format!(
            "/{}/system/revision/config/merge/path/withpath",
            test_peer_id()
        );
        assert!(li.get(&path).is_some(), "valid sentinel config must land");
    }

    #[tokio::test]
    async fn commit_emits_deletion_marker_for_unbound_paths() {
        // EXTENSION-REVISION v3.1 §6.1: every path bound in the parent
        // version's trie MUST appear in the new version's trie — either
        // as a live binding or as the canonical deletion marker. The
        // marker entity is the canonical zero-field
        // `system/deletion-marker` (NATIVE-TYPE-SYSTEM §4.9).
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Commit v1 with two paths bound.
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1-foo");
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "v1-bar");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        handler.handle(&ctx).await.unwrap();
        let v1_head = li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .expect("v1 head bound");

        // Unbind foo in the live tree. Commit v2.
        li.remove(&format!("/{}/data/foo", test_peer_id()));
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        handler.handle(&ctx).await.unwrap();
        let v2_head = li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .expect("v2 head bound");
        assert_ne!(v1_head, v2_head, "v2 must be a distinct version");

        // The v2 trie MUST bind the unbound path to the canonical
        // deletion marker hash (relative paths; the trie is built from
        // bindings stripped of the prefix).
        let v2_bindings = handler
            .get_version_bindings(v2_head)
            .await
            .expect("v2 bindings");
        let marker = entity_entity::canonical_deletion_marker_hash();
        assert_eq!(
            v2_bindings.get("foo").copied(),
            Some(marker),
            "v2 trie MUST carry the deletion marker at the unbound path",
        );
        // `bar` still bound — must have its real entity hash, not a marker.
        let bar_hash = v2_bindings.get("bar").copied().expect("bar bound");
        assert_ne!(bar_hash, marker, "still-bound path must not carry a marker");
    }

    #[tokio::test]
    async fn test_commit_log_roundtrip() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Log should show 2 versions
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("log", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let versions = decode_result_field(&result.result, "versions").unwrap();
        if let ciborium::Value::Array(arr) = versions {
            assert_eq!(arr.len(), 2);
        } else {
            panic!("versions should be array");
        }
    }

    /// §4.4.2 — `start_at` is an INCLUSIVE anchor: the walk begins AT it and
    /// moves toward older versions. Over v1→v2→v3, `log(start_at: v2)` returns
    /// `[v2, v1]` — not `[v3]` (the exclusive-floor reading the old `since`
    /// gave, which is `fetch`'s watermark) and not `[v3, v2]` (head-anchored
    /// with an inclusive floor).
    #[tokio::test]
    async fn log_start_at_is_an_inclusive_anchor_walking_older() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        let mut versions = Vec::new();
        for content in ["v1", "v2", "v3"] {
            put_entity(store.as_ref(), li.as_ref(), "data/foo", content);
            let ctx = owner_ctx("commit", make_params("data/", vec![]));
            let r = handler.handle(&ctx).await.unwrap();
            let ciborium::Value::Bytes(b) = decode_result_field(&r.result, "version").unwrap()
            else {
                panic!("version is bytes")
            };
            versions.push(Hash::from_bytes(&b).unwrap());
        }

        let params = make_params(
            "data/",
            vec![(
                "start_at",
                ciborium::Value::Bytes(versions[1].to_bytes().to_vec()),
            )],
        );
        let result = handler.handle(&owner_ctx("log", params)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let ciborium::Value::Array(arr) = decode_result_field(&result.result, "versions").unwrap()
        else {
            panic!("versions is an array")
        };
        let walked: Vec<Hash> = arr
            .iter()
            .map(|v| {
                let ciborium::Value::Bytes(b) = v else {
                    panic!("hash bytes")
                };
                Hash::from_bytes(b).unwrap()
            })
            .collect();
        assert_eq!(
            walked,
            vec![versions[1], versions[0]],
            "start_at: v2 over v1→v2→v3 must return [v2, v1] — the anchor first, then older"
        );
    }

    /// The other half of §4.4.2: *"Implementations MUST NOT accept `since` on
    /// `log`."* A stray `since` is a 400, not a key we silently ignore into the
    /// opposite direction's answer.
    #[tokio::test]
    async fn log_refuses_since_it_is_fetchs_watermark() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let ciborium::Value::Bytes(v1) = decode_result_field(&r.result, "version").unwrap() else {
            panic!("version is bytes")
        };

        let params = make_params("data/", vec![("since", ciborium::Value::Bytes(v1))]);
        match handler.handle(&owner_ctx("log", params)).await {
            Err(HandlerError::InvalidParams(m)) => assert!(
                m.contains("start_at"),
                "the refusal must name the field that replaced it: {m}"
            ),
            Err(other) => panic!("expected invalid_params, got {other:?}"),
            Ok(_) => panic!("`since` on log must be refused, not silently ignored"),
        }
    }

    /// `fetch` keeps `since` — the exclusive watermark. The two decoders were
    /// one function until the rename; this pins that the split did not take
    /// `since` away from the operation that owns it.
    #[tokio::test]
    async fn fetch_still_takes_since() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let ciborium::Value::Bytes(v1) = decode_result_field(&r.result, "version").unwrap() else {
            panic!("version is bytes")
        };
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        let params = make_params("data/", vec![("since", ciborium::Value::Bytes(v1))]);
        let result = handler.handle(&owner_ctx("fetch", params)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let ciborium::Value::Array(arr) = decode_result_field(&result.result, "versions").unwrap()
        else {
            panic!("versions is an array")
        };
        assert_eq!(
            arr.len(),
            1,
            "fetch(since: v1) walks from head and stops AT v1 — the watermark is exclusive"
        );
    }

    #[tokio::test]
    async fn test_status_no_versions() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("status", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let conflicts = decode_result_field(&result.result, "conflicts").unwrap();
        assert_eq!(i128::from(conflicts.as_integer().unwrap()), 0);
    }

    #[tokio::test]
    async fn test_find_ancestor() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Create two commits
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1_bytes = decode_result_field(&r1.result, "version").unwrap();
        let v1 = if let ciborium::Value::Bytes(b) = v1_bytes {
            Hash::from_bytes(&b).unwrap()
        } else {
            panic!("expected bytes")
        };

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2_bytes = decode_result_field(&r2.result, "version").unwrap();
        let v2 = if let ciborium::Value::Bytes(b) = v2_bytes {
            Hash::from_bytes(&b).unwrap()
        } else {
            panic!("expected bytes")
        };

        // Find ancestor should return v1. `prefix` names the history both
        // versions are admitted in (A-67 §12.2, G-20a-3).
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version_a"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("version_b"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/ancestor-params", params_data).unwrap();
        let ctx = owner_ctx("find-ancestor", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let ancestor = decode_result_field(&result.result, "ancestor");
        assert!(ancestor.is_some());
    }

    #[tokio::test]
    async fn test_branch_create_list_delete() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Create a commit first
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "content");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Create branch
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("feature")),
            ],
        );
        let ctx = owner_ctx("branch", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // List branches
        let params = make_params("data/", vec![("action", entity_ecf::text("list"))]);
        let ctx = owner_ctx("branch", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let branches = decode_result_field(&result.result, "branches").unwrap();
        if let ciborium::Value::Map(m) = branches {
            assert!(!m.is_empty());
        }

        // Delete branch
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("delete")),
                ("name", entity_ecf::text("feature")),
            ],
        );
        let ctx = owner_ctx("branch", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn test_tag_immutability() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "content");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Create tag
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("v1.0")),
            ],
        );
        let ctx = owner_ctx("tag", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // Try to create same tag again — should fail with 409
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("v1.0")),
            ],
        );
        let ctx = owner_ctx("tag", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
    }

    #[tokio::test]
    async fn test_checkout_branch() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Setup: commit v1, create branch, commit v2 on main
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Create a branch at current head
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("feature")),
            ],
        );
        let ctx = owner_ctx("branch", params);
        handler.handle(&ctx).await.unwrap();

        // Modify and commit again
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Checkout the feature branch (should revert data/foo to v1)
        let params = make_params("data/", vec![("branch", entity_ecf::text("feature"))]);
        let ctx = owner_ctx("checkout", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    // -----------------------------------------------------------------------
    // Pull (§4.4.8) — precondition checks, plus the outcomes reachable with a
    // stub `execute_fn`.
    //
    // **This block used to say "End-to-end behavior requires a wire-connected
    // remote peer and is exercised by the cross-impl probe," and that sentence
    // cost us a shipped defect.** It was true and it was load-bearing: it read
    // as a reason not to try, so every row here drove a *precondition* failure
    // and the whole path past the outbound dispatch had no coverage — which is
    // where §4.4.8's `remote_empty` answered 500 for as long as pull has
    // existed, under a green `revision 103P/0F`. The named substitute did not
    // exist either; no probe drove that branch at any seat.
    //
    // A stub `execute_fn` returning the envelope a remote would send reaches
    // these branches in ~15 lines (see the `remote_empty` row). What genuinely
    // needs a live peer is the multi-round trie walk; say *that*, and name the
    // branch, rather than deferring the whole operation.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_pull_missing_remote_returns_400() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        // Pull with only a prefix, no remote — MUST reject 400 invalid_params.
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("pull", params);
        let result = handler.handle(&ctx).await.unwrap();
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
        assert_eq!(code, "invalid_params");
    }

    #[tokio::test]
    async fn test_pull_no_execute_fn_returns_500() {
        // The test ctx has execute_fn=None. With remote set, pull MUST
        // surface this as 500 internal_error (handler context missing
        // execute_fn). Production wiring always provides one.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params = make_params("data/", vec![("remote", entity_ecf::text("bogus-peer-id"))]);
        let ctx = owner_ctx("pull", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_INTERNAL_ERROR);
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
        assert_eq!(code, "internal_error");
    }

    /// §4.4.8 `[MUST]` (REVISION v3.13) — **an empty remote is a result, not an
    /// error.** A remote whose head at the prefix is the zero hash makes `pull`
    /// answer `200` with `merge-result.status = "remote_empty"` and `version`
    /// absent; it MUST NOT be a `500`.
    ///
    /// We shipped the 500 — and the reason it survived is written two tests up:
    /// *"End-to-end behavior requires a wire-connected remote peer."* Every pull
    /// row here drove a **precondition** failure, so the one branch past the
    /// dispatch had no row at all, and core-go's cross-impl read of our tree
    /// reported no `500 remote_empty` site existed. It did. What it took to
    /// reach the branch is a stub `execute_fn` returning the envelope a remote
    /// with nothing to send would return — cheaper than the comment implies, and
    /// the comment is why nobody tried.
    ///
    /// Mutation: restore the `error_result(STATUS_INTERNAL_ERROR,
    /// "remote_empty", …)` → RED on the status.
    #[tokio::test]
    async fn pull_against_an_empty_remote_is_200_remote_empty_not_500() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // What a remote with no versions at the prefix sends back: an envelope
        // whose root is a fetch-result carrying the ZERO head. Driving the zero
        // hash specifically, not an absent `head` — the spec names the zero
        // head, and the two reach the same arm for different reasons.
        let empty_fetch_envelope = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "root" => entity_ecf::cbor_map! {
                "type" => entity_ecf::text("system/revision/fetch-result"),
                "data" => entity_ecf::cbor_map! {
                    "head" => ciborium::Value::Bytes(Hash::zero().to_bytes().to_vec())
                }
            }
        });
        let envelope = Entity::new(entity_types::TYPE_ENVELOPE, empty_fetch_envelope).unwrap();
        let execute_fn: entity_handler::ExecuteFn =
            std::sync::Arc::new(move |_handler, _op, _params, _opts| {
                let envelope = envelope.clone();
                Box::pin(async move {
                    Ok(HandlerResult {
                        status: STATUS_OK,
                        result: envelope,
                        included: std::collections::HashMap::new(),
                    })
                })
            });

        let params = make_params(
            "data/",
            vec![("remote", entity_ecf::text("remote-peer-id"))],
        );
        let mut ctx = owner_ctx("pull", params);
        ctx.execute_fn = Some(execute_fn);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "an empty remote is an outcome the declared result type can carry; \
             answering 500 tells the caller our machinery broke when the honest \
             answer is that the remote has nothing to send"
        );
        assert_eq!(
            result.result.entity_type, "system/revision/merge-result",
            "the outcome rides the declared result type, not an error entity"
        );
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let fields = val.as_map().unwrap();
        let status = fields
            .iter()
            .find(|(k, _)| k.as_text() == Some("status"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(status, Some("remote_empty"));
        assert!(
            !fields.iter().any(|(k, _)| k.as_text() == Some("version")),
            "§4.4.8 — `version` is absent for an outcome that produces no merge"
        );
    }

    #[tokio::test]
    async fn test_pull_advertised_in_operations() {
        // Regression guard for the spec dispatch advertisement —
        // CLAUDE.md "implement the spec literally" and EXTENSION-REVISION
        // §4.4.8 require `pull` to be a recognized operation.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        assert!(handler.operations().contains(&"pull"));
    }

    #[tokio::test]
    async fn test_diff_between_versions() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Commit v1
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // Commit v2
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "new");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Diff
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/diff-params", params_data).unwrap();
        let ctx = owner_ctx("diff", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, "system/tree/diff");
    }

    #[tokio::test]
    async fn test_cherry_pick() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1: base
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "base");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // v2: add bar
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "bar_content");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // v3: change foo (forget bar for now, but it's still there)
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "modified");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Cherry-pick v2 (should be a no-op merge since bar is already there)
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/cherry-pick-params", params_data).unwrap();
        let ctx = owner_ctx("cherry-pick", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn test_revert() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1: foo=original
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "original");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // v2: foo=changed
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "changed");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Revert v2
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/revert-params", params_data).unwrap();
        let ctx = owner_ctx("revert", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn revert_unbinds_file_added_by_target_version() {
        // EXTENSION-REVISION v3.1 §4.4.4 Amendment 3 — version-
        // transcription apply MUST translate marker bindings to
        // live-tree unbinds. The validator vector `revert_file_removed`
        // commits v2 that adds a path, reverts v2, asserts the path is
        // unbound. Under v3.1 absence-is-preserve, the bug was that
        // V_target (parent) had no opinion on the path V_revert added,
        // so the merge preserved local's binding instead of unbinding.
        // Fix: `augment_bindings_with_markers` injects the canonical
        // marker into the remote view at V_revert-added paths.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1: only `foo`.
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1-foo");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // v2: adds `bar`.
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "v2-bar-added");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Live tree pre-revert MUST have `bar` bound.
        let bar_path = format!("/{}/data/bar", test_peer_id());
        assert!(
            li.get(&bar_path).is_some(),
            "data/bar must be bound after v2 commit"
        );

        // Revert v2 — `bar` should disappear from the live tree.
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/revert-params", params_data).unwrap();
        let ctx = owner_ctx("revert", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        assert!(
            li.get(&bar_path).is_none(),
            "v3.1 Amendment 3: revert MUST unbind data/bar from the live tree"
        );
        // `foo` remains.
        let foo_path = format!("/{}/data/foo", test_peer_id());
        assert!(li.get(&foo_path).is_some(), "data/foo must remain bound");
    }

    #[tokio::test]
    async fn test_merge_fast_forward() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // v2 (child of v1)
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Roll head back to v1
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v1);

        // Merge v2 should fast-forward
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        let ctx = owner_ctx("merge", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let status_val = decode_result_field(&result.result, "status").unwrap();
        assert_eq!(status_val.as_text().unwrap(), "fast_forward");
    }

    #[tokio::test]
    async fn test_resolve_conflict() {
        let (store, li) = make_stores();

        // Manually create a conflict entry
        let conflict_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "path" => entity_ecf::text("foo"),
            "strategy" => entity_ecf::text("three-way")
        });
        let conflict_entity = Entity::new("system/revision/conflict", conflict_data).unwrap();
        let conflict_hash = store.put(conflict_entity).unwrap();
        li.set(
            &rev_conflict_path(&test_peer_id(), &test_ph("data/"), "foo"),
            conflict_hash,
        );

        // Put a resolved entity
        let resolved_data = entity_ecf::to_ecf(&entity_ecf::text("resolved"));
        let resolved_entity = Entity::new("test/type", resolved_data).unwrap();
        let resolved_hash = store.put(resolved_entity).unwrap();

        let handler = make_handler(store.clone(), li.clone());

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text("foo")),
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("resolved"),
                entity_ecf::Value::Bytes(resolved_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/resolve-params", params_data).unwrap();
        let ctx = owner_ctx("resolve", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        // Conflict should be removed
        assert!(li
            .get(&rev_conflict_path(
                &test_peer_id(),
                &test_ph("data/"),
                "foo"
            ))
            .is_none());
        // Resolved entity should be at the qualified tree path
        assert_eq!(
            li.get(&format!("/{}/data/foo", test_peer_id())),
            Some(resolved_hash)
        );
    }

    fn extract_version_hash(result: &Entity) -> Hash {
        // All revision results carry the version under `version` per
        // EXTENSION-REVISION §4.3.x (commit, merge, cherry-pick, revert).
        let v_bytes = decode_result_field(result, "version").unwrap();
        if let ciborium::Value::Bytes(b) = v_bytes {
            Hash::from_bytes(&b).unwrap()
        } else {
            panic!("expected bytes for version hash")
        }
    }

    /// Reproduce Go validator issue #10: checkout doesn't remove files from prior version.
    /// Uses peer-qualified storage paths + bare prefix in params (matching production).
    #[tokio::test]
    async fn test_checkout_removes_files() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();

        // v1: file1, file2 (stored at qualified paths, bare prefix in params)
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("/{}/data/file1", pid),
            "content1",
        );
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("/{}/data/file2", pid),
            "content2",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // v2: file1, file2, file3
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("/{}/data/file3", pid),
            "content3",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        handler.handle(&ctx).await.unwrap();

        // Checkout to v1
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let ctx = owner_ctx("checkout", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // file3 should be removed (check qualified path)
        assert!(
            li.get(&format!("/{}/data/file3", pid)).is_none(),
            "file3 should not exist after checkout to v1"
        );
        // file1, file2 should still exist
        assert!(
            li.get(&format!("/{}/data/file1", pid)).is_some(),
            "file1 should still exist"
        );
        assert!(
            li.get(&format!("/{}/data/file2", pid)).is_some(),
            "file2 should still exist"
        );
    }

    /// Same as above but with already-qualified prefix in params (idempotent qualification).
    #[tokio::test]
    async fn test_checkout_removes_files_qualified() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();
        let qualified_prefix = format!("/{}/data/", pid);

        // v1: file1, file2 (at qualified paths, qualified prefix in params)
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("{}file1", qualified_prefix),
            "content1",
        );
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("{}file2", qualified_prefix),
            "content2",
        );
        let ctx = owner_ctx("commit", make_params(&qualified_prefix, vec![]));
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // v2: add file3
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("{}file3", qualified_prefix),
            "content3",
        );
        let ctx = owner_ctx("commit", make_params(&qualified_prefix, vec![]));
        handler.handle(&ctx).await.unwrap();

        // Checkout to v1 (qualified prefix in params — tests idempotent qualification)
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("prefix"),
                entity_ecf::text(&qualified_prefix),
            ),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let ctx = owner_ctx("checkout", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // file3 should be removed
        assert!(
            li.get(&format!("{}file3", qualified_prefix)).is_none(),
            "file3 should not exist after checkout to v1"
        );
        assert!(
            li.get(&format!("{}file1", qualified_prefix)).is_some(),
            "file1 should still exist"
        );
        assert!(
            li.get(&format!("{}file2", qualified_prefix)).is_some(),
            "file2 should still exist"
        );
    }

    // -------------------------------------------------------------------
    // Stage 4: head-advance ordering + active-branch advance on merge
    // (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A)
    // -------------------------------------------------------------------

    /// Spy LocationIndex that records the order of set() calls so tests can
    /// assert head and branch writes precede tracked-prefix bindings.
    struct OrderingSpy {
        inner: Arc<MemoryLocationIndex>,
        log: std::sync::Mutex<Vec<String>>,
    }

    impl OrderingSpy {
        fn new(inner: Arc<MemoryLocationIndex>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                log: std::sync::Mutex::new(Vec::new()),
            })
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl entity_store::LocationIndex for OrderingSpy {
        fn set(&self, path: &str, hash: Hash) {
            self.log.lock().unwrap().push(format!("set {}", path));
            self.inner.set(path, hash);
        }
        fn get(&self, path: &str) -> Option<Hash> {
            self.inner.get(path)
        }
        fn has(&self, path: &str) -> bool {
            self.inner.has(path)
        }
        fn remove(&self, path: &str) -> Option<Hash> {
            self.log.lock().unwrap().push(format!("remove {}", path));
            self.inner.remove(path)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            self.inner.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.inner.len_prefix(prefix)
        }
    }

    fn position(log: &[String], needle: &str) -> Option<usize> {
        log.iter().position(|s| s.contains(needle))
    }

    /// Merge's diverged path must advance head and active-branch before
    /// applying merged bindings (§6A.1). This is also the fix for the
    /// pre-existing bug where merge didn't advance the active branch.
    #[tokio::test]
    async fn merge_diverged_advances_head_and_branch_before_bindings() {
        let (store, inner_li) = make_stores();
        let spy = OrderingSpy::new(inner_li.clone());
        let li: Arc<dyn entity_store::LocationIndex> = spy.clone();
        let handler = Arc::new(RevisionHandler::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        ));

        let peer = test_peer_id();
        let qp = |p: &str| format!("/{}/{}", peer, p);

        // Base version on a branch; both peers will diverge from it.
        put_entity(store.as_ref(), inner_li.as_ref(), &qp("data/base"), "v0");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let base = handler.handle(&ctx).await.unwrap();
        let base_v = extract_version_hash(&base.result);

        // Create a branch "main" pointing at base + mark as active.
        let tph = test_ph("data/");
        inner_li.set(&rev_branch_path(&peer, &tph, "main"), base_v);
        // Set active branch to main.
        let ab_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("name"),
            entity_ecf::text("main"),
        )]));
        let ab_entity = Entity::new("system/revision/active-branch", ab_data).unwrap();
        let ab_hash = store.put(ab_entity).unwrap();
        inner_li.set(&rev_active_branch_path(&peer, &tph), ab_hash);

        // Local diverges: modify base.
        put_entity(store.as_ref(), inner_li.as_ref(), &qp("data/base"), "local");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let local = handler.handle(&ctx).await.unwrap();

        // Build a remote divergent version: roll head back, write different data, commit, then push head forward.
        inner_li.set(&rev_head_path(&peer, &tph), base_v);
        put_entity(
            store.as_ref(),
            inner_li.as_ref(),
            &qp("data/base"),
            "remote",
        );
        put_entity(
            store.as_ref(),
            inner_li.as_ref(),
            &qp("data/extra"),
            "remote_only",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let remote = handler.handle(&ctx).await.unwrap();
        let remote_v = extract_version_hash(&remote.result);

        // Restore head to local to set up the diverged state.
        let local_v = extract_version_hash(&local.result);
        inner_li.set(&rev_head_path(&peer, &tph), local_v);
        // Clear the spy log — we only want the merge's writes.
        spy.log.lock().unwrap().clear();

        // Merge remote into local.
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(remote_v.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        let ctx = owner_ctx("merge", params);
        let _ = handler.handle(&ctx).await.unwrap();

        let log = spy.log();
        let head_pos = position(&log, "/head").expect("head should be advanced");
        let branch_pos = position(&log, "/branches/main")
            .expect("active branch should be advanced — regression test");
        let data_pos = log
            .iter()
            .position(|s| s.contains("/data/") && !s.contains("system/"))
            .expect("data binding should land");
        assert!(
            head_pos < data_pos,
            "head must advance before bindings; log = {:?}",
            log
        );
        assert!(
            branch_pos < data_pos,
            "active branch must advance before bindings; log = {:?}",
            log
        );
    }

    /// ⛔ **K-70 (browser-rust `-27-d`): two versions of ONE root converge on
    /// `max(local, remote)`** (§4.4.4's content-identity tie-break). Driven
    /// from both sides, as two members pulling each other: before, each
    /// answered `converged_identical` and kept its own head, so a ring of three
    /// held three heads for good. Both merges must land on one head.
    #[tokio::test]
    async fn a_merge_of_one_root_under_two_versions_moves_the_head_to_the_larger() {
        let (store, li) = make_stores();
        let handler = Arc::new(make_handler(store.clone(), li.clone()));
        let peer = test_peer_id();
        let tph = test_ph("data/");
        let qp = |p: &str| format!("/{}/{}", peer, p);
        let commit = |msg: &'static str| {
            let handler = handler.clone();
            async move {
                let ctx = owner_ctx(
                    "commit",
                    make_params("data/", vec![("message", entity_ecf::text(msg))]),
                );
                extract_version_hash(&handler.handle(&ctx).await.unwrap().result)
            }
        };
        put_entity(store.as_ref(), li.as_ref(), &qp("data/f"), "v0");
        let base = commit("base").await;
        // Two members reach the same bytes by different histories (versions
        // are structural, so one parent and one root would be one version):
        // member a through an intermediate commit, member b directly.
        put_entity(store.as_ref(), li.as_ref(), &qp("data/f"), "mid");
        commit("member a, mid").await;
        put_entity(store.as_ref(), li.as_ref(), &qp("data/f"), "same");
        let a = commit("member a").await;
        li.set(&rev_head_path(&peer, &tph), base);
        let b = commit("member b").await;
        assert_ne!(
            a, b,
            "two versions of one root, so the relationship is diverged"
        );
        let winner = std::cmp::max(a, b);

        let merge = |head: Hash, remote: Hash| {
            let (handler, li, tph, peer) = (handler.clone(), li.clone(), tph.clone(), peer.clone());
            async move {
                li.set(&rev_head_path(&peer, &tph), head);
                let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                    (
                        entity_ecf::text("remote_version"),
                        entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
                    ),
                ]));
                let params = Entity::new("system/revision/merge-params", params_data).unwrap();
                let result = handler.handle(&owner_ctx("merge", params)).await.unwrap();
                assert_eq!(result.status, STATUS_OK);
                let status = decode_result_field(&result.result, "status").unwrap();
                assert_eq!(status.as_text().unwrap(), "converged_identical");
                li.get(&rev_head_path(&peer, &tph)).unwrap()
            }
        };
        assert_eq!(merge(a, b).await, winner, "member a's head after pulling b");
        assert_eq!(merge(b, a).await, winner, "member b's head after pulling a");
    }

    #[tokio::test]
    async fn cherry_pick_advances_head_before_bindings() {
        let (store, inner_li) = make_stores();
        let spy = OrderingSpy::new(inner_li.clone());
        let li: Arc<dyn entity_store::LocationIndex> = spy.clone();
        let handler = Arc::new(RevisionHandler::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        ));

        // v1 base, v2 adds bar, v3 modifies foo.
        put_entity(store.as_ref(), inner_li.as_ref(), "data/foo", "base");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        put_entity(store.as_ref(), inner_li.as_ref(), "data/bar", "bar");
        let r2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v2 = extract_version_hash(&r2.result);

        put_entity(store.as_ref(), inner_li.as_ref(), "data/foo", "modified");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        spy.log.lock().unwrap().clear();
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/cherry-pick-params", params_data).unwrap();
        let _ = handler
            .handle(&owner_ctx("cherry-pick", params))
            .await
            .unwrap();

        let log = spy.log();
        let head_pos = position(&log, "/head").unwrap_or(usize::MAX);
        let data_writes: Vec<usize> = log
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                if s.contains("/data/") && !s.contains("system/") {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        if let Some(first_data) = data_writes.first() {
            assert!(
                head_pos < *first_data,
                "head must precede data writes; log = {:?}",
                log
            );
        }
    }

    #[tokio::test]
    async fn checkout_advances_head_before_bindings() {
        let (store, inner_li) = make_stores();
        let spy = OrderingSpy::new(inner_li.clone());
        let li: Arc<dyn entity_store::LocationIndex> = spy.clone();
        let handler = Arc::new(RevisionHandler::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        ));

        put_entity(store.as_ref(), inner_li.as_ref(), "data/file1", "v1");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        put_entity(store.as_ref(), inner_li.as_ref(), "data/file2", "v2");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        spy.log.lock().unwrap().clear();
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let _ = handler
            .handle(&owner_ctx("checkout", params))
            .await
            .unwrap();

        let log = spy.log();
        let head_pos = position(&log, "/head").unwrap_or(usize::MAX);
        if let Some(first_data) = log
            .iter()
            .position(|s| s.contains("/data/") && !s.contains("system/"))
        {
            assert!(
                head_pos < first_data,
                "head must precede data writes; log = {:?}",
                log
            );
        }
    }

    /// §6.2 SHOULD — `revision/commit` with no tree changes returns the
    /// current head instead of creating a redundant entry whose root matches.
    #[tokio::test]
    async fn commit_dedup_returns_current_head_when_root_unchanged() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/file", "v1");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        // Second commit with no changes — must dedup to v1.
        let r2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v2 = extract_version_hash(&r2.result);
        assert_eq!(
            v1, v2,
            "second commit must return current head, not a new entry"
        );

        // Log should show exactly one version.
        let log_result = handler
            .handle(&owner_ctx("log", make_params("data/", vec![])))
            .await
            .unwrap();
        let versions = decode_result_field(&log_result.result, "versions").unwrap();
        if let ciborium::Value::Array(arr) = versions {
            assert_eq!(arr.len(), 1, "no redundant entry should be created");
        } else {
            panic!("versions not an array");
        }
    }

    fn config_params(name: &str, action: &str, prefix: Option<&str>) -> Entity {
        let mut fields = vec![
            (entity_ecf::text("action"), entity_ecf::text(action)),
            (entity_ecf::text("name"), entity_ecf::text(name)),
        ];
        if let Some(p) = prefix {
            fields.push((
                entity_ecf::text("config"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
                    (entity_ecf::text("prefix"), entity_ecf::text(p)),
                ]),
            ));
        }
        Entity::new(
            "system/revision/config-params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    /// K-19, the write half. REVISION §1: *"stored and hashed prefixes are
    /// always absolute."* A relative prefix is resolved at `set`, and both
    /// spellings of one prefix land on one config path and one tracking-config.
    #[tokio::test]
    async fn config_set_stores_the_prefix_absolute_and_both_spellings_are_one_config() {
        let peer = test_peer_id();
        let absolute = format!("/{}/project/", peer);
        let mut seen = Vec::new();
        for spelling in ["project/", absolute.as_str()] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let r = handler
                .handle(&owner_ctx(
                    "config",
                    config_params("p", "set", Some(spelling)),
                ))
                .await
                .unwrap();
            assert_eq!(r.status, 200, "{spelling}");

            let cfg_path = rev_config_path(&peer, &test_ph(spelling));
            let stored = store
                .load(&li.get(&cfg_path).expect("config bound"))
                .await
                .unwrap()
                .unwrap();
            let cfg = engine::decode_revision_config(&stored.data).unwrap();
            assert_eq!(cfg.prefix, absolute, "stored absolute, from {spelling:?}");

            let tracking = engine::tracking_config_path_for(&peer, "project/");
            assert!(li.get(&tracking).is_some(), "tracking-config at {tracking}");
            seen.push(cfg_path);
        }
        assert_eq!(seen[0], seen[1]);
    }

    /// The §6.1 required excludes judge the prefix as this peer resolves it.
    /// `/{peer}/` used to canonicalize to `{peer}`, encompass no engine path,
    /// and be accepted with no excludes at all, through the handler.
    #[tokio::test]
    async fn config_set_holds_a_peer_qualified_prefix_to_the_required_excludes() {
        let (store, li) = make_stores();
        let handler = make_handler(store, li);
        let whole = format!("/{}/", test_peer_id());
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params("p", "set", Some(&whole)),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_BAD_REQUEST);
        let err: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let code = err
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, v)| v.as_text().map(String::from));
        assert_eq!(code.as_deref(), Some("config/missing-required-exclude"));
    }

    /// `config-params` with H-2's `prefix` member beside a label `name`.
    fn config_params_at(
        name: &str,
        action: &str,
        cfg_prefix: Option<&str>,
        params_prefix: Option<&str>,
    ) -> Entity {
        let base = config_params(name, action, cfg_prefix);
        let mut v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
        if let (Some(p), ciborium::Value::Map(m)) = (params_prefix, &mut v) {
            m.push((entity_ecf::text("prefix"), entity_ecf::text(p)));
        }
        Entity::new("system/revision/config-params", entity_ecf::to_ecf(&v)).unwrap()
    }

    fn error_code(r: &HandlerResult) -> Option<String> {
        let err: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).ok()?;
        err.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text().map(String::from))
    }

    /// `REV-CONFIG-ROUNDTRIP` (REVISION 3.17 DRAFT 3 H-2): set and delete one
    /// prefix through the handler, **by `prefix`, under a label `name` that is
    /// not the prefix** — the §4.4.17 example that could not round-trip. Re-taken
    /// from the K-18 row that passed the prefix as `name`; that spelling is now
    /// refused (D1), which is the half that proves `name` addresses nothing.
    #[tokio::test]
    async fn config_set_then_delete_by_prefix_under_a_label_round_trips() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let peer = test_peer_id();

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params("my-project", "set", Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let cfg_path = rev_config_path(&peer, &test_ph("project/"));
        let tracking = engine::tracking_config_path_for(&peer, "project/");
        assert!(li.get(&cfg_path).is_some() && li.get(&tracking).is_some());

        // D1: no `prefix` — and `name` is not read in its place, even when it
        // spells the prefix.
        for name in ["my-project", "project/"] {
            let r = handler
                .handle(&owner_ctx("config", config_params(name, "delete", None)))
                .await
                .unwrap();
            assert_eq!(
                (r.status, error_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("config/invalid-prefix")),
                "a delete with no prefix, name {name:?}"
            );
            assert!(li.get(&cfg_path).is_some(), "nothing unbound by {name:?}");
        }

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("my-project", "delete", None, Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert!(li.get(&cfg_path).is_none(), "config unbound");
        assert!(li.get(&tracking).is_none(), "tracking-config unbound");

        // D2: the second delete finds nothing.
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("my-project", "delete", None, Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code(&r).as_deref()),
            (STATUS_NOT_FOUND, Some("config/not-found"))
        );
    }

    /// H-2 V7: a `set`'s params `prefix` must resolve to the same absolute path
    /// as `config.data.prefix`. The peer-relative and absolute spellings of one
    /// prefix agree (control); a different prefix is refused and writes nothing.
    #[tokio::test]
    async fn config_set_params_prefix_must_name_the_configs_own_prefix() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let peer = test_peer_id();
        let absolute = format!("/{peer}/project/");

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("p", "set", Some("project/"), Some(&absolute)),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200, "one prefix, two spellings");

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("p", "set", Some("other/"), Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code(&r).as_deref()),
            (STATUS_BAD_REQUEST, Some("config/invalid-prefix"))
        );
        assert!(
            li.get(&rev_config_path(&peer, &test_ph("other/")))
                .is_none(),
            "a V7 refusal writes nothing"
        );
    }

    /// Checkout under auto_version:true with policy "deny" must reject.
    #[tokio::test]
    async fn checkout_denied_under_auto_version_deny_policy() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let peer = test_peer_id();

        // Commit a version first so a target exists.
        put_entity(store.as_ref(), li.as_ref(), "data/f", "v1");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        // Install a config with auto_version:true + policy deny.
        let cfg_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
            (
                entity_ecf::text("checkout_under_auto_version"),
                entity_ecf::text("deny"),
            ),
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
        ]));
        let cfg_entity = Entity::new("system/revision/config", cfg_data).unwrap();
        let cfg_hash = store.put(cfg_entity).unwrap();
        li.set(&rev_config_path(&peer, &test_ph("data/")), cfg_hash);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let result = handler
            .handle(&owner_ctx("checkout", params))
            .await
            .unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
    }

    /// R4: handler-level keep-both merge — mirrors Go validator checks
    /// keep_both_strategy_applied, keep_both_additional_binding, keep_both_original_entity
    #[tokio::test]
    async fn test_merge_keep_both_handler() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();
        let qp = |p: &str| format!("/{}/{}", pid, p);

        // v1: base state
        put_entity(store.as_ref(), li.as_ref(), &qp("data/shared"), "base");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r.result);

        // v2: local edits shared
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &qp("data/shared"),
            "local_edit",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r = handler.handle(&ctx).await.unwrap();
        let v2_local = extract_version_hash(&r.result);

        // Roll head back to v1, create divergent remote version
        li.set(&rev_head_path(&pid, &test_ph("data/")), v1);
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &qp("data/shared"),
            "remote_edit",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r = handler.handle(&ctx).await.unwrap();
        let v2_remote = extract_version_hash(&r.result);

        // Restore head to local
        li.set(&rev_head_path(&pid, &test_ph("data/")), v2_local);

        // Merge with strategy=keep-both
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(v2_remote.to_bytes().to_vec()),
            ),
            (entity_ecf::text("strategy"), entity_ecf::text("keep-both")),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        let ctx = owner_ctx("merge", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);

        // keep_both_strategy_applied: status must be "merged" (no conflicts)
        let status = decode_result_field(&result.result, "status").unwrap();
        assert_eq!(
            status.as_text().unwrap(),
            "merged",
            "keep-both should resolve edit-vs-edit without conflicts"
        );

        // keep_both_original_entity: one side's entity at original path
        let original_binding = li.get(&qp("data/shared"));
        assert!(
            original_binding.is_some(),
            "original path should have a binding"
        );

        // keep_both_additional_binding: other side at .keep-both-{hex} path
        let tree_entries = li.list(&qp("data/"));
        let keep_both_entries: Vec<_> = tree_entries
            .iter()
            .filter(|e| e.path.contains(".keep-both-"))
            .collect();
        assert_eq!(
            keep_both_entries.len(),
            1,
            "should have exactly 1 keep-both binding, got: {:?}",
            keep_both_entries
                .iter()
                .map(|e| &e.path)
                .collect::<Vec<_>>()
        );
        let kb_path = &keep_both_entries[0].path;
        assert!(
            kb_path.contains("data/shared.keep-both-"),
            "keep-both path should be based on original: {}",
            kb_path
        );
        // Hash suffix should be 8 hex chars
        let suffix = kb_path.split(".keep-both-").nth(1).unwrap();
        assert_eq!(suffix.len(), 8, "hash prefix suffix should be 8 hex chars");
    }

    // -----------------------------------------------------------------------
    // EXTENSION-REVISION v3.4 §4.4.19 — fetch-diff
    // -----------------------------------------------------------------------

    fn fetch_diff_params(prefix: &str, base: Option<Hash>) -> Entity {
        let mut extras: Vec<(&str, entity_ecf::Value)> = Vec::new();
        if let Some(b) = base {
            extras.push(("base", entity_ecf::Value::Bytes(b.to_bytes().to_vec())));
        }
        make_params(prefix, extras)
    }

    #[tokio::test]
    async fn test_fetch_diff_full_closure_zero_base() {
        // §4.4.19: with no `base`, return the full closure for the current
        // head — every trie node + every binding entity reachable.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        put_entity(store.as_ref(), li.as_ref(), "data/b", "bravo");
        put_entity(store.as_ref(), li.as_ref(), "data/c", "charlie");

        let commit = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(commit.status, STATUS_OK);

        let ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", None));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);

        // Envelope must contain at least: trie root node + 3 leaf entities.
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let included = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("included"))
            .map(|(_, v)| v.as_map().unwrap());
        let n = included.map(|m| m.len()).unwrap_or(0);
        assert!(n >= 3, "full closure must include trie + leaves, got {}", n);
    }

    #[tokio::test]
    async fn test_fetch_diff_incremental_bandwidth() {
        // §4.4.19: with `base` set to the head before a single change, the
        // returned closure MUST be materially smaller than the full closure.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        for i in 0..10 {
            put_entity(
                store.as_ref(),
                li.as_ref(),
                &format!("data/leaf-{:02}", i),
                &format!("v0-{}", i),
            );
        }
        // First commit becomes the base.
        let commit1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(commit1.status, STATUS_OK);
        let base_hash = {
            let ph = test_ph("data/");
            li.get(&format!("/{}/system/revision/{}/head", test_peer_id(), ph))
                .unwrap()
        };

        // Change one leaf, commit again.
        put_entity(store.as_ref(), li.as_ref(), "data/leaf-05", "v1");
        let commit2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(commit2.status, STATUS_OK);

        let full = handler
            .handle(&owner_ctx("fetch-diff", fetch_diff_params("data/", None)))
            .await
            .unwrap();
        let incr = handler
            .handle(&owner_ctx(
                "fetch-diff",
                fetch_diff_params("data/", Some(base_hash)),
            ))
            .await
            .unwrap();
        assert_eq!(full.status, STATUS_OK);
        assert_eq!(incr.status, STATUS_OK);

        let included_len = |e: &Entity| -> usize {
            let val: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let map = val.as_map().unwrap();
            map.iter()
                .find(|(k, _)| k.as_text() == Some("included"))
                .map(|(_, v)| v.as_map().unwrap().len())
                .unwrap_or(0)
        };
        let full_n = included_len(&full.result);
        let incr_n = included_len(&incr.result);
        assert!(
            incr_n < full_n,
            "incremental ({}) must be smaller than full ({})",
            incr_n,
            full_n
        );
    }

    /// EXTENSION-REVISION v3.6 §4.4.19: fetch-diff is unambiguously
    /// executor-local — cross-peer dispatch MUST NOT be rejected. The
    /// earlier defensive guard inherited framing from the deferred
    /// PROPOSAL-REVISION-DIFF-SINCE-LOCAL-HEAD (a different op with
    /// ambiguous-local semantics); v3.6 rescinded it. Regression guard
    /// against accidentally re-introducing the gate.
    #[tokio::test]
    async fn test_fetch_diff_accepts_cross_peer_dispatch() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        let mut ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", None));
        ctx.is_external = true;

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "fetch-diff MUST accept cross-peer dispatch per v3.6 §4.4.19"
        );
    }

    #[tokio::test]
    async fn test_fetch_diff_no_local_state() {
        // §4.4.19: no revision head bound for prefix → 404 no_local_state.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        let ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", None));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);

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
        assert_eq!(code, "no_local_state");
    }

    #[tokio::test]
    async fn test_fetch_diff_base_not_found() {
        // §4.4.19: base hash absent from local store → 404 base_not_found.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        // Use a clearly bogus base hash (zero-type, all-ones digest).
        let bogus = Hash::compute("test/type", b"some-bogus-data-that-is-never-stored");
        let ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", Some(bogus)));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);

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
        assert_eq!(code, "base_not_found");
    }

    /// ⛔ Re-taken, not ported (A-67 §3/§14.1): **`base_not_a_version` is
    /// retired.** A held base that is not a version is answered exactly as a
    /// base not held — `404 base_not_found`, the same bytes — because the two
    /// codes beside each other were a three-valued oracle over the store. The
    /// row this replaces asserted `400 base_not_a_version`.
    #[tokio::test]
    async fn a_fetch_diff_base_that_is_not_a_version_answers_as_a_base_not_held() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        // Insert a non-revision entity into the store, use its hash as base.
        let bogus_data = entity_ecf::to_ecf(&entity_ecf::text("not-a-version"));
        let bogus_entity = Entity::new("test/bogus", bogus_data).unwrap();
        let bogus_hash = store.put(bogus_entity).unwrap();
        let unheld = Hash::compute("test/type", b"some-bogus-data-that-is-never-stored");

        let held = handler
            .handle(&owner_ctx(
                "fetch-diff",
                fetch_diff_params("data/", Some(bogus_hash)),
            ))
            .await
            .unwrap();
        let not_held = handler
            .handle(&owner_ctx(
                "fetch-diff",
                fetch_diff_params("data/", Some(unheld)),
            ))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&held),
            (STATUS_NOT_FOUND, Some("base_not_found".to_string()))
        );
        assert_eq!(
            (held.status, held.result.content_hash),
            (not_held.status, not_held.result.content_hash),
            "a held non-version base answers byte-identically to a base not held"
        );
    }

    // -----------------------------------------------------------------------
    // H-7 — a merge rule for one call (`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-
    // BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX` DRAFT 4 §3c). Every row
    // drives `handler.handle` — the operation's real entry — never
    // `PerCallRule::from_call` or `merge_snapshots_with_rule` directly, so a
    // row stays red if the call site that reads the rule is deleted.
    // -----------------------------------------------------------------------

    fn h7_head(li: &MemoryLocationIndex) -> Option<Hash> {
        li.get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
    }

    async fn h7_commit(handler: &RevisionHandler) -> Hash {
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "setup commit");
        extract_version_hash(&r.result)
    }

    fn h7_merge_ctx(remote_version: Hash, rule: &[(&str, &str)]) -> HandlerContext {
        let mut fields = vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(remote_version.to_bytes().to_vec()),
            ),
        ];
        for (k, v) in rule {
            fields.push((entity_ecf::text(*k), entity_ecf::text(*v)));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        // The owner, so §9.5's row-1 check passes; a row about a caller
        // arms one (`arm_row1`).
        owner_ctx(
            "merge",
            Entity::new("system/revision/merge-params", data).unwrap(),
        )
    }

    async fn h7_merge_config(
        handler: &RevisionHandler,
        pattern: &str,
        s: Option<&str>,
        dr: Option<&str>,
    ) {
        let p = make_merge_config_params("path", "h7", "set", Some(pattern), s, dr);
        let r = handler.handle(&owner_ctx("merge-config", p)).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "setup merge-config");
    }

    fn h7_code(result: &HandlerResult) -> Option<String> {
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).ok()?;
        val.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    }

    fn h7_status(result: &HandlerResult) -> String {
        decode_result_field(&result.result, "status")
            .and_then(|v| v.as_text().map(str::to_string))
            .unwrap_or_default()
    }

    /// Two branches off `v0 = {a.md: base, b: b0}`: BOTH edit `a.md`, the local
    /// edits `b` too. `a.md` is a real divergence, so the strategy decides it —
    /// a `*.md` `manual` path config conflicts, `source-wins` merges. ⛔ A path
    /// only ONE side changed never reaches a strategy (§4.4.4, K-72): this
    /// fixture was one-sided until K-72, and its control conflicted only
    /// because of that defect. Head is left at the local branch; returns the
    /// remote branch's version.
    async fn h7_diverge_on_md(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
    ) -> Hash {
        put_entity(store, li, "data/a.md", "base");
        put_entity(store, li, "data/b", "b0");
        let v0 = h7_commit(handler).await;
        put_entity(store, li, "data/a.md", "remote-edit");
        let vr = h7_commit(handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        put_entity(store, li, "data/a.md", "local-edit");
        put_entity(store, li, "data/b", "b-local");
        h7_commit(handler).await;
        vr
    }

    /// Two branches off `v0 = {f: base, s: stable}`: the remote edits `f`, the
    /// local UNBINDS `f` and commits — so the local version binds `f` to the
    /// canonical deletion marker (§6.1 Amendment 2). Delete against edit. Head is
    /// left at the local branch; returns the remote branch's version.
    async fn h7_delete_against_edit(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
    ) -> Hash {
        put_entity(store, li, "data/f", "base");
        put_entity(store, li, "data/s", "stable");
        let v0 = h7_commit(handler).await;
        put_entity(store, li, "data/f", "remote-edit");
        let vr = h7_commit(handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        li.remove(&format!("/{}/data/f", test_peer_id()));
        let vl = h7_commit(handler).await;
        assert_eq!(
            handler.get_version_bindings(vl).await.unwrap().get("f"),
            Some(&entity_entity::canonical_deletion_marker_hash()),
            "setup: the local commit must bind f to the marker, or this is not a delete"
        );
        vr
    }

    /// `REV-PER-CALL-OUTRANKS-PATH` (§3c.4; §3c.3 item 3): a `*.md` path config
    /// with `strategy: manual` makes a divergent `.md` edit a conflict; the same
    /// merge carrying `strategy: source-wins` merges it (go's
    /// `rev_per_call_outranks_path` shape). And the call wrote nothing: the
    /// config binding is unchanged afterwards.
    ///
    /// Falsified: `merge::merge_snapshots_with_rule`'s edit-vs-edit arm reading
    /// `find_merge_strategy(path, None, …)` regardless of `rule.strategy` → RED
    /// on the per-call arm's status.
    #[tokio::test]
    async fn h7_a_per_call_strategy_outranks_a_path_config_for_that_merge_only() {
        for (rule, want) in [
            (&[][..], "merged_with_conflicts"),
            (&[("strategy", "source-wins")][..], "merged"),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            h7_merge_config(&handler, "*.md", Some("manual"), None).await;
            let cfg_path = format!("/{}/system/revision/config/merge/path/h7", test_peer_id());
            let cfg_before = li.get(&cfg_path);
            let vr = h7_diverge_on_md(&handler, &store, &li).await;
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(
                h7_status(&r),
                want,
                "rule {rule:?} under a *.md manual path config: a per-call strategy \
                 outranks every step of §5.1 (H-7 §3c.3 item 3); with none, the config \
                 governs (the control)"
            );
            assert_eq!(
                li.get(&cfg_path),
                cfg_before,
                "a per-call rule is never written"
            );
        }
    }

    /// K-72 through `merge` itself (the shape browser-rust's soak found): under
    /// a match-all `keep-both` config — FILES' default — one side edits `a.md`
    /// and the other adds `c`. `a.md` only changed on one side, so it takes that
    /// side's edit, whichever side made it, and no `.keep-both-` copy is made.
    /// Asserted on the merge version's bindings and on the live tree.
    #[tokio::test]
    async fn a_one_sided_edit_under_keep_both_stays_at_its_path_through_merge() {
        for local_edits in [true, false] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (s, l) = (store.as_ref(), li.as_ref());
            let head = rev_head_path(&test_peer_id(), &test_ph("data/"));
            h7_merge_config(&handler, "*", Some("keep-both"), None).await;
            let h_base = put_entity(s, l, "data/a.md", "round 0");
            let v0 = h7_commit(&handler).await;
            // One branch edits `a.md`, the other adds `c` — each from v0.
            let edit = |s, l| put_entity(s, l, "data/a.md", "round 1");
            let add = |s, l| put_entity(s, l, "data/c", "added");
            let h_edit = if local_edits { add(s, l) } else { edit(s, l) };
            let vr = h7_commit(&handler).await;
            li.set(&head, v0);
            li.set(&format!("/{}/data/a.md", test_peer_id()), h_base);
            li.remove(&format!("/{}/data/c", test_peer_id()));
            let h_edit = if local_edits { edit(s, l) } else { h_edit };
            if !local_edits {
                add(s, l);
            }
            h7_commit(&handler).await;
            let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(h7_status(&r), "merged");
            let at = if local_edits {
                "local edited"
            } else {
                "remote edited"
            };
            let merged = handler
                .get_version_bindings(h7_head(&li).unwrap())
                .await
                .unwrap();
            assert_eq!(merged.get("a.md"), Some(&h_edit), "{at}: {merged:?}");
            assert!(merged.contains_key("c"), "{at}: {merged:?}");
            assert!(
                !merged.keys().any(|k| k.contains(".keep-both-")),
                "{at}: a one-sided edit made a kept copy: {merged:?}"
            );
            let live = format!("/{}/data/", test_peer_id());
            assert_eq!(li.get(&format!("{live}a.md")), Some(h_edit), "{at}: live");
            assert!(
                !li.entries()
                    .iter()
                    .any(|(p, _)| p.starts_with(&live) && p.contains(".keep-both-")),
                "{at}: a kept copy in the live tree"
            );
        }
    }

    /// `REV-PULL-PER-CALL-RULE`'s merge half (§3c.4; §3c.3 items 2–3): under a
    /// match-all `deletion_resolution: preserve-on-conflict` config a
    /// delete-against-edit keeps the edit; the same merge carrying
    /// `deletion_resolution: deletion-wins` binds the marker in the merge
    /// version and unbinds the live path. A per-call `strategy` alone is the
    /// OTHER half and must not decide the delete. The config is never written.
    ///
    /// Falsified: the delete-vs-edit arm reading `find_deletion_resolution`
    /// regardless of `rule.deletion_resolution` → RED on the deletion-wins arm.
    #[tokio::test]
    async fn h7_a_per_call_deletion_resolution_outranks_a_match_all_config() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        for (rule, want_deleted) in [
            (&[][..], false),
            (&[("deletion_resolution", "deletion-wins")][..], true),
            (&[("strategy", "source-wins")][..], false),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            h7_merge_config(&handler, "*", None, Some("preserve-on-conflict")).await;
            let cfg_path = format!("/{}/system/revision/config/merge/path/h7", test_peer_id());
            let cfg_before = li.get(&cfg_path);
            let vr = h7_delete_against_edit(&handler, &store, &li).await;
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "rule {rule:?}");
            let merged = extract_version_hash(&r.result);
            let f = handler
                .get_version_bindings(merged)
                .await
                .unwrap()
                .get("f")
                .copied();
            let live = li.get(&format!("/{}/data/f", test_peer_id()));
            if want_deleted {
                assert_eq!(
                    f,
                    Some(marker),
                    "rule {rule:?}: the merge version binds the marker"
                );
                assert_eq!(
                    live, None,
                    "rule {rule:?}: the delete reaches the live tree"
                );
            } else {
                assert!(
                    f.is_some() && f != Some(marker),
                    "rule {rule:?}: preserve-on-conflict keeps the edit — a per-call \
                     strategy is the edit-against-edit half and does not decide a delete"
                );
                assert!(live.is_some(), "rule {rule:?}: the edit stays live");
            }
            assert_eq!(
                li.get(&cfg_path),
                cfg_before,
                "a per-call rule is never written"
            );
        }
    }

    /// `REV-PER-CALL-REJECTS` on `merge` (§3c.3 item 4). ⛔ **An order row that
    /// fails two steps**: every input here is a merge that WOULD land — the
    /// branches diverge, so an admitted call creates a version and moves the
    /// head (the twin at the bottom proves it) — and carries a value outside
    /// §2.3's tables. The answer is `400 invalid_strategy`, asserted as the
    /// pair, with no head move, no new content-store entry and no binding.
    ///
    /// Falsified: `handle_merge`'s `per_call_rule_or_refusal` call removed (the
    /// rule built leniently) → RED: `200` and a moved head.
    #[tokio::test]
    async fn h7_a_per_call_rule_outside_the_tables_is_refused_before_merge_moves_anything() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let vr = h7_delete_against_edit(&handler, &store, &li).await;
        let head = h7_head(&li);
        let entries = store.len();
        let bindings = li.list("/").len();
        for rule in [
            &[("deletion_resolution", "keep-both")][..],
            &[("deletion_resolution", "lww")][..],
            &[("deletion_resolution", "app/merge/delete-handler")][..],
            &[("deletion_resolution", "")][..],
            &[("strategy", "handler")][..],
            &[("strategy", "field-level")][..],
            &[("strategy", "")][..],
            &[
                ("strategy", "three-way"),
                ("deletion_resolution", "keep-both"),
            ][..],
        ] {
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(
                (r.status, h7_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("invalid_strategy")),
                "merge carrying {rule:?} (H-7 §3c.3 item 4)"
            );
            assert_eq!(
                h7_head(&li),
                head,
                "{rule:?}: a refused rule moved the head"
            );
            assert_eq!(
                store.len(),
                entries,
                "{rule:?}: a refused rule stored something"
            );
            assert_eq!(
                li.list("/").len(),
                bindings,
                "{rule:?}: a refused rule bound something"
            );
        }
        // The admitted twin — `lww` IS a per-call strategy (v3.10: accepted,
        // degrades to a conflict entity) — so the refusals above are the
        // rule's, not the request shape's.
        let r = handler
            .handle(&h7_merge_ctx(
                vr,
                &[
                    ("strategy", "lww"),
                    ("deletion_resolution", "deletion-wins"),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_ne!(h7_head(&li), head, "the admitted twin merges");
    }

    // --- K-34: §5.3 custom merge handlers ---

    /// Two branches off `v0 = {f: base}` that both edit `f`, and a path config
    /// for `f` naming the merge handler `app/merge/test`. Head is left at the
    /// local branch; returns the remote branch's version.
    async fn k34_diverged(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
    ) -> (Hash, Hash, Hash, Hash) {
        let r = handler
            .handle(&owner_ctx(
                "merge-config",
                make_handler_config_params("f", Some("app/merge/test")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "setup: the handler config lands");
        let base = put_entity(store, li, "data/f", "base");
        let v0 = h7_commit(handler).await;
        let remote = put_entity(store, li, "data/f", "remote-edit");
        let vr = h7_commit(handler).await;
        // The remote side is kept on a branch: a version no reference reaches
        // is outside the history and a caller cannot name it (-L Am. 3 item 4).
        li.set(
            &rev_branch_path(&test_peer_id(), &test_ph("data/"), "remote"),
            vr,
        );
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        let local = put_entity(store, li, "data/f", "local-edit");
        h7_commit(handler).await;
        (vr, base, local, remote)
    }

    /// One call the stub saw: handler, operation, params data, a capability presented.
    type K34Call = (String, String, Vec<u8>, bool);

    /// What the stub merge handler was asked, and with what presented authority.
    #[derive(Default)]
    struct K34Calls {
        calls: std::sync::Mutex<Vec<K34Call>>,
    }

    /// A dispatcher standing in for the peer's: a call to `app/merge/test`
    /// `merge` stores `merged` and answers `merge-response {resolved, entity}`
    /// naming `answer` (which need not be held).
    fn k34_execute_fn(
        seen: Arc<K34Calls>,
        store: Arc<MemoryContentStore>,
        merged: Entity,
        answer: Hash,
    ) -> entity_handler::ExecuteFn {
        Arc::new(move |h, op, params, opts| {
            seen.calls.lock().unwrap().push((
                h.clone(),
                op.clone(),
                params.data.clone(),
                opts.capability.is_some(),
            ));
            let _ = store.put(merged.clone());
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("entity"),
                    entity_ecf::Value::Bytes(answer.to_bytes().to_vec()),
                ),
                (entity_ecf::text("resolved"), entity_ecf::bool_val(true)),
            ]));
            let response = Entity::new(entity_types::TYPE_REVISION_MERGE_RESPONSE, data).unwrap();
            let routed = h == "app/merge/test" && op == "merge";
            Box::pin(async move {
                if routed {
                    Ok(HandlerResult::ok(response))
                } else {
                    Err(HandlerError::Internal(format!("no handler at {h}")))
                }
            })
        })
    }

    fn k34_merged() -> Entity {
        Entity::new(
            "test/type",
            entity_ecf::to_ecf(&entity_ecf::text("merged-by-handler")),
        )
        .unwrap()
    }

    /// A capability whose grants name `handlers`, every operation, every path.
    fn k34_cap(handlers: &[&str]) -> entity_capability::CapabilityToken {
        let id = Hash::zero();
        entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(
                    handlers.iter().map(|h| h.to_string()).collect(),
                ),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::all(),
                peers: Some(entity_capability::IdScope::all()),
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(id),
            grantee: id,
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// A caller capability reaching `system/revision` and `system/tree` over
    /// `resources` only.
    fn row1_cap(resources: &[&str]) -> entity_capability::CapabilityToken {
        let mut cap = k34_cap(&["system/revision", "system/tree"]);
        cap.grants[0].resources =
            entity_capability::PathScope::new(resources.iter().map(|r| r.to_string()).collect());
        cap
    }

    /// A caller that may READ everything — so it may name a version of the
    /// history (-L Amendment 5 item 2) — and `put` only under `other/`. The
    /// §9.5 rows' subject is the PUT denial; before core -L their caller held
    /// no `get` on the prefix either, and that is now refused one step
    /// earlier, as a version not held, which would make them measure the
    /// wrong step.
    fn put_denied_cap() -> entity_capability::CapabilityToken {
        let pid = test_peer_id();
        let mut cap = row1_cap(&[&format!("/{pid}/other/*")]);
        let mut read = cap.grants[0].clone();
        read.handlers = entity_capability::PathScope::new(vec!["system/tree".into()]);
        read.operations = entity_capability::IdScope::new(vec!["get".into()]);
        read.resources = entity_capability::PathScope::new(vec!["/*/*".into()]);
        cap.grants.push(read);
        cap
    }

    fn bound_at(li: &MemoryLocationIndex, rel: &str) -> Option<Hash> {
        li.get(&format!("/{}/{}", test_peer_id(), rel))
    }

    fn assert_capability_denied(r: &HandlerResult, label: &str) {
        assert_eq!(
            (
                r.status,
                entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .as_deref()
            ),
            (403, Some("capability_denied")),
            "{label}"
        );
    }

    /// ⛔ G-20c-1 item 3 (EXTENSION-REVISION §9.5): checkout's and merge's
    /// binding writes are the CALLER'S — *"`check_caller_path("put", path, …)`
    /// … If any path is denied, the entire operation MUST fail — no partial
    /// writes."* A caller holding revision rights whose capability does not
    /// cover `put` at `data/foo` is refused `403 capability_denied`, and
    /// NOTHING moves: not the binding, and on fast-forward not the head either
    /// (it was written ahead of the bindings). A covering caller is the
    /// control. Before the fix every arm answered 200 and wrote `data/foo`.
    #[tokio::test]
    async fn a_checkout_or_merge_into_a_path_the_caller_may_not_put_writes_nothing() {
        let pid = test_peer_id();
        for covered in [true, false] {
            let cap = || {
                if covered {
                    row1_cap(&["/*/*"])
                } else {
                    put_denied_cap()
                }
            };
            // checkout: v1 on branch `feature`, v2 on main; check out feature.
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let branch = make_params(
                "data/",
                vec![
                    ("action", entity_ecf::text("create")),
                    ("name", entity_ecf::text("feature")),
                ],
            );
            handler.handle(&owner_ctx("branch", branch)).await.unwrap();
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let before = bound_at(&li, "data/foo");
            let checkout_head = rev_head_path(&pid, &test_ph("data/"));
            let head_before = li.get(&checkout_head);
            let mut ctx = owner_ctx(
                "checkout",
                make_params("data/", vec![("branch", entity_ecf::text("feature"))]),
            );
            arm_row1(&mut ctx, cap());
            let r = handler.handle(&ctx).await.unwrap();
            if covered {
                assert_eq!(r.status, STATUS_OK, "control: a covering caller checks out");
                assert_ne!(bound_at(&li, "data/foo"), before, "control: data/foo moved");
                assert_ne!(
                    li.get(&checkout_head),
                    head_before,
                    "control: the head moved"
                );
            } else {
                assert_capability_denied(&r, "checkout by a caller who may not put data/foo");
                assert_eq!(bound_at(&li, "data/foo"), before, "checkout wrote data/foo");
                // ⛔ Refused before the FIRST write (H-13, §9.5): the head
                // was bound ahead of the apply whose check refused.
                assert_eq!(
                    li.get(&checkout_head),
                    head_before,
                    "checkout moved the head"
                );
            }

            // merge, fast-forward: head at v1, merge v2.
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            let r1 = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let v1 = extract_version_hash(&r1.result);
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
            let r2 = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let v2 = extract_version_hash(&r2.result);
            let head_path = rev_head_path(&pid, &test_ph("data/"));
            // -L Amendment 3 item 4: a version no reference reaches is outside
            // the history, so the side merged in is KEPT on a branch before
            // the head moves away from it (go's validator does the same).
            li.set(&rev_branch_path(&pid, &test_ph("data/"), "ahead"), v2);
            li.set(&head_path, v1);
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            let before = bound_at(&li, "data/foo");
            let params = Entity::new(
                "system/revision/merge-params",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                    (
                        entity_ecf::text("remote_version"),
                        entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
                    ),
                ])),
            )
            .unwrap();
            let mut ctx = owner_ctx("merge", params);
            arm_row1(&mut ctx, cap());
            let r = handler.handle(&ctx).await.unwrap();
            if covered {
                assert_eq!(
                    r.status, STATUS_OK,
                    "control: a covering caller fast-forwards"
                );
                assert_eq!(li.get(&head_path), Some(v2), "control: head moved to v2");
            } else {
                assert_capability_denied(&r, "fast-forward by a caller who may not put data/foo");
                assert_eq!(li.get(&head_path), Some(v1), "fast-forward moved head");
                assert_eq!(
                    bound_at(&li, "data/foo"),
                    before,
                    "fast-forward wrote data/foo"
                );
            }
        }
    }

    /// G-20c-1 item 3, the other two binding roads (§9.5's table): cherry-pick
    /// and revert. Same caller, same answer, `data/foo` unmoved.
    #[tokio::test]
    async fn a_cherry_pick_or_revert_into_a_path_the_caller_may_not_put_writes_nothing() {
        let pid = test_peer_id();
        for op in ["cherry-pick", "revert"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "original");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "changed");
            let r2 = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let v2 = extract_version_hash(&r2.result);
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "later");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let before = bound_at(&li, "data/foo");
            let params = Entity::new(
                &format!("system/revision/{op}-params"),
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                    (
                        entity_ecf::text("version"),
                        entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
                    ),
                ])),
            )
            .unwrap();
            let mut ctx = owner_ctx(op, params);
            arm_row1(&mut ctx, put_denied_cap());
            let head_path = rev_head_path(&pid, &test_ph("data/"));
            let head_before = li.get(&head_path);
            let r = handler.handle(&ctx).await.unwrap();
            assert_capability_denied(&r, &format!("{op} by a caller who may not put data/foo"));
            assert_eq!(bound_at(&li, "data/foo"), before, "{op} wrote data/foo");
            // ⛔ H-13 / §9.5: refused BEFORE the first write — the head too.
            // The apply's own check ran after the head moved.
            assert_eq!(li.get(&head_path), head_before, "{op} moved the head");
        }
    }

    /// ⛔ K-34: a path whose strategy names a merge handler is DELEGATED (§5.3):
    /// `EXECUTE app/merge/test merge` with `{base, local, remote}`, and the
    /// handler's entity is what the path merges to — no conflict. It was a
    /// conflict entity for every such path, the delegation unbuilt. Peer-root
    /// (the owner) presents no capability; a caller presents its own.
    #[tokio::test]
    async fn a_path_whose_strategy_names_a_merge_handler_merges_to_what_the_handler_answers() {
        for as_caller in [false, true] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (vr, base, local, remote) = k34_diverged(&handler, &store, &li).await;
            let merged = k34_merged();
            let seen = Arc::new(K34Calls::default());
            let mut ctx = h7_merge_ctx(vr, &[]);
            ctx.execute_fn = Some(k34_execute_fn(
                seen.clone(),
                store.clone(),
                merged.clone(),
                merged.content_hash,
            ));
            if as_caller {
                // §9.5: the caller's capability also covers the bindings the
                // merge writes, under `system/tree`.
                arm_row1(
                    &mut ctx,
                    k34_cap(&["system/revision", "app/merge/test", "system/tree"]),
                );
            }
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "as_caller={as_caller}");
            assert_eq!(
                h7_status(&r),
                "merged",
                "as_caller={as_caller}: the handler resolved f"
            );
            assert_eq!(
                li.get(&format!("/{}/data/f", test_peer_id())),
                Some(merged.content_hash),
                "as_caller={as_caller}: f is the handler's entity"
            );
            let calls = seen.calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "as_caller={as_caller}: one delegation");
            let (h, op, params, presented) = &calls[0];
            assert_eq!((h.as_str(), op.as_str()), ("app/merge/test", "merge"));
            assert_eq!(
                *presented, as_caller,
                "the caller's capability is what is presented"
            );
            let v: ciborium::Value = ciborium::from_reader(params.as_slice()).unwrap();
            let field = |k: &str| {
                v.as_map()
                    .unwrap()
                    .iter()
                    .find(|(key, _)| key.as_text() == Some(k))
                    .and_then(|(_, v)| v.as_bytes().map(|b| Hash::from_bytes(b).unwrap()))
            };
            // The two sides are the MERGE's (normalized under the deterministic
            // order, K-33), so every peer asks the handler the same question.
            assert_eq!(
                field("base"),
                Some(base),
                "the merge-request names the base"
            );
            let mut sides = [field("local").unwrap(), field("remote").unwrap()];
            sides.sort();
            let mut want = [local, remote];
            want.sort();
            assert_eq!(sides, want, "the merge-request names both sides");
        }
    }

    /// ⛔ K-34 authority `[MUST, v3.11]`: the merge handler runs under the
    /// CALLER's capability, never the revision handler's grant. A caller whose
    /// capability reaches `system/revision` but not the merge handler, and a
    /// merge serving no caller at all, do not delegate: `f` stays a conflict
    /// entity and the handler is never dispatched.
    #[tokio::test]
    async fn a_merge_handler_the_caller_cannot_reach_is_not_dispatched() {
        for (label, principal) in [
            (
                "caller without the merge handler",
                Some(k34_cap(&["system/revision", "system/tree"])),
            ),
            ("no caller (row 2)", None),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (vr, _, _, _) = k34_diverged(&handler, &store, &li).await;
            let merged = k34_merged();
            let seen = Arc::new(K34Calls::default());
            let mut ctx = h7_merge_ctx(vr, &[]);
            ctx.execute_fn = Some(k34_execute_fn(
                seen.clone(),
                store.clone(),
                merged.clone(),
                merged.content_hash,
            ));
            let row2 = principal.is_none();
            match principal {
                Some(p) => arm_row1(&mut ctx, p),
                None => ctx.peer_root = false,
            }
            let r = handler.handle(&ctx).await.unwrap();
            if row2 {
                // §9.5 + §6.3: a merge serving no caller has no authority for
                // its binding writes (*"if authority is null … DENY"*), so it
                // binds nothing — before G-20c-1 it bound them unchecked. Since
                // H-13 (KEPT §3f.5) the refusal is the operation's FIRST step,
                // ahead of the merge and of any delegation.
                assert_eq!(
                    (
                        r.status,
                        entity_handler::decode_error_entity(&r.result)
                            .and_then(|(c, _)| c)
                            .as_deref()
                    ),
                    (403, Some("capability_denied")),
                    "{label}: a merge with no caller writes no binding"
                );
            } else {
                assert_eq!(r.status, STATUS_OK, "{label}");
                assert_eq!(
                    h7_status(&r),
                    "merged_with_conflicts",
                    "{label}: f stays a conflict"
                );
            }
            assert!(
                seen.calls.lock().unwrap().is_empty(),
                "{label}: the merge handler was dispatched without the caller's authority"
            );
            assert_ne!(
                li.get(&format!("/{}/data/f", test_peer_id())),
                Some(merged.content_hash),
                "{label}: f took the undelegated handler's entity"
            );
        }
    }

    /// K-34, go's A-6 E4 dispositions 2 and 3: a handler that cannot be reached,
    /// or that resolves to an entity this peer does not hold, leaves the
    /// conflict entity — never a failed merge, never an unresolvable hash bound.
    #[tokio::test]
    async fn an_unreachable_or_unholdable_merge_handler_leaves_the_conflict() {
        for label in ["unreachable", "resolves to an entity not held"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (vr, _, _, _) = k34_diverged(&handler, &store, &li).await;
            let seen = Arc::new(K34Calls::default());
            let mut ctx = h7_merge_ctx(vr, &[]);
            ctx.peer_root = true;
            let merged = k34_merged();
            let unheld = Hash::new(0, [0xab; 32]);
            ctx.execute_fn = Some(if label == "unreachable" {
                Arc::new(|h: String, _op, _p, _o| {
                    Box::pin(
                        async move { Err(HandlerError::Internal(format!("no handler at {h}"))) },
                    )
                        as std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>>
                })
            } else {
                k34_execute_fn(seen.clone(), store.clone(), merged.clone(), unheld)
            });
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{label}: not a failed merge");
            assert_eq!(h7_status(&r), "merged_with_conflicts", "{label}");
            let f = li.get(&format!("/{}/data/f", test_peer_id()));
            assert_ne!(f, Some(merged.content_hash), "{label}");
            assert_ne!(f, Some(unheld), "{label}: an unheld hash was bound");
        }
    }

    /// A stub remote that counts what it is asked for: `pull` must refuse a bad
    /// rule before it dials.
    fn h7_counting_execute_fn(
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> entity_handler::ExecuteFn {
        Arc::new(move |_h, _op, _p, _o| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Err(HandlerError::Internal("the remote was dialled".into())) })
        })
    }

    fn h7_pull_ctx(rule: &[(&str, &str)]) -> HandlerContext {
        let mut extra = vec![("remote", entity_ecf::text("remote-peer-id"))];
        for (k, v) in rule {
            extra.push((*k, entity_ecf::text(*v)));
        }
        // The owner, as `h7_merge_ctx`.
        owner_ctx("pull", make_params("data/", extra))
    }

    /// `REV-PER-CALL-REJECTS` on `pull` (§3c.3 item 4): *"before anything is
    /// fetched or merged"*. Two steps fail on every input: the remote is
    /// reachable (a counting stub), and the rule is outside §2.3's tables. The
    /// answer is the rule's `400 invalid_strategy` and the stub saw **zero**
    /// calls — the merge would refuse it too, but only after the dial; only the
    /// count tells the two sites apart. The valid twin dials.
    ///
    /// Falsified: `handle_pull`'s `per_call_rule_or_refusal` call removed → RED:
    /// the stub is dialled and the answer is `502 remote_fetch_failed`.
    #[tokio::test]
    async fn h7_pull_refuses_a_bad_rule_before_it_fetches() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for rule in [
            &[("deletion_resolution", "keep-both")][..],
            &[("deletion_resolution", "lww")][..],
            &[("strategy", "handler")][..],
            &[("strategy", "not-a-strategy")][..],
        ] {
            let mut ctx = h7_pull_ctx(rule);
            ctx.execute_fn = Some(h7_counting_execute_fn(calls.clone()));
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(
                (r.status, h7_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("invalid_strategy")),
                "pull carrying {rule:?}"
            );
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "pull carrying {rule:?} dialled the remote before refusing the rule"
            );
        }
        let mut ctx = h7_pull_ctx(&[("deletion_resolution", "deletion-wins")]);
        ctx.execute_fn = Some(h7_counting_execute_fn(calls.clone()));
        let r = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, STATUS_BAD_GATEWAY,
            "the valid twin reaches the stub"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// An `execute_fn` that routes `pull`'s outbound `fetch` / `fetch-entities`
    /// to a second, real `RevisionHandler` over its own stores — the remote.
    fn h7_route_to(remote: Arc<RevisionHandler>) -> entity_handler::ExecuteFn {
        Arc::new(move |_h, op, params, _o| {
            let remote = remote.clone();
            Box::pin(async move { remote.handle(&owner_ctx(&op, params)).await })
        })
    }

    /// Two peers that share `v0`, then diverge: the remote edits `f` (or `a.md`)
    /// and the local deletes `f` (or edits `b`). Version identity is `{root,
    /// parents}`, so committing the same bytes on both yields the same `v0`.
    async fn h7_two_peers(
        delete: bool,
    ) -> (
        RevisionHandler,
        Arc<MemoryLocationIndex>,
        Arc<RevisionHandler>,
    ) {
        let (rs, rl) = make_stores();
        let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
        let (ls, ll) = make_stores();
        let local = make_handler(ls.clone(), ll.clone());
        let (edited, other) = if delete {
            ("data/f", "data/s")
        } else {
            ("data/a.md", "data/b")
        };
        for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
            put_entity(s.as_ref(), l.as_ref(), edited, "base");
            put_entity(s.as_ref(), l.as_ref(), other, "other");
            h7_commit(h).await;
        }
        assert_eq!(
            h7_head(&rl),
            h7_head(&ll),
            "setup: both peers hold the same v0"
        );
        put_entity(rs.as_ref(), rl.as_ref(), edited, "remote-edit");
        h7_commit(&remote).await;
        if delete {
            ll.remove(&format!("/{}/{}", test_peer_id(), edited));
        } else {
            // Both sides edit `a.md`, so a strategy decides it — a one-sided
            // edit never reaches one (§4.4.4, K-72).
            put_entity(ls.as_ref(), ll.as_ref(), edited, "local-edit");
            put_entity(ls.as_ref(), ll.as_ref(), other, "local-edit");
        }
        h7_commit(&local).await;
        (local, ll, remote)
    }

    /// Two peers that share `v0`; then the remote adds `extra` leaves and the
    /// local edits `b`. The local's `pull` must receive every new leaf.
    async fn deferring_two_peers(
        extra: usize,
    ) -> (
        RevisionHandler,
        Arc<MemoryLocationIndex>,
        Arc<RevisionHandler>,
        Vec<Hash>,
    ) {
        let (local, ll, remote, _rl, leaves) =
            deferring_two_peers_at(extra, entity_handler::DEFAULT_RESPONSE_FRAME_BUDGET).await;
        (local, ll, remote, leaves)
    }

    /// [`deferring_two_peers`], the remote's own `fetch-entities` bounded at
    /// `budget`; the remote's index too.
    async fn deferring_two_peers_at(
        extra: usize,
        budget: u64,
    ) -> (
        RevisionHandler,
        Arc<MemoryLocationIndex>,
        Arc<RevisionHandler>,
        Arc<MemoryLocationIndex>,
        Vec<Hash>,
    ) {
        let (rs, rl) = make_stores();
        let remote = Arc::new(make_handler(rs.clone(), rl.clone()).with_frame_budget(budget));
        let (ls, ll) = make_stores();
        let local = make_handler(ls.clone(), ll.clone());
        for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
            put_entity(s.as_ref(), l.as_ref(), "data/a", "base");
            put_entity(s.as_ref(), l.as_ref(), "data/b", "other");
            h7_commit(h).await;
        }
        let leaves = (0..extra)
            .map(|i| {
                put_entity(
                    rs.as_ref(),
                    rl.as_ref(),
                    &format!("data/n{i}"),
                    &format!("n{i}"),
                )
            })
            .collect();
        h7_commit(&remote).await;
        put_entity(ls.as_ref(), ll.as_ref(), "data/b", "local-edit");
        h7_commit(&local).await;
        (local, ll, remote, rl, leaves)
    }

    /// The remote, behind a responder that stops at a frame budget of
    /// `per_response` entities on `fetch-entities`: what it serves past that is
    /// listed in `deferred`, and `too_large` is answered in `missing` and
    /// `too_large` (the `deferred` proposal DRAFT 2, D-1, D-5). Records every
    /// `fetch-entities` request.
    fn deferring_route(
        remote: Arc<RevisionHandler>,
        per_response: usize,
        too_large: Option<Hash>,
        asks: Arc<std::sync::Mutex<Vec<Vec<Hash>>>>,
    ) -> entity_handler::ExecuteFn {
        let route = h7_route_to(remote);
        Arc::new(move |h, op, params, o| {
            let fetch = route(h, op.clone(), params.clone(), o);
            let asks = asks.clone();
            Box::pin(async move {
                let r = fetch.await?;
                if op != "fetch-entities" || r.status != STATUS_OK {
                    return Ok(r);
                }
                let (_, _, asked) = decode_fetch_entities_params(&params.data).unwrap();
                asks.lock().unwrap().push(asked.clone());
                let (_, included) = decode_envelope(&r.result.data).unwrap();
                let held: std::collections::HashMap<Hash, Entity> = included.into_iter().collect();
                let (mut found, mut missing, mut deferred, mut big) =
                    (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                let mut served = std::collections::HashMap::new();
                for h in asked {
                    match held.get(&h) {
                        _ if Some(h) == too_large => {
                            missing.push(h);
                            big.push(h);
                        }
                        Some(e) if found.len() < per_response => {
                            found.push(h);
                            served.insert(h, e.clone());
                        }
                        Some(_) => deferred.push(h),
                        None => missing.push(h),
                    }
                }
                let list = |hs: &[Hash]| {
                    entity_ecf::Value::Array(
                        hs.iter()
                            .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                            .collect(),
                    )
                };
                let mut fields = vec![
                    (entity_ecf::text("found"), list(&found)),
                    (entity_ecf::text("missing"), list(&missing)),
                ];
                if !deferred.is_empty() {
                    fields.push((entity_ecf::text("deferred"), list(&deferred)));
                }
                if !big.is_empty() {
                    fields.push((entity_ecf::text("too_large"), list(&big)));
                }
                let root = Entity::new(
                    "system/revision/fetch-entities-result",
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
                )
                .unwrap();
                Ok(HandlerResult::ok(build_envelope_result(root, served)))
            })
        })
    }

    /// ⛔ **A `pull` completes a closure its remote defers one entity at a
    /// time** (the `deferred` proposal DRAFT 2, D-2, D-4): 40 new leaves over a
    /// responder that serves one per `fetch-entities` take more than 40 rounds.
    /// Each round makes progress, and the pull merges every leaf.
    ///
    /// Mutation run: the round loop bounded at 32 rounds again → RED (`502
    /// remote_fetch_failed`, *did not arrive whole*).
    #[tokio::test]
    async fn a_pull_completes_a_closure_deferred_one_entity_per_response() {
        let (local, ll, remote, leaves) = deferring_two_peers(40).await;
        let asks = Arc::default();
        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(deferring_route(remote, 1, None, asks));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let head = h7_head(&ll).unwrap();
        let bound = local.get_version_bindings(head).await.unwrap();
        for (i, h) in leaves.iter().enumerate() {
            assert_eq!(bound.get(&format!("n{i}")), Some(h), "n{i} was not merged");
        }
    }

    /// The remote's own answer to a `fetch-entities` for `hashes` against its
    /// head at `data/`: the result's lists, by name.
    async fn fetch_lists(
        remote: &RevisionHandler,
        rl: &MemoryLocationIndex,
        hashes: &[Hash],
    ) -> std::collections::HashMap<String, Vec<Hash>> {
        let head = h7_head(rl).unwrap();
        let version = remote.content_store.load(&head).await.unwrap().unwrap();
        let root = decode_revision_entry(&version).unwrap().root;
        let params = build_fetch_entities_params_entity("data/", root, hashes).unwrap();
        let r = remote
            .handle(&owner_ctx("fetch-entities", params))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let (root_entity, _) = decode_envelope(&r.result.data).unwrap();
        ["found", "missing", "deferred", "too_large"]
            .into_iter()
            .map(|k| (k.to_string(), hash_list_field(&root_entity.data, k)))
            .collect()
    }

    /// ⛔ **DEFER-FETCH-ENTITIES at the responder** (the `deferred` proposal
    /// DRAFT 2, D-1): `fetch-entities` respects its frame budget. Over it, a
    /// request-order prefix is `found`, every other servable hash `deferred`,
    /// and nothing it serves is `missing`. And a `pull` from that bounded
    /// remote — a real responder, not a rewritten answer — merges every leaf.
    ///
    /// Mutation run: the `Placement::Defer` arm in `handle_fetch_entities`
    /// replaced by `Include` → RED (unbounded: nothing deferred); pushing to
    /// `missing` instead → RED (the pull is short).
    #[tokio::test]
    async fn a_bounded_fetch_entities_defers_and_a_pull_from_it_completes() {
        let (local, ll, remote, rl, leaves) = deferring_two_peers_at(40, 2048).await;
        let lists = fetch_lists(&remote, &rl, &leaves).await;
        assert!(!lists["found"].is_empty(), "progress");
        assert!(
            !lists["deferred"].is_empty(),
            "control: the budget bounds it"
        );
        assert!(
            lists["missing"].is_empty(),
            "a servable hash is never missing"
        );
        assert_eq!(lists["found"], leaves[..lists["found"].len()], "a prefix");
        assert_eq!(
            lists["deferred"],
            leaves[lists["found"].len()..],
            "the rest"
        );

        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(h7_route_to(remote));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let bound = local
            .get_version_bindings(h7_head(&ll).unwrap())
            .await
            .unwrap();
        for (i, h) in leaves.iter().enumerate() {
            assert_eq!(bound.get(&format!("n{i}")), Some(h), "n{i} was not merged");
        }
    }

    /// ⛔ **DEFER-TERMINAL + DEFER-TOO-LARGE at `fetch-entities`** (D-1, D-5):
    /// a hash not in the snapshot is `missing` and never `deferred`, before and
    /// after the budget fills; an entity alone over the budget is `missing` +
    /// `too_large`, and the response goes on past it.
    #[tokio::test]
    async fn fetch_entities_says_too_large_and_never_defers_what_it_does_not_serve() {
        let (_local, _ll, remote, rl, leaves) = deferring_two_peers_at(12, 900).await;
        let stranger = Entity::new("system/peer", b"\x40".to_vec())
            .unwrap()
            .content_hash;
        let mut ask = vec![stranger];
        ask.extend(&leaves);
        ask.push(stranger);
        let lists = fetch_lists(&remote, &rl, &ask).await;
        assert!(!lists["deferred"].is_empty(), "control: the budget filled");
        assert_eq!(lists["missing"], vec![stranger, stranger]);
        assert!(!lists["deferred"].contains(&stranger));
        assert_eq!(
            lists["found"].len() + lists["missing"].len() + lists["deferred"].len(),
            ask.len(),
            "every requested hash in exactly one list"
        );

        let tiny = RevisionHandler::new(
            remote.content_store.clone(),
            remote.location_index.clone(),
            test_peer_id(),
        )
        .with_frame_budget(64 + 2 * entity_handler::HASH_LIST_ENTRY_COST);
        let lists = fetch_lists(&tiny, &rl, &leaves[..2]).await;
        assert_eq!(lists["too_large"], leaves[..2], "alone over the budget");
        assert_eq!(lists["missing"], leaves[..2]);
        assert!(lists["found"].is_empty() && lists["deferred"].is_empty());
    }

    /// ⛔ **`too_large` ends the `pull` on this connection and says so** (D-5):
    /// one new leaf is too large for the connection. The answer is `502
    /// entity_too_large` (DRAFT 3) naming it, and no request after the one that
    /// answered it names it again.
    ///
    /// Mutation run: the `too_large` check in `handle_pull` removed → RED
    /// (asked twice; the message is *did not arrive whole*).
    #[tokio::test]
    async fn a_pull_stops_at_a_too_large_entity_and_does_not_ask_again() {
        let (local, _ll, remote, leaves) = deferring_two_peers(3).await;
        let big = leaves[1];
        let asks: Arc<std::sync::Mutex<Vec<Vec<Hash>>>> = Arc::default();
        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(deferring_route(remote, usize::MAX, Some(big), asks.clone()));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(
            status_and_code(&r),
            (STATUS_BAD_GATEWAY, Some("entity_too_large".to_string())),
            "DRAFT 3 D-5: distinct from the `remote_fetch_failed` a caller retries"
        );
        let message = decode_result_field(&r.result, "message")
            .and_then(|v| v.as_text().map(str::to_string))
            .unwrap_or_default();
        assert!(
            message.contains("too large") && message.contains(&big.to_string()),
            "the refusal does not say why: {message}"
        );
        let asks = asks.lock().unwrap();
        assert_eq!(
            asks.iter().filter(|a| a.contains(&big)).count(),
            1,
            "the too-large leaf was asked for again: {asks:?}"
        );
    }

    /// `REV-PULL-PER-CALL-RULE` (§3c.4) and §3c.3 item 1 — **`pull` forwards
    /// both halves to its merge, unchanged.** Two real handlers, the follower's
    /// outbound fetch routed to the remote's. Under a match-all
    /// `preserve-on-conflict` config, a `pull` carrying `deletion-wins` resolves
    /// the delete-against-edit as a delete; the same pull without it keeps the
    /// edit. Under a `*.md` `manual` config, a `pull` carrying `source-wins`
    /// merges a divergent `.md` edit; without it, a conflict.
    ///
    /// This is the row go's `4e3df87` said it had and did not (`7df2c2c`): the
    /// merge's own override and pull's refusal are each covered above, and
    /// neither can see a `pull` that validates the rule and then drops it.
    ///
    /// Falsified: the two `merge_fields.push` lines in `handle_pull` removed →
    /// RED on both forwarding arms.
    #[tokio::test]
    async fn h7_pull_forwards_the_per_call_rule_to_its_merge() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        for (rule, want_deleted) in [
            (&[][..], false),
            (&[("deletion_resolution", "deletion-wins")][..], true),
        ] {
            let (local, ll, remote) = h7_two_peers(true).await;
            h7_merge_config(&local, "*", None, Some("preserve-on-conflict")).await;
            let mut ctx = h7_pull_ctx(rule);
            ctx.execute_fn = Some(h7_route_to(remote));
            let r = local.handle(&ctx).await.unwrap();
            // Status and merge-result status asserted apart: `merged` is a
            // result value, not a refusal code, and the vocabulary gate reads
            // a `STATUS_*` constant followed by a literal as an emit site.
            assert_eq!(r.status, STATUS_OK, "pull {rule:?}");
            assert_eq!(h7_status(&r), "merged", "pull {rule:?}");
            let f = local
                .get_version_bindings(h7_head(&ll).unwrap())
                .await
                .unwrap()
                .get("f")
                .copied();
            assert_eq!(
                f == Some(marker),
                want_deleted,
                "pull carrying {rule:?} under a match-all preserve-on-conflict config: \
                 f = {f:?} — pull forwards deletion_resolution to its merge (§3c.3 item 1)"
            );
        }
        for (rule, want) in [
            (&[][..], "merged_with_conflicts"),
            (&[("strategy", "source-wins")][..], "merged"),
        ] {
            let (local, _ll, remote) = h7_two_peers(false).await;
            h7_merge_config(&local, "*.md", Some("manual"), None).await;
            let mut ctx = h7_pull_ctx(rule);
            ctx.execute_fn = Some(h7_route_to(remote));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(
                (r.status, h7_status(&r).as_str()),
                (STATUS_OK, want),
                "pull carrying {rule:?} under a *.md manual config — pull forwards \
                 strategy to its merge (§3c.3 item 1)"
            );
        }
    }

    // -----------------------------------------------------------------------
    // PLAN-2026-11-18-a step 3 (K-41): a version, config or branch pointer this
    // peer holds and cannot READ is `(500, storage_error)`, never the answer
    // its absence gave. Every row drives `handler.handle`.
    // -----------------------------------------------------------------------

    fn cold_handler(
        store: Arc<entity_store::testing::ColdBodiesStore>,
        li: Arc<MemoryLocationIndex>,
    ) -> RevisionHandler {
        RevisionHandler::new(store, entity_store::Unhooked::over(li), test_peer_id())
    }

    fn storage_pair(r: &HandlerResult) -> (u32, Option<String>) {
        (
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
        )
    }

    /// `v0 ← v1 ← v2`, head at `v0`, merge `v2`: a fast-forward (the control).
    /// With `v1` unreadable, the ancestor walk skipped it: `v0` read as no
    /// ancestor of `v2`, the heads as diverged, the merge base as none — a
    /// three-way merge of a fast-forward (`200`). Now `(500, storage_error)`.
    #[tokio::test]
    async fn an_unreadable_version_in_the_ancestry_is_a_storage_error_not_a_divergence() {
        for unreadable in [false, true] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let li = Arc::new(MemoryLocationIndex::new());
            let handler = cold_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/f", "0");
            let v0 = h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/f", "1");
            let v1 = h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/f", "2");
            let v2 = h7_commit(&handler).await;
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
            if unreadable {
                store.make_unreadable(v1);
            }
            let r = handler.handle(&h7_merge_ctx(v2, &[])).await.unwrap();
            if unreadable {
                assert_eq!(
                    storage_pair(&r),
                    (500, Some("storage_error".into())),
                    "an unreadable ancestor was skipped: status {:?}",
                    h7_status(&r)
                );
            } else {
                // Status and result literal asserted apart: a `(STATUS_X, "…")`
                // tuple reads as an emitted code to `status_code_vocabulary.rs`.
                assert_eq!(r.status, STATUS_OK);
                assert_eq!(h7_status(&r), "fast_forward", "control");
            }
        }
    }

    /// `log` over `v0 ← v1 ← v2` with `v1` unreadable: the walk ended at it
    /// and served `[v2]` as the whole history (`200`). Now `(500,
    /// storage_error)`.
    #[tokio::test]
    async fn an_unreadable_version_in_the_log_is_a_storage_error_not_a_shorter_history() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = cold_handler(store.clone(), li.clone());
        put_entity(store.as_ref(), li.as_ref(), "data/f", "0");
        h7_commit(&handler).await;
        put_entity(store.as_ref(), li.as_ref(), "data/f", "1");
        let v1 = h7_commit(&handler).await;
        put_entity(store.as_ref(), li.as_ref(), "data/f", "2");
        h7_commit(&handler).await;
        store.make_unreadable(v1);
        let r = handler
            .handle(&owner_ctx("log", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(storage_pair(&r), (500, Some("storage_error".into())));
    }

    /// `commit` after unbinding `f`, with the parent version unreadable: the
    /// parent's bindings read as none, so `f` got no deletion marker and the
    /// new version recorded its deletion as mere absence (`200`) — which a
    /// merge preserves from the other side. Now `(500, storage_error)`, and
    /// the head does not move.
    #[tokio::test]
    async fn an_unreadable_parent_at_commit_is_a_storage_error_not_a_lost_deletion() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = cold_handler(store.clone(), li.clone());
        put_entity(store.as_ref(), li.as_ref(), "data/f", "0");
        put_entity(store.as_ref(), li.as_ref(), "data/s", "s");
        let v0 = h7_commit(&handler).await;
        li.remove(&format!("/{}/data/f", test_peer_id()));
        store.make_unreadable(v0);
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(
            storage_pair(&r),
            (500, Some("storage_error".into())),
            "an unreadable parent dropped the deletion marker"
        );
        assert_eq!(h7_head(&li), Some(v0), "the head does not move");
    }

    /// A `*.md` path config says `source-wins`, so a merge where both sides
    /// edited `a.md` resolves it cleanly (the control). With the config
    /// unreadable, the cascade skipped it and the merge fell to three-way, a
    /// conflict — by a rule nobody set. Now `(500, storage_error)`.
    #[tokio::test]
    async fn an_unreadable_merge_config_is_a_storage_error_not_a_different_strategy() {
        for unreadable in [false, true] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let li = Arc::new(MemoryLocationIndex::new());
            let handler = cold_handler(store.clone(), li.clone());
            h7_merge_config(&handler, "*.md", Some("source-wins"), None).await;
            put_entity(store.as_ref(), li.as_ref(), "data/a.md", "base");
            put_entity(store.as_ref(), li.as_ref(), "data/b", "b0");
            let v0 = h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/a.md", "remote-edit");
            let vr = h7_commit(&handler).await;
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
            put_entity(store.as_ref(), li.as_ref(), "data/a.md", "local-edit");
            put_entity(store.as_ref(), li.as_ref(), "data/b", "b-local");
            h7_commit(&handler).await;
            if unreadable {
                let cfg = li
                    .get(&format!(
                        "/{}/system/revision/config/merge/path/h7",
                        test_peer_id()
                    ))
                    .expect("the merge config is bound");
                store.make_unreadable(cfg);
            }
            let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
            if unreadable {
                assert_eq!(
                    storage_pair(&r),
                    (500, Some("storage_error".into())),
                    "an unreadable merge config was skipped: status {:?}",
                    h7_status(&r)
                );
            } else {
                // Status and result literal asserted apart: a `(STATUS_X, "…")`
                // tuple reads as an emitted code to `status_code_vocabulary.rs`.
                assert_eq!(r.status, STATUS_OK);
                assert_eq!(h7_status(&r), "merged", "control");
            }
        }
    }

    /// ⛔ **A config delete whose unbind the pipeline refuses answers that
    /// refusal's pair, never `200`** (step 4). Before: the synchronous remove
    /// on the peer's pipeline was refused in silence and the delete answered
    /// as done with the config still bound. A local peer id that is not a
    /// peer id (§5.4) is refused by every pipeline write, so the config is
    /// seeded under the pipeline, in the index it wraps.
    #[tokio::test]
    async fn a_config_delete_whose_unbind_is_refused_answers_the_refusal() {
        let peer = "peerx";
        let store = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let handler = RevisionHandler::new(store.clone(), pipeline, peer.to_string());
        let abs = resolve_prefix("project/", peer);
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "auto_version" => entity_ecf::bool_val(false),
            "prefix" => entity_ecf::text(&abs)
        });
        let cfg = store
            .put(Entity::new("system/revision/config", data).unwrap())
            .unwrap();
        let cfg_path = rev_config_path(peer, &prefix_hash(&abs));
        inner.set(&cfg_path, cfg);
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("my-project", "delete", None, Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code(&r).as_deref()),
            (400, Some("invalid_path")),
            "a refused unbind was answered as deleted"
        );
        assert_eq!(inner.get(&cfg_path), Some(cfg), "it stays bound");
    }

    // -----------------------------------------------------------------------
    // ⛔ core -L at REVISION (A-67 DRAFT 3 §1–§3, Amendment 2 §14.1; go
    // `-20-c` §3 item 5, `-21-b` §1.3). Every row drives `handler.handle` and
    // compares an inadmissible hash's answer, BYTE FOR BYTE, with the same
    // request at a second peer that never held it (the TREE half's instrument:
    // `TESTING-AND-EVIDENCE.md`, *a refusal row passes vacuously …*).
    // -----------------------------------------------------------------------

    mod l_admission {
        use super::*;

        /// One operation's params, built over the peer it runs at.
        type ParamsFor = Box<dyn Fn(&Peer) -> Entity>;

        /// The answer as bytes: status and the result entity's address.
        fn answer(r: &HandlerResult) -> (u32, Hash) {
            (r.status, r.result.content_hash)
        }

        /// A caller reaching `system/revision` and `system/tree` everywhere.
        fn full() -> entity_capability::CapabilityToken {
            row1_cap(&["/*/*"])
        }

        /// A caller that may read and write everything except `data/private/`.
        fn partial() -> entity_capability::CapabilityToken {
            let mut cap = full();
            cap.grants[0].resources = entity_capability::PathScope::with_exclude(
                vec!["/*/*".into()],
                vec![format!("/{}/data/private/*", test_peer_id())],
            );
            cap
        }

        fn as_caller(
            op: &str,
            params: Entity,
            cap: entity_capability::CapabilityToken,
        ) -> HandlerContext {
            let mut ctx = owner_ctx(op, params);
            arm_row1(&mut ctx, cap);
            ctx
        }

        fn hash_bytes(h: Hash) -> entity_ecf::Value {
            entity_ecf::Value::Bytes(h.to_bytes().to_vec())
        }

        fn params(ty: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
            let fields = fields
                .into_iter()
                .map(|(k, v)| (entity_ecf::text(k), v))
                .collect();
            Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))).unwrap()
        }

        async fn commit_at(handler: &RevisionHandler, prefix: &str) -> Hash {
            let r = handler
                .handle(&owner_ctx("commit", make_params(prefix, vec![])))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "setup commit at {prefix}");
            extract_version_hash(&r.result)
        }

        async fn index_of(li: &MemoryLocationIndex) -> Vec<(String, Hash)> {
            entity_store::scan_all(li, "/")
                .await
                .unwrap()
                .into_iter()
                .map(|e| (e.path, e.hash))
                .collect()
        }

        /// One peer: `data/` committed twice (`v1 ← v2`, head `v2`) and, when
        /// `other`, a version of `other/` — held here for another history.
        struct Peer {
            handler: RevisionHandler,
            store: Arc<MemoryContentStore>,
            li: Arc<MemoryLocationIndex>,
            v1: Hash,
            v2: Hash,
            v_other: Option<Hash>,
        }

        async fn peer(other: bool) -> Peer {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            let v1 = commit_at(&handler, "data/").await;
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
            let v2 = commit_at(&handler, "data/").await;
            let v_other = if other {
                put_entity(store.as_ref(), li.as_ref(), "other/x", "secret");
                Some(commit_at(&handler, "other/").await)
            } else {
                None
            };
            Peer {
                handler,
                store,
                li,
                v1,
                v2,
                v_other,
            }
        }

        /// Each version row (go `-20-c` §3 item 5), naming `v` — and, where
        /// the row needs a second version, an admitted one beside it.
        fn version_rows(v: Hash, admitted: Hash) -> Vec<(&'static str, Entity)> {
            let pfx = || ("prefix", entity_ecf::text("data/"));
            vec![
                (
                    "checkout",
                    params(
                        "system/revision/checkout-params",
                        vec![pfx(), ("version", hash_bytes(v))],
                    ),
                ),
                (
                    "merge",
                    params(
                        "system/revision/merge-params",
                        vec![pfx(), ("remote_version", hash_bytes(v))],
                    ),
                ),
                (
                    "cherry-pick",
                    params(
                        "system/revision/cherry-pick-params",
                        vec![pfx(), ("version", hash_bytes(v))],
                    ),
                ),
                (
                    "revert",
                    params(
                        "system/revision/revert-params",
                        vec![pfx(), ("version", hash_bytes(v))],
                    ),
                ),
                (
                    "branch",
                    params(
                        "system/revision/branch-params",
                        vec![
                            pfx(),
                            ("action", entity_ecf::text("create")),
                            ("name", entity_ecf::text("b")),
                            ("from", hash_bytes(v)),
                        ],
                    ),
                ),
                (
                    "tag",
                    params(
                        "system/revision/tag-params",
                        vec![
                            pfx(),
                            ("action", entity_ecf::text("create")),
                            ("name", entity_ecf::text("t")),
                            ("version", hash_bytes(v)),
                        ],
                    ),
                ),
                (
                    "diff",
                    params(
                        "system/revision/diff-params",
                        vec![
                            pfx(),
                            ("base", hash_bytes(v)),
                            ("target", hash_bytes(admitted)),
                        ],
                    ),
                ),
                (
                    "diff",
                    params(
                        "system/revision/diff-params",
                        vec![
                            pfx(),
                            ("base", hash_bytes(admitted)),
                            ("target", hash_bytes(v)),
                        ],
                    ),
                ),
                (
                    "log",
                    params(
                        "system/revision/log-params",
                        vec![pfx(), ("start_at", hash_bytes(v))],
                    ),
                ),
                (
                    "find-ancestor",
                    params(
                        "system/revision/ancestor-params",
                        vec![
                            pfx(),
                            ("version_a", hash_bytes(v)),
                            ("version_b", hash_bytes(admitted)),
                        ],
                    ),
                ),
            ]
        }

        /// ⛔ **A version the caller names is admitted only from the named
        /// prefix's history** (A-67 §1/§2/§3; -L L1–L3). At every one of the
        /// nine version rows, a caller allowed EVERYTHING on the paths names
        /// `v_other` — a version this peer holds for `other/`'s history. It is
        /// answered `404 version_not_found`, byte-identically to a peer that
        /// never held it, and NOTHING is written (no head, branch or tag). Before
        /// the fix checkout bound `other/x`'s bytes under `data/`, branch and
        /// tag pointed at it, diff listed its bindings, log walked it,
        /// find-ancestor answered `200`.
        ///
        /// Mutation run (2026-11-21): `admit_version`'s principal arm read as
        /// the owner's (*held = admitted*) → RED at every row.
        #[tokio::test]
        async fn a_version_of_another_history_answers_as_one_not_held_at_every_version_row() {
            let probe = peer(true).await;
            let v_other = probe.v_other.unwrap();
            let rows = version_rows(v_other, probe.v2).len();
            // Every row is driven and every failure named, so a mutation run
            // shows WHICH rows a change reaches, not only the first.
            let mut failed = Vec::new();
            for i in 0..rows {
                let a = peer(true).await;
                let b = peer(false).await;
                assert_eq!((a.v1, a.v2), (b.v1, b.v2), "setup: one history at both");
                let (op, p) = version_rows(v_other, a.v2).swap_remove(i);
                let before = index_of(&a.li).await;
                let at_a = a
                    .handler
                    .handle(&as_caller(op, p.clone(), full()))
                    .await
                    .unwrap();
                let at_b = b.handler.handle(&as_caller(op, p, full())).await.unwrap();
                let pair = status_and_code(&at_a);
                if pair != (STATUS_NOT_FOUND, Some("version_not_found".to_string())) {
                    failed.push(format!("{op} (row {i}): answered {pair:?}"));
                }
                if answer(&at_a) != answer(&at_b) {
                    failed.push(format!(
                        "{op} (row {i}): held-not-admitted and not-held differ (L2)"
                    ));
                }
                if index_of(&a.li).await != before {
                    failed.push(format!("{op} (row {i}): wrote"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// The control for the row above: the same nine rows naming a version
        /// OF the history are not refused as not held. Without it the row above
        /// would pass under a handler that refused everything.
        #[tokio::test]
        async fn a_version_of_the_named_history_is_admitted_at_every_version_row() {
            let probe = peer(true).await;
            let rows = version_rows(probe.v2, probe.v1).len();
            for i in 0..rows {
                let a = peer(true).await;
                let (op, p) = version_rows(a.v2, a.v1).swap_remove(i);
                let r = a.handler.handle(&as_caller(op, p, full())).await.unwrap();
                assert_ne!(
                    status_and_code(&r),
                    (STATUS_NOT_FOUND, Some("version_not_found".to_string())),
                    "control: {op} (row {i}) naming a version of data/'s history"
                );
                assert!(
                    r.status < 400,
                    "control: {op} (row {i}) answered {:?}",
                    status_and_code(&r)
                );
            }
        }

        /// ⛔ **-L Amendment 5 item 2: a history is readable only under `get`
        /// of the prefix ITSELF.** A caller whose `get` reaches only
        /// `data/sub/*` is refused `403 capability_denied` at the three
        /// operations that read a history from its head (`fetch`, `fetch-diff`
        /// with and without a base, `log`; go `-21-b` §1.3 item 4), and cannot
        /// name one of its versions (`404 version_not_found`). A caller with
        /// `get` over `data/*` is the control.
        ///
        /// Mutation run: `history_readable` answering `true` → RED (fetch,
        /// fetch-diff and log `200`; checkout bound).
        #[tokio::test]
        async fn a_history_is_read_only_under_get_of_the_prefix_itself() {
            let pid = test_peer_id();
            for (label, cap, readable) in [
                (
                    "get under data/sub/ only",
                    row1_cap(&[&format!("/{pid}/data/sub/*")]),
                    false,
                ),
                (
                    "get over data/*",
                    row1_cap(&[&format!("/{pid}/data/*")]),
                    true,
                ),
            ] {
                let a = peer(false).await;
                let reads = [
                    ("fetch", make_params("data/", vec![])),
                    ("fetch-diff", make_params("data/", vec![])),
                    (
                        "fetch-diff",
                        make_params("data/", vec![("base", hash_bytes(a.v1))]),
                    ),
                    ("log", make_params("data/", vec![])),
                ];
                for (op, p) in reads {
                    let r = a
                        .handler
                        .handle(&as_caller(op, p, cap.clone()))
                        .await
                        .unwrap();
                    if readable {
                        assert_eq!(r.status, STATUS_OK, "control ({label}): {op}");
                    } else {
                        assert_eq!(
                            status_and_code(&r),
                            (STATUS_FORBIDDEN, Some("capability_denied".to_string())),
                            "{label}: {op}"
                        );
                    }
                }
                let r = a
                    .handler
                    .handle(&as_caller(
                        "diff",
                        params(
                            "system/revision/diff-params",
                            vec![
                                ("prefix", entity_ecf::text("data/")),
                                ("base", hash_bytes(a.v1)),
                                ("target", hash_bytes(a.v2)),
                            ],
                        ),
                        cap.clone(),
                    ))
                    .await
                    .unwrap();
                if readable {
                    assert_eq!(r.status, STATUS_OK, "control ({label}): diff");
                } else {
                    // A-67 §15.3 (arch `-22-a` G-21b-9): `diff` takes the
                    // history gate, so this is the capability's `403`, decided
                    // before either version is admitted. It was `404
                    // version_not_found` from admission.
                    assert_eq!(
                        status_and_code(&r),
                        (STATUS_FORBIDDEN, Some("capability_denied".to_string())),
                        "{label}: diff of the history's own versions"
                    );
                }
            }
        }

        /// The keys of a result map field (`added`/`removed`/`changed`).
        fn map_keys(result: &Entity, field: &str) -> Vec<String> {
            let mut keys: Vec<String> = decode_result_field(result, field)
                .and_then(|v| v.as_map().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(k, _)| k.as_text().map(str::to_string))
                .collect();
            keys.sort();
            keys
        }

        fn uint_field(result: &Entity, field: &str) -> u64 {
            decode_result_field(result, field)
                .and_then(|v| v.as_integer())
                .map(|i| u64::try_from(i).unwrap())
                .unwrap_or_else(|| panic!("no {field}"))
        }

        /// `data/` committed as `v1` and then `v2`, each with a readable and a
        /// `private/` instance of every diff class: changed (`foo`,
        /// `private/s`), added (`bar`, `private/new`), removed (`gone`,
        /// `private/gone`), unchanged (`keep`, `private/same`).
        async fn per_path_peer() -> (Peer, Hash, Hash) {
            let a = peer(false).await;
            let (store, li) = (a.store.as_ref(), a.li.as_ref());
            let pid = test_peer_id();
            for (p, c) in [
                ("data/keep", "k"),
                ("data/gone", "g"),
                ("data/private/s", "s1"),
                ("data/private/same", "same"),
                ("data/private/gone", "pg"),
            ] {
                put_entity(store, li, p, c);
            }
            let v1 = commit_at(&a.handler, "data/").await;
            put_entity(store, li, "data/foo", "v3");
            put_entity(store, li, "data/bar", "b");
            put_entity(store, li, "data/private/s", "s2");
            put_entity(store, li, "data/private/new", "n");
            li.remove(&format!("/{pid}/data/gone"));
            li.remove(&format!("/{pid}/data/private/gone"));
            let v2 = commit_at(&a.handler, "data/").await;
            (a, v1, v2)
        }

        /// ⛔ **A-67 §15.3: within an admitted history, `diff` answers per
        /// path** (arch `-22-a` G-21b-9; go `-22-a` §1 item 1). A caller whose
        /// one grant includes `/*/*` and excludes `data/private/*` — a real
        /// exclude, not `*` on `*`, which reads through any exclude — sees no
        /// `private/` path in `added`, `removed` or `changed`, and `unchanged`
        /// counts only what it may read. The readable change of every class is
        /// still shown. The same diff under `full()` is the control that the
        /// fixture HAS a `private/` entry of every class, so the filtered row
        /// cannot pass on an empty fixture.
        ///
        /// Mutations run (2026-11-22): `handle_diff`'s `retain` answering
        /// `true` → RED at both excluding rows, both `full()` rows GREEN, no
        /// other row in the crate red; `PathReader::may_read` answering `true`
        /// → RED here, at the status row and at two `fetch`/`fetch-entities`
        /// rows (the one predicate, every consumer).
        #[tokio::test]
        async fn diff_answers_per_path_under_an_exclude() {
            let (a, v1, v2) = per_path_peer().await;
            let diff = |cap, base: Hash, target: Hash| {
                as_caller(
                    "diff",
                    params(
                        "system/revision/diff-params",
                        vec![
                            ("prefix", entity_ecf::text("data/")),
                            ("base", hash_bytes(base)),
                            ("target", hash_bytes(target)),
                        ],
                    ),
                    cap,
                )
            };
            // A path unbound between two commits is carried in the later one
            // as §6.1's deletion marker, so forward it is `changed`; `removed`
            // is driven by the reverse diff.
            let mut failed = Vec::new();
            for (label, cap, (base, target), added, removed, changed, unchanged) in [
                (
                    "control, full, v1 → v2",
                    full(),
                    (v1, v2),
                    vec!["bar", "private/new"],
                    vec![],
                    vec!["foo", "gone", "private/gone", "private/s"],
                    2u64,
                ),
                (
                    "excluding data/private/, v1 → v2",
                    partial(),
                    (v1, v2),
                    vec!["bar"],
                    vec![],
                    vec!["foo", "gone"],
                    1u64,
                ),
                (
                    "control, full, v2 → v1",
                    full(),
                    (v2, v1),
                    vec![],
                    vec!["bar", "private/new"],
                    vec!["foo", "gone", "private/gone", "private/s"],
                    2u64,
                ),
                (
                    "excluding data/private/, v2 → v1",
                    partial(),
                    (v2, v1),
                    vec![],
                    vec!["bar"],
                    vec!["foo", "gone"],
                    1u64,
                ),
            ] {
                let r = a.handler.handle(&diff(cap, base, target)).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: {:?}", status_and_code(&r));
                let got = (
                    map_keys(&r.result, "added"),
                    map_keys(&r.result, "removed"),
                    map_keys(&r.result, "changed"),
                    uint_field(&r.result, "unchanged"),
                );
                let want = (
                    added.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    removed.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    changed.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    unchanged,
                );
                if got != want {
                    failed.push(format!("{label}: got {got:?}, want {want:?}"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// ⛔ **A-67 §15.3: `status` answers per path** (go G-22a-1). Under the
        /// same exclude, `pending` counts only readable changes and
        /// `conflicts` only conflicts recorded at a readable path; `head` is a
        /// version hash behind the history gate and is answered. `full()` is
        /// the control that the fixture holds a `private/` change and conflict.
        ///
        /// Mutations run (2026-11-22), each RED here alone with the `full()`
        /// row GREEN: the conflict filter answering `true` → `conflicts` 2;
        /// the pending filter dropped → `pending` 5.
        #[tokio::test]
        async fn status_answers_per_path_under_an_exclude() {
            let (a, _v1, v2) = per_path_peer().await;
            let (store, li) = (a.store.as_ref(), a.li.as_ref());
            let pid = test_peer_id();
            let ph = test_ph("data/");
            // Pending since v2: a readable change and two private ones, plus
            // v2's two deletion markers (`gone`, `private/gone`), which the
            // tree does not bind: 2 readable, 5 in all.
            put_entity(store, li, "data/foo", "v4");
            put_entity(store, li, "data/private/s", "s3");
            li.remove(&format!("/{pid}/data/private/same"));
            // A conflict at a readable path and one at a private path.
            for p in ["keep", "private/new"] {
                let h = put_entity(store, li, &format!("data/.c/{p}"), "conflict");
                li.remove(&format!("/{pid}/data/.c/{p}"));
                li.set(&rev_conflict_path(&pid, &ph, p), h);
            }
            let mut failed = Vec::new();
            for (label, cap, pending, conflicts) in [
                ("control, full", full(), 5u64, 2u64),
                ("excluding data/private/", partial(), 2u64, 1u64),
            ] {
                let r = a
                    .handler
                    .handle(&as_caller("status", make_params("data/", vec![]), cap))
                    .await
                    .unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: {:?}", status_and_code(&r));
                let got = (
                    uint_field(&r.result, "pending"),
                    uint_field(&r.result, "conflicts"),
                );
                if got != (pending, conflicts) {
                    failed.push(format!(
                        "{label}: (pending, conflicts) = {got:?}, want {:?}",
                        (pending, conflicts)
                    ));
                }
                let head =
                    decode_result_field(&r.result, "head").and_then(|v| v.as_bytes().cloned());
                if head.as_deref() != Some(v2.to_bytes().as_slice()) {
                    failed.push(format!("{label}: head {head:?}"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// ⛔ **A-67 §15.3: every operation that reads a history's references
        /// or walks from them takes the history gate** — `status`, `diff`,
        /// `find-ancestor`, and `branch`/`tag` `list` (arch `-22-a` G-21b-9;
        /// go G-22a-2) — **`403 capability_denied` on the capability alone**,
        /// through `handle`. A caller whose `get` reaches only `data/sub/*`
        /// has no `get` on the prefix itself. The refusal is asserted as the
        /// PAIR and by the gate's own message, which no other site writes (the
        /// admission step below it answers `404 version_not_found`, and before
        /// the gate `status`/`list` answered `200`). The control is the same
        /// request under `get` over `data/*`: `200` at every row, so nothing
        /// earlier refuses it.
        ///
        /// Mutations run (2026-11-22): each of the five gate calls removed in
        /// turn → RED at exactly that operation's row (`status`, `branch`,
        /// `tag` answered `200`; `diff`, `find-ancestor` admission's `404
        /// version_not_found`), every other row and the control GREEN.
        /// Removing `diff`'s also reddens
        /// `a_history_is_read_only_under_get_of_the_prefix_itself`.
        #[tokio::test]
        async fn every_reference_reader_needs_get_on_the_prefix_itself() {
            let pid = test_peer_id();
            let a = peer(false).await;
            let pfx = || ("prefix", entity_ecf::text("data/"));
            let rows = |a: &Peer| {
                vec![
                    ("status", make_params("data/", vec![])),
                    (
                        "diff",
                        params(
                            "system/revision/diff-params",
                            vec![
                                pfx(),
                                ("base", hash_bytes(a.v1)),
                                ("target", hash_bytes(a.v2)),
                            ],
                        ),
                    ),
                    (
                        "find-ancestor",
                        params(
                            "system/revision/ancestor-params",
                            vec![
                                pfx(),
                                ("version_a", hash_bytes(a.v1)),
                                ("version_b", hash_bytes(a.v2)),
                            ],
                        ),
                    ),
                    (
                        "branch",
                        params(
                            "system/revision/branch-params",
                            vec![pfx(), ("action", entity_ecf::text("list"))],
                        ),
                    ),
                    (
                        "tag",
                        params(
                            "system/revision/tag-params",
                            vec![pfx(), ("action", entity_ecf::text("list"))],
                        ),
                    ),
                ]
            };
            let mut failed = Vec::new();
            for (label, cap, readable) in [
                (
                    "get under data/sub/ only",
                    row1_cap(&[&format!("/{pid}/data/sub/*")]),
                    false,
                ),
                (
                    "control, get over data/*",
                    row1_cap(&[&format!("/{pid}/data/*")]),
                    true,
                ),
            ] {
                for (op, p) in rows(&a) {
                    let r = a
                        .handler
                        .handle(&as_caller(op, p, cap.clone()))
                        .await
                        .unwrap();
                    if readable {
                        if r.status != STATUS_OK {
                            failed.push(format!("{label}: {op} {:?}", status_and_code(&r)));
                        }
                        continue;
                    }
                    let msg = entity_handler::decode_error_entity(&r.result)
                        .and_then(|(_, m)| m)
                        .unwrap_or_default();
                    if status_and_code(&r)
                        != (STATUS_FORBIDDEN, Some("capability_denied".to_string()))
                        || !msg.contains("needs system/tree get on the prefix itself")
                    {
                        failed.push(format!("{label}: {op} {:?} {msg:?}", status_and_code(&r)));
                    }
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// G-22a-2: **`branch`/`tag` `create` is not read-gated.** A caller
        /// with no `get` on the prefix creates a branch and a tag at the head
        /// (`200`, the pointers bound). ⛔ But the head it pointed at is a
        /// version hash of a history it may not read, so the result carries no
        /// `version` for it (A-67 §15.3: a reference is disclosed only behind
        /// the history gate). The control reader gets `version`. go's
        /// G-22a-2 premise is *"create returns no hash"*; ours and go's both
        /// returned the head here, so the omission is what makes it true.
        ///
        /// Mutations run (2026-11-22): `branch`'s and then `tag`'s
        /// readability test answering `true` → RED at exactly that row.
        #[tokio::test]
        async fn create_is_not_read_gated_and_discloses_no_head_to_a_non_reader() {
            let pid = test_peer_id();
            let ph = test_ph("data/");
            let mut failed = Vec::new();
            for (label, cap, readable) in [
                (
                    "get under data/sub/ only",
                    row1_cap(&[&format!("/{pid}/data/sub/*")]),
                    false,
                ),
                (
                    "control, get over data/*",
                    row1_cap(&[&format!("/{pid}/data/*")]),
                    true,
                ),
            ] {
                let a = peer(false).await;
                for (op, ty, path) in [
                    (
                        "branch",
                        "system/revision/branch-params",
                        rev_branch_path(&pid, &ph, "b"),
                    ),
                    (
                        "tag",
                        "system/revision/tag-params",
                        rev_tag_path(&pid, &ph, "b"),
                    ),
                ] {
                    let p = params(
                        ty,
                        vec![
                            ("prefix", entity_ecf::text("data/")),
                            ("action", entity_ecf::text("create")),
                            ("name", entity_ecf::text("b")),
                        ],
                    );
                    let r = a
                        .handler
                        .handle(&as_caller(op, p, cap.clone()))
                        .await
                        .unwrap();
                    if r.status != STATUS_OK {
                        failed.push(format!("{label}: {op} {:?}", status_and_code(&r)));
                        continue;
                    }
                    if a.li.get(&path) != Some(a.v2) {
                        failed.push(format!("{label}: {op} bound nothing at the head"));
                    }
                    let version = decode_result_field(&r.result, "version");
                    if version.is_some() != readable {
                        failed.push(format!("{label}: {op} version {version:?}"));
                    }
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// ⛔ A-67 §14.1: **`find-ancestor` answers `null` only for two
        /// ADMITTED versions**; an inadmissible one is `404 version_not_found`,
        /// never *no ancestor* (go `-21-b` §1.3 item 2). Two admitted versions
        /// with no common ancestor — `v1` and an unrelated root kept under a
        /// tag — are the `200`-and-absent control. A version this history wrote
        /// and no reference keeps is outside it (-L Amendment 3 item 4). And
        /// `prefix` is required.
        #[tokio::test]
        async fn find_ancestor_answers_null_only_for_two_admitted_versions() {
            let a = peer(false).await;
            let ph = test_ph("data/");
            let lone = build_revision_entry(&RevisionEntryData {
                // A root no version of data/ names: a lone, unrelated version.
                root: Hash::compute("test/type", b"an-unrelated-root"),
                parents: vec![],
            })
            .unwrap();
            let lone = a.store.put(lone).unwrap();
            let ask = |x: Hash, y: Hash| {
                params(
                    "system/revision/ancestor-params",
                    vec![
                        ("prefix", entity_ecf::text("data/")),
                        ("version_a", hash_bytes(x)),
                        ("version_b", hash_bytes(y)),
                    ],
                )
            };
            // Held, written by nobody's reference: outside the history.
            let r = a
                .handler
                .handle(&as_caller("find-ancestor", ask(a.v1, lone), full()))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_NOT_FOUND, Some("version_not_found".to_string())),
                "a version no reference keeps"
            );
            // Kept under a tag: admitted, and unrelated — `200`, no ancestor.
            a.li.set(&rev_tag_path(&test_peer_id(), &ph, "lone"), lone);
            let r = a
                .handler
                .handle(&as_caller("find-ancestor", ask(a.v1, lone), full()))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "two admitted, unrelated versions");
            assert!(decode_result_field(&r.result, "ancestor").is_none());
            // Related: the ancestor.
            let r = a
                .handler
                .handle(&as_caller("find-ancestor", ask(a.v1, a.v2), full()))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert!(decode_result_field(&r.result, "ancestor").is_some());
            // No prefix: a missing required member.
            let no_prefix = params(
                "system/revision/ancestor-params",
                vec![
                    ("version_a", hash_bytes(a.v1)),
                    ("version_b", hash_bytes(a.v2)),
                ],
            );
            assert!(matches!(
                a.handler
                    .handle(&as_caller("find-ancestor", no_prefix, full()))
                    .await,
                Err(HandlerError::InvalidParams(_))
            ));
        }

        async fn commit_root_of(p: &Peer, v: Hash) -> Hash {
            decode_revision_entry(&p.store.load(&v).await.unwrap().unwrap())
                .unwrap()
                .root
        }

        /// ⛔ A-67 §12.3/§14.1 (`fetch-entities`): the snapshot is admitted as
        /// the root of a version of this prefix's history, or the answer is a
        /// snapshot not held's — `404 snapshot_not_found` (it was `400` for a
        /// root outside the history, `404 no_head` for a prefix with none, and
        /// `200` all-missing at go). Byte-identical across the two peers.
        ///
        /// Mutation run: `admit_snapshot_root` answering `true` → RED (A serves
        /// `other/x`'s bytes; B `200` all-missing).
        #[tokio::test]
        async fn a_fetch_entities_snapshot_outside_the_history_answers_as_not_held() {
            let a = peer(true).await;
            let b = peer(false).await;
            let other_root = commit_root_of(&a, a.v_other.unwrap()).await;
            let secret = a.li.get(&format!("/{}/other/x", test_peer_id())).unwrap();
            let p = build_fetch_entities_params_entity("data/", other_root, &[other_root, secret])
                .unwrap();
            let at_a = a
                .handler
                .handle(&as_caller("fetch-entities", p.clone(), full()))
                .await
                .unwrap();
            let at_b = b
                .handler
                .handle(&as_caller("fetch-entities", p, full()))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&at_a),
                (STATUS_NOT_FOUND, Some("snapshot_not_found".to_string()))
            );
            assert_eq!(
                answer(&at_a),
                answer(&at_b),
                "L2: held-not-admitted = not held"
            );
            // Control: the root of a version of the history is served.
            let own_root = commit_root_of(&a, a.v1).await;
            let p = build_fetch_entities_params_entity("data/", own_root, &[own_root]).unwrap();
            let r = a
                .handler
                .handle(&as_caller("fetch-entities", p, full()))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "control: an admitted snapshot");
        }

        /// `data/` holding `pub/a` and `private/k`, committed: the peer, the
        /// two leaf hashes and the trie root (one bucket node: MIXED for a
        /// caller excluded from `data/private/`).
        async fn mixed_peer(hold_private: bool) -> (Peer, Hash, Hash, Hash) {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let public = put_entity(store.as_ref(), li.as_ref(), "data/pub/a", "public");
            let private = put_entity(store.as_ref(), li.as_ref(), "data/private/k", "private");
            let v1 = commit_at(&handler, "data/").await;
            if !hold_private {
                assert!(store.remove(&private), "setup: B does not hold private/k");
            }
            let p = Peer {
                handler,
                store,
                li,
                v1,
                v2: v1,
                v_other: None,
            };
            let root = commit_root_of(&p, v1).await;
            (p, public, private, root)
        }

        fn found_and_missing(r: &HandlerResult) -> (Vec<Hash>, Vec<Hash>) {
            let list = |f: &str| match decode_result_field(&r.result, f) {
                Some(ciborium::Value::Array(a)) => a
                    .iter()
                    .map(|v| Hash::from_bytes(v.as_bytes().unwrap()).unwrap())
                    .collect(),
                _ => Vec::new(),
            };
            (list("found"), list("missing"))
        }

        /// ⛔ **A mixed node is withheld** (A-67 §14.1, G-20d-4): at
        /// `fetch-entities` a trie node is served only to a caller who may read
        /// EVERY binding beneath it, a leaf only at a path it may `get`; the
        /// rest is `missing`. A caller excluded from `data/private/` gets
        /// `pub/a` and neither the root nor `private/k`, and `private/k`'s
        /// answer is byte-identical at a peer that does not hold it. At `fetch`
        /// the mixed root is left out of `included`. The full caller is the
        /// control at both.
        ///
        /// Mutation run: `servable` answering `Servable::everything()` for a
        /// principal → RED (`private/k` and the root `found`; the root in
        /// `fetch`'s `included`).
        #[tokio::test]
        async fn a_mixed_node_is_withheld_at_fetch_entities_and_fetch() {
            let (a, public, private, root) = mixed_peer(true).await;
            let (b, _, _, root_b) = mixed_peer(false).await;
            assert_eq!(root, root_b, "setup: one trie at both");
            let ask = |hs: &[Hash]| build_fetch_entities_params_entity("data/", root, hs).unwrap();

            let r = a
                .handler
                .handle(&as_caller(
                    "fetch-entities",
                    ask(&[root, public, private]),
                    partial(),
                ))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK);
            let (found, missing) = found_and_missing(&r);
            assert_eq!(found, vec![public], "only the readable leaf is served");
            assert_eq!(
                missing,
                vec![root, private],
                "the mixed root and the excluded leaf"
            );

            let at_a = a
                .handler
                .handle(&as_caller("fetch-entities", ask(&[private]), partial()))
                .await
                .unwrap();
            let at_b = b
                .handler
                .handle(&as_caller("fetch-entities", ask(&[private]), partial()))
                .await
                .unwrap();
            assert_eq!(answer(&at_a), answer(&at_b), "withheld = not held (L2)");

            let r = a
                .handler
                .handle(&as_caller(
                    "fetch-entities",
                    ask(&[root, public, private]),
                    full(),
                ))
                .await
                .unwrap();
            assert_eq!(found_and_missing(&r).0.len(), 3, "control: the full caller");

            for (label, cap, carried) in [("partial", partial(), false), ("full", full(), true)] {
                let r = a
                    .handler
                    .handle(&as_caller("fetch", make_params("data/", vec![]), cap))
                    .await
                    .unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: fetch");
                let included = envelope_included(&r.result);
                assert_eq!(
                    included.contains(&root),
                    carried,
                    "{label}: the root in fetch's included"
                );
                assert!(included.contains(&a.v1), "{label}: the version itself");
            }
        }

        fn envelope_included(env: &Entity) -> Vec<Hash> {
            let v: ciborium::Value = ciborium::from_reader(env.data.as_slice()).unwrap();
            v.as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("included"))
                .and_then(|(_, v)| v.as_map())
                .map(|m| {
                    m.iter()
                        .map(|(k, _)| Hash::from_bytes(k.as_bytes().unwrap()).unwrap())
                        .collect()
                })
                .unwrap_or_default()
        }

        /// ⛔ **G-20d-8 at `fetch-diff`: a leaf the closure must carry and this
        /// peer does not hold is `502 incomplete_walk`**, declared by its bucket
        /// node — never a shorter envelope (A-67 §14.1; go `-21-b` §1.3 item 5).
        /// And it is judged AFTER the readable filter: for a caller excluded
        /// from `data/private/`, a `private/k` held and one not held answer
        /// byte-identically, and the held one's bytes are not carried.
        ///
        /// Mutation runs: the omitting `collect_trie_entities_except_async` put
        /// back → RED (`200`); the withheld set not joined to `skip` → RED (A
        /// carries `private/k`, B is `502`).
        #[tokio::test]
        async fn a_fetch_diff_leaf_not_held_is_incomplete_walk_and_a_withheld_one_answers_alike() {
            // Full caller, `pub/a` not held: 502, declared by the root node.
            let (a, public, _, root) = mixed_peer(true).await;
            assert!(a.store.remove(&public), "setup: pub/a not held");
            let r = a
                .handler
                .handle(&as_caller(
                    "fetch-diff",
                    make_params("data/", vec![]),
                    full(),
                ))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_BAD_GATEWAY, Some("incomplete_walk".to_string()))
            );
            let field = |f: &str| {
                decode_result_field(&r.result, f)
                    .and_then(|v| v.as_bytes().map(|b| Hash::from_bytes(b).unwrap()))
            };
            assert_eq!(field("missing_hash"), Some(public));
            assert_eq!(field("declared_by"), Some(root));

            // Partial caller: `private/k` held at A, not held at B.
            let (a, _, private, _) = mixed_peer(true).await;
            let (b, _, _, _) = mixed_peer(false).await;
            let ask = || as_caller("fetch-diff", make_params("data/", vec![]), partial());
            let at_a = a.handler.handle(&ask()).await.unwrap();
            let at_b = b.handler.handle(&ask()).await.unwrap();
            assert_eq!(at_a.status, STATUS_OK);
            assert_eq!(answer(&at_a), answer(&at_b), "withheld = not held (L2)");
            assert!(
                !envelope_included(&at_a.result).contains(&private),
                "the excluded leaf's bytes were carried"
            );
        }

        /// ⛔ **H-13** (KEPT §3f.5; go `-21-b` §1.3 item 8): every REVISION
        /// operation that writes, dispatched with no principal and not as the
        /// peer's own act, refuses `403 capability_denied` before its first
        /// write and binds nothing. `config` and `merge-config` had no check of
        /// their own and answered `200`; checkout bound its head first; `pull`
        /// would dial. The index is compared whole, before and after, and the
        /// pull's stub counts zero calls.
        ///
        /// Mutation run: `refuse_no_principal` answering `None` → RED (`config`
        /// and `merge-config` `200` and written, `commit` written, `pull`
        /// dialled).
        #[tokio::test]
        async fn an_operation_that_serves_nobody_binds_nothing() {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let ops: Vec<(&str, ParamsFor)> = vec![
                ("commit", Box::new(|_| make_params("data/", vec![]))),
                (
                    "config",
                    Box::new(|_| config_params("p", "set", Some("data/"))),
                ),
                (
                    "merge-config",
                    Box::new(|_| {
                        make_merge_config_params(
                            "path",
                            "test",
                            "set",
                            Some("*"),
                            Some("three-way"),
                            Some("deletion-wins"),
                        )
                    }),
                ),
                (
                    "merge",
                    Box::new(|p| {
                        params(
                            "system/revision/merge-params",
                            vec![
                                ("prefix", entity_ecf::text("data/")),
                                ("remote_version", hash_bytes(p.v1)),
                            ],
                        )
                    }),
                ),
                (
                    "cherry-pick",
                    Box::new(|p| make_params("data/", vec![("version", hash_bytes(p.v2))])),
                ),
                (
                    "revert",
                    Box::new(|p| make_params("data/", vec![("version", hash_bytes(p.v2))])),
                ),
                (
                    "checkout",
                    Box::new(|p| make_params("data/", vec![("version", hash_bytes(p.v1))])),
                ),
                (
                    "branch",
                    Box::new(|_| {
                        make_params(
                            "data/",
                            vec![
                                ("action", entity_ecf::text("create")),
                                ("name", entity_ecf::text("b")),
                            ],
                        )
                    }),
                ),
                (
                    "tag",
                    Box::new(|_| {
                        make_params(
                            "data/",
                            vec![
                                ("action", entity_ecf::text("create")),
                                ("name", entity_ecf::text("t")),
                            ],
                        )
                    }),
                ),
                (
                    "resolve",
                    Box::new(|_| make_params("data/", vec![("path", entity_ecf::text("foo"))])),
                ),
                (
                    "push",
                    Box::new(|_| {
                        make_params("data/", vec![("remote", entity_ecf::text(test_peer_id()))])
                    }),
                ),
                (
                    "pull",
                    Box::new(|_| {
                        make_params(
                            "data/",
                            vec![("remote", entity_ecf::text("remote-peer-id"))],
                        )
                    }),
                ),
            ];
            let mut failed = Vec::new();
            for (op, p) in &ops {
                let a = peer(false).await;
                // A conflict to resolve, and a change to commit.
                a.li.set(
                    &rev_conflict_path(&test_peer_id(), &test_ph("data/"), "foo"),
                    a.v1,
                );
                put_entity(a.store.as_ref(), a.li.as_ref(), "data/foo", "v3");
                let before = index_of(&a.li).await;
                let mut ctx = owner_ctx(op, p(&a));
                ctx.peer_root = false;
                ctx.execute_fn = Some(h7_counting_execute_fn(calls.clone()));
                let r = a.handler.handle(&ctx).await.unwrap();
                let pair = status_and_code(&r);
                if pair != (STATUS_FORBIDDEN, Some("capability_denied".to_string())) {
                    failed.push(format!("{op}: answered {pair:?}"));
                }
                if index_of(&a.li).await != before {
                    failed.push(format!("{op}: wrote"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "a revision operation with no principal dispatched outbound"
            );
        }

        /// ⛔ A-67 §1 (`resolve`): `resolved` is admitted only if bound at the
        /// conflict's original path (or its conflict path) and the caller may
        /// `get` it. A hash held for `other/x` answers `404
        /// resolved_not_found`, byte-identically to a peer that never held it,
        /// and binds nothing; resolving to what `data/foo` already holds is the
        /// `200` control.
        ///
        /// Mutation run: `admit_resolved` reduced to `has` → RED (A binds
        /// `other/x`'s bytes at `data/foo`, `200`).
        #[tokio::test]
        async fn a_resolve_to_a_hash_held_elsewhere_answers_as_not_held() {
            let a = peer(true).await;
            let b = peer(false).await;
            let conflict = |p: &Peer| {
                p.li.set(
                    &rev_conflict_path(&test_peer_id(), &test_ph("data/"), "foo"),
                    p.v1,
                )
            };
            conflict(&a);
            conflict(&b);
            let secret = a.li.get(&format!("/{}/other/x", test_peer_id())).unwrap();
            let ask = |h: Hash| {
                as_caller(
                    "resolve",
                    make_params(
                        "data/",
                        vec![
                            ("path", entity_ecf::text("foo")),
                            ("resolved", hash_bytes(h)),
                        ],
                    ),
                    full(),
                )
            };
            let before = index_of(&a.li).await;
            let at_a = a.handler.handle(&ask(secret)).await.unwrap();
            let at_b = b.handler.handle(&ask(secret)).await.unwrap();
            assert_eq!(
                status_and_code(&at_a),
                (STATUS_NOT_FOUND, Some("resolved_not_found".to_string()))
            );
            assert_eq!(answer(&at_a), answer(&at_b), "L2");
            assert_eq!(index_of(&a.li).await, before, "resolve wrote");
            // Control: the value already at the original path.
            let current = bound_at(&a.li, "data/foo").unwrap();
            let r = a.handler.handle(&ask(current)).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "control: resolve to the bound value");
        }

        /// ⛔ **`pull` fetches a node or leaf held here for someone else**
        /// (-L Amendment 3 item 2; A-67 §13.1's `pull` row): the remote's
        /// version names `data/a.md` = bytes this peer holds only at
        /// `other/x`. Held is not admitted (L3), so the pull asks the remote
        /// for them in `fetch-entities` rather than skipping them, and the
        /// merge completes over what it received.
        ///
        /// Mutation run: `handle_pull`'s admitted predicate answering `true`
        /// (the old *held → skip*) → RED: the hash is never requested.
        #[tokio::test]
        async fn a_pull_fetches_what_it_holds_only_for_another_history() {
            let (local, ll, remote) = h7_two_peers(false).await;
            // The remote's edit of a.md is `remote-edit`; this peer holds the
            // same bytes, bound outside data/.
            let x = put_entity(
                local.content_store.as_ref(),
                ll.as_ref(),
                "other/x",
                "remote-edit",
            );
            let asked: Arc<std::sync::Mutex<Vec<Hash>>> = Arc::default();
            let route = h7_route_to(remote);
            let seen = asked.clone();
            let recording: entity_handler::ExecuteFn = Arc::new(move |h, op, p, o| {
                if op == "fetch-entities" {
                    let v: ciborium::Value = ciborium::from_reader(p.data.as_slice()).unwrap();
                    if let Some(ciborium::Value::Array(hs)) = v
                        .as_map()
                        .unwrap()
                        .iter()
                        .find(|(k, _)| k.as_text() == Some("hashes"))
                        .map(|(_, v)| v.clone())
                    {
                        seen.lock().unwrap().extend(
                            hs.iter()
                                .map(|b| Hash::from_bytes(b.as_bytes().unwrap()).unwrap()),
                        );
                    }
                }
                route(h, op, p, o)
            });
            let mut ctx = h7_pull_ctx(&[]);
            arm_row1(&mut ctx, full());
            ctx.execute_fn = Some(recording);
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert!(
                asked.lock().unwrap().contains(&x),
                "the pull skipped a hash it holds only for other/x"
            );
        }
    }
}

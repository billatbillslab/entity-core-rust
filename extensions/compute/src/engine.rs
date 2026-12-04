use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ContentStore, ExecutionContext, PipelineFuture, SyncTreeHook, TreeChangeEvent,
};

use crate::eval::{self, qualify_path, EvalContext};
use crate::types::*;
use crate::walker;

// ---------------------------------------------------------------------------
// DependencyIndex
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DependencyEntry {
    pub expression_uri: String,
    pub subgraph_path: String,
}

#[derive(Default)]
pub struct DependencyIndex {
    entries: RwLock<HashMap<String, Vec<DependencyEntry>>>,
}

impl DependencyIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, path: &str, entry: DependencyEntry) {
        let mut map = self.entries.write().unwrap();
        map.entry(path.to_string()).or_default().push(entry);
    }

    pub fn lookup(&self, path: &str) -> Vec<DependencyEntry> {
        let map = self.entries.read().unwrap();
        map.get(path).cloned().unwrap_or_default()
    }

    pub fn remove_subgraph(&self, subgraph_path: &str) {
        let mut map = self.entries.write().unwrap();
        for entries in map.values_mut() {
            entries.retain(|e| e.subgraph_path != subgraph_path);
        }
        map.retain(|_, v| !v.is_empty());
    }

    pub fn clear(&self) {
        let mut map = self.entries.write().unwrap();
        map.clear();
    }

    pub fn len(&self) -> usize {
        let map = self.entries.read().unwrap();
        map.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------
// ComputeEngine
// ---------------------------------------------------------------------------

pub struct ComputeEngine {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    local_peer_id: String,
    #[allow(dead_code)]
    identity_hash: Hash,
    compute_path_prefix: String,
    pub dependency_index: Arc<DependencyIndex>,
}

impl ComputeEngine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
        identity_hash: Hash,
    ) -> Self {
        let compute_path_prefix = format!("/{}/system/compute/", local_peer_id);
        Self {
            content_store,
            location_index,
            local_peer_id,
            identity_hash,
            compute_path_prefix,
            dependency_index: Arc::new(DependencyIndex::new()),
        }
    }

    /// The tree paths `expression` looks up (§7.1), read through `load`:
    /// ⛔ `Err` when a sub-expression could not be read, never a dependency
    /// set missing the paths beneath it (a subgraph that then never
    /// re-evaluates when they change).
    pub async fn dependency_paths(
        &self,
        root_path: &str,
        expression: &Entity,
    ) -> Result<Vec<String>, entity_store::StoreError> {
        entity_store::load_for_sync_walk(self.content_store.as_ref(), &HashMap::new(), |resolve| {
            walker::walk_tree_lookups_with(expression, resolve, Some(root_path))
        })
        .await
    }

    /// Register `dep_paths` (from [`Self::dependency_paths`]) for a subgraph.
    pub fn register_dependency_paths(
        &self,
        subgraph_path: &str,
        root_path: &str,
        dep_paths: Vec<String>,
    ) {
        for path in dep_paths {
            let qualified = qualify_path(&path, &self.local_peer_id);
            self.dependency_index.add(
                &qualified,
                DependencyEntry {
                    expression_uri: root_path.to_string(),
                    subgraph_path: subgraph_path.to_string(),
                },
            );
        }
    }

    /// Rebuild the dependency index by scanning installed subgraphs (§7.1).
    ///
    /// Through the reads that wait and fail, and how
    /// many subgraphs it registered.
    ///
    /// ⛔ **A subgraph, expression or sub-expression this peer could not READ
    /// refuses the rebuild (`Err`) and leaves the index as it was** — never a
    /// subgraph skipped, which then never re-evaluates while every other one
    /// does. Every read is taken before the index is touched. The caller
    /// refuses the boot.
    pub async fn rebuild_index_async(&self) -> Result<usize, entity_store::StoreError> {
        let prefix = self.processes_prefix();
        let mut found = Vec::new();
        for entry in entity_store::scan_all(self.location_index.as_ref(), &prefix).await? {
            let Some(subgraph_entity) = self.content_store.load(&entry.hash).await? else {
                continue;
            };
            let Some(root_path) = active_root(&subgraph_entity) else {
                continue;
            };
            let qualified_root = qualify_path(&root_path, &self.local_peer_id);
            let Some(expr_hash) = self.location_index.lookup(&qualified_root).await? else {
                continue;
            };
            let Some(expression) = self.content_store.load(&expr_hash).await? else {
                continue;
            };
            if !is_compute_expression(&expression) {
                continue;
            }
            let dep_paths = self.dependency_paths(&root_path, &expression).await?;
            found.push((self.bare(&entry.path), root_path, dep_paths));
        }
        self.dependency_index.clear();
        let registered = found.len();
        for (bare_subgraph, root_path, dep_paths) in found {
            self.register_dependency_paths(&bare_subgraph, &root_path, dep_paths);
        }
        Ok(registered)
    }

    fn processes_prefix(&self) -> String {
        format!("/{}/system/compute/processes/", self.local_peer_id)
    }

    fn bare(&self, path: &str) -> String {
        path.strip_prefix(&format!("/{}/", self.local_peer_id))
            .unwrap_or(path)
            .to_string()
    }

    /// The pipeline the engine writes through — the peer's own.
    pub(crate) fn pipeline(&self) -> &Arc<dyn entity_store::WritePipeline> {
        &self.location_index
    }

    /// Through the reads and the writes that wait.
    ///
    /// ⛔ **A subgraph, grant, expression or result this peer could not READ
    /// halts the cascade `500 storage_error`** — never a FROZEN subgraph (an
    /// unreadable grant read as missing froze it `installation_grant_invalid`,
    /// permanently), never a result skipped or rewritten. A write that could
    /// not be kept halts too. The binding that fired it stays.
    ///
    /// ⚠ **The evaluator itself is synchronous** (a trampoline under
    /// `stacker`): it runs under [`entity_store::read_ahead`], so every body
    /// it reads is loaded first and ⛔ **one it could not read halts too**,
    /// never an absent one evaluated as `not_found` and written at the result
    /// path. The evaluation is re-run until it asks for nothing new; a
    /// reactive evaluation dispatches nothing (no `dispatch_execute`), and a
    /// pass that has missed a body makes no `store` bind
    /// (`EvalContext::may_effect`). The tree reads are the index's.
    async fn re_evaluate_async(
        &self,
        entry: &DependencyEntry,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let qualified_subgraph = qualify_path(&entry.subgraph_path, &self.local_peer_id);
        let Some(subgraph_hash) = self.read_index(&qualified_subgraph).await? else {
            self.dependency_index.remove_subgraph(&entry.subgraph_path);
            return Ok(());
        };
        let Some(subgraph) = self.read_body(&subgraph_hash).await? else {
            return Ok(());
        };
        let Some(installed) = Installed::of(&subgraph) else {
            return Ok(());
        };
        let grant = match installed.grant_hash {
            Some(h) => self.read_body(&h).await?,
            None => None,
        };
        let Some(grant_token) = installed.grant_verdict(grant.as_ref()) else {
            return self
                .freeze_subgraph_async(
                    &entry.subgraph_path,
                    &installed.result_path,
                    "installation_grant_invalid",
                    ctx,
                )
                .await;
        };
        let qualified_root = qualify_path(&installed.root_path, &self.local_peer_id);
        let Some(expr_hash) = self.read_index(&qualified_root).await? else {
            self.dependency_index.remove_subgraph(&entry.subgraph_path);
            return Ok(());
        };
        let Some(expression) = self.read_body(&expr_hash).await? else {
            return Ok(());
        };
        let qualified_result = qualify_path(&installed.result_path, &self.local_peer_id);
        // ⛔ Every tree read and `store` bind is made once across the passes,
        // the bind through the pipeline in this cascade's context (§7.2: a
        // store in a re-evaluation is a write of the cascade, at its depth).
        let tree = crate::tree_effects::TreeEffects::new(self.location_index.as_ref(), ctx.clone());
        let evaluated = loop {
            // The index is read ahead for A-67 §15.4's listing only.
            let pass = entity_store::read_ahead(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &HashMap::new(),
                |ra| {
                    let bodies = ra.resolver();
                    let incomplete = || ra.incomplete();
                    let listing = |prefix: &str| ra.list(prefix);
                    let tree = tree.pass();
                    self.evaluate_with(
                        &expression,
                        &installed,
                        grant_token.as_ref(),
                        (&bodies, &incomplete, &tree, &listing),
                    )
                },
            )
            .await;
            let again = tree.settle().await;
            if pass.is_err() || !again {
                break pass;
            }
        }
        .map_err(|e| storage_halt(&e, "a body the expression reads could not be read"))?;
        let to_write = match evaluated {
            Evaluated::Error(error_entity) => error_entity,
            Evaluated::Result(result_entity) => {
                if self.read_index(&qualified_result).await? == Some(result_entity.content_hash) {
                    return Ok(());
                }
                result_entity
            }
        };
        self.write_async(&qualified_result, to_write, ctx).await
    }

    /// ⛔ **ONE evaluation, both roads**: the entity a re-evaluation writes
    /// at the result path — an evaluation error as-is (`budget_exhausted` is
    /// transient, §7.3: written, never frozen), else the result, which is
    /// written only if it differs from what is bound (the convergence check).
    ///
    /// Under a read-ahead pass: every body through its
    /// resolver, no effect in a pass it reports incomplete (the evaluator
    /// stays synchronous, a trampoline under `stacker`; the awaited road loads
    /// what it reads with `read_ahead`).
    fn evaluate_with(
        &self,
        expression: &Entity,
        installed: &Installed,
        grant_token: Option<&entity_capability::CapabilityToken>,
        read_ahead: (
            eval::BodyResolver<'_>,
            &dyn Fn() -> bool,
            &dyn eval::TreeAccess,
            eval::ListingResolver<'_>,
        ),
    ) -> Evaluated {
        // §7.4: Reactive budget bounded by installation grant constraints
        let mut budget = reactive_budget(grant_token);

        // v3.7 D5: Load authorized data hashes from subgraph metadata
        let authorized_hashes = load_authorized_hashes(&installed.data);

        let included = HashMap::new();
        let mut eval_ctx = EvalContext::new(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &included,
            &self.local_peer_id,
        )
        .with_capability(grant_token)
        .with_authorized_hashes(authorized_hashes)
        .with_subgraph_root(Some(installed.root_path.clone()))
        .with_bodies(Some(read_ahead.0))
        .with_incomplete(Some(read_ahead.1))
        .with_tree(Some(read_ahead.2))
        // ⛔ A-67 §15.4: a re-evaluation's held program node resolves only
        // when the installation grant may `get` a path binding it (or it is
        // in the sealed set). Installing admits no node by holding it.
        .with_listing(Some(read_ahead.3));

        let scope = crate::types::Scope::new();
        let result = eval::evaluate(expression, &scope, &mut budget, &mut eval_ctx);

        // Handle evaluation errors — write to result_path but do NOT freeze
        // (budget_exhausted is transient, §7.3)
        if let ComputeValue::Error(ref err) = result {
            return Evaluated::Error(err.to_entity());
        }

        // §2.4: the result_path write is a materialization site, named in the
        // same sentence as the SA-9 `store` crossing — so the **SA-1 value
        // form** of a `compute/error` (an error entity that evaluated
        // successfully, e.g. a lookup onto a stored error) materializes
        // code-only here too, exactly as the minted form does above. Without
        // this it would pass through `to_result_entity` carrying whatever
        // `message`/`at` its author wrote, and two peers writing the same error
        // to the same path would diverge on hash — defeating the convergence
        // check, and every reactive consumer keyed on it. (`to_result_entity`
        // itself must NOT strip: it also serves the F10 dispatch-boundary form
        // in `lib.rs`, where `message` is permitted.)
        Evaluated::Result(match &result {
            ComputeValue::Entity(e) if e.entity_type == TYPE_ERROR => materialize_error_value(e),
            _ => result.to_result_entity(&expression.content_hash),
        })
    }

    /// Through the reads and the writes that wait.
    /// A failed read or a write not kept halts; the status write is the
    /// metadata the read found, frozen.
    async fn freeze_subgraph_async(
        &self,
        subgraph_path: &str,
        result_path: &str,
        error_code: &str,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let qualified_result = qualify_path(result_path, &self.local_peer_id);
        self.write_async(&qualified_result, frozen_error(error_code), ctx)
            .await?;
        let qualified_subgraph = qualify_path(subgraph_path, &self.local_peer_id);
        let Some(sg_hash) = self.read_index(&qualified_subgraph).await? else {
            return Ok(());
        };
        let Some(sg_entity) = self.read_body(&sg_hash).await? else {
            return Ok(());
        };
        let Some(updated) = frozen_metadata(&sg_entity) else {
            return Ok(());
        };
        self.write_async(
            &qualified_subgraph,
            updated,
            &mut ExecutionContext::default(),
        )
        .await
    }

    async fn read_index(&self, path: &str) -> Result<Option<Hash>, CascadeHalt> {
        self.location_index
            .lookup(path)
            .await
            .map_err(|e| storage_halt(&e, &format!("{path} could not be read")))
    }

    async fn read_body(&self, hash: &Hash) -> Result<Option<Entity>, CascadeHalt> {
        self.content_store
            .load(hash)
            .await
            .map_err(|e| storage_halt(&e, &format!("{hash} could not be read")))
    }

    /// Keep `entity` and bind it at `path` through the awaited write: a body
    /// not kept, or a bind refused before it bound, halts.
    async fn write_async(
        &self,
        path: &str,
        entity: Entity,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| storage_halt(&e, &format!("{path} could not be stored")))?;
        let cascade = self.location_index.set_async(path, hash, ctx.clone()).await;
        entity_handler::refused_as_store_error(&cascade, path)
            .map_err(|e| storage_halt(&e, "a compute write did not bind"))
    }
}

/// The reactive consumer's name (§4.4), on every halt it reports.
const REACTIVE: &str = "compute/reactive";

/// A store failure inside re-evaluation: an ERRORED halt, so the write that
/// fired it answers `207` naming this consumer, never `Ok`.
fn storage_halt(e: &entity_store::StoreError, what: &str) -> CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    CascadeHalt {
        consumer_name: REACTIVE.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: format!("{what}: {e}"),
        is_error: true,
    }
}

/// What a re-evaluation writes at the result path.
enum Evaluated {
    /// An evaluation error: written unconditionally.
    Error(Entity),
    /// A result: written unless it is what is bound.
    Result(Entity),
}

/// An installed subgraph's metadata, as re-evaluation reads it.
struct Installed {
    data: ciborium::Value,
    root_path: String,
    result_path: String,
    grant_hash: Option<Hash>,
}

impl Installed {
    fn of(subgraph: &Entity) -> Option<Self> {
        if subgraph.entity_type != TYPE_SUBGRAPH {
            return None;
        }
        let data = decode_data(subgraph)?;
        let root_path = data_str(&data, "root_expression_path")?;
        let result_path = data_str(&data, "result_path")?;
        let grant_hash = data_hash(&data, "installation_grant");
        Some(Self {
            data,
            root_path,
            result_path,
            grant_hash,
        })
    }

    /// §7.2: the installation grant is still available and not expired.
    /// `Some(token)` (none recorded is `Some(None)`) to evaluate under, or
    /// `None` to freeze `installation_grant_invalid`. `grant` is the body the
    /// recorded hash resolved to, `None` only when it is not held.
    fn grant_verdict(
        &self,
        grant: Option<&Entity>,
    ) -> Option<Option<entity_capability::CapabilityToken>> {
        let token = grant.and_then(|e| entity_capability::CapabilityToken::from_entity(e).ok());
        match token {
            Some(token) => {
                // §5.5's one validity predicate, on the ms clock it is stated
                // in. ⛔ This compared `expires_at` (ms) with the clock in
                // SECONDS, so an expired grant never froze its subgraph.
                if entity_capability::capability_validity(
                    token.created_at,
                    token.not_before,
                    token.expires_at,
                    &entity_capability::Clocks::now(),
                ) == entity_capability::Validity::Expired
                {
                    return None;
                }
                Some(Some(token))
            }
            // Grant hash recorded but entity not held or not decodable
            None if self.grant_hash.is_some() => None,
            None => Some(None),
        }
    }
}

/// §2.4 (amended — Q1): the frozen error written to result_path is a
/// materialized/stored `compute/error`, so its canonical content is `code`
/// **alone** — no `message` in the content hash (diagnostic-only fields would
/// diverge the hash cross-impl).
fn frozen_error(error_code: &str) -> Entity {
    let error_data = entity_ecf::cbor_map! {
        "code" => entity_ecf::text(error_code)
    };
    Entity::new(TYPE_ERROR, entity_ecf::to_ecf(&error_data)).expect("error entity")
}

/// The subgraph metadata with its status set to `frozen`.
fn frozen_metadata(sg_entity: &Entity) -> Option<Entity> {
    let mut sg_data = decode_data(sg_entity)?;
    entity_ecf::map_insert(&mut sg_data, "status", entity_ecf::text("frozen"));
    Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&sg_data)).ok()
}

/// ⛔ **ONE rebuild rule, both roads**: the root expression path of an
/// ACTIVE installed subgraph, or `None` for anything else.
fn active_root(subgraph: &Entity) -> Option<String> {
    if subgraph.entity_type != TYPE_SUBGRAPH {
        return None;
    }
    let data = decode_data(subgraph)?;
    if data_str(&data, "status").unwrap_or_default() != "active" {
        return None;
    }
    data_str(&data, "root_expression_path")
}

/// Load authorized_data_hashes from subgraph metadata (v3.7 D5).
fn load_authorized_hashes(subgraph_data: &ciborium::Value) -> HashSet<Hash> {
    let mut set = HashSet::new();
    if let Some(arr) = subgraph_data
        .get("authorized_data_hashes")
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(bytes) = item.as_bytes() {
                if let Ok(hash) = Hash::from_bytes(bytes) {
                    set.insert(hash);
                }
            }
        }
    }
    set
}

/// Build reactive budget bounded by installation grant constraints (§7.4).
fn reactive_budget(grant_token: Option<&entity_capability::CapabilityToken>) -> Budget {
    let token = match grant_token {
        Some(t) => t,
        None => return Budget::default_budget(),
    };

    // Look through grants for system/compute constraints
    for grant in &token.grants {
        if let Some(ref constraints) = grant.constraints {
            if let Some(compute) = constraints.get("system/compute") {
                let ops = compute
                    .get("max_compute_operations")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(PEER_DEFAULT_MAX_OPS);
                let depth = compute
                    .get("max_compute_depth")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(PEER_DEFAULT_MAX_DEPTH);
                return Budget::new(ops, depth);
            }
        }
    }

    Budget::default_budget()
}

// ---------------------------------------------------------------------------
// SyncTreeHook — position 5 (SYSTEM-COMPOSITION §2.2)
// ---------------------------------------------------------------------------

impl SyncTreeHook for ComputeEngine {
    /// ⛔ **A subgraph this peer could not READ halts the cascade `500
    /// storage_error`**, never one skipped (its result left stale) or one
    /// re-evaluated on a guess. See [`ComputeEngine::re_evaluate_async`].
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            for entry in self.dependents(event) {
                let qualified_subgraph = qualify_path(&entry.subgraph_path, &self.local_peer_id);
                let Some(sg_hash) = self.read_index(&qualified_subgraph).await? else {
                    continue;
                };
                let Some(sg_entity) = self.read_body(&sg_hash).await? else {
                    continue;
                };
                match Reaction::of(&sg_entity, ctx) {
                    Reaction::Skip => {}
                    Reaction::Freeze(result_path) => {
                        self.freeze_subgraph_async(
                            &entry.subgraph_path,
                            &result_path,
                            "cascade_limit",
                            ctx,
                        )
                        .await?
                    }
                    Reaction::Evaluate => self.re_evaluate_async(&entry, ctx).await?,
                }
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        REACTIVE
    }

    fn handler_pattern(&self) -> &str {
        "system/compute"
    }
}

impl ComputeEngine {
    /// The subgraphs `event` re-evaluates. Self-guard: none for a write
    /// under `system/compute/`.
    fn dependents(&self, event: &TreeChangeEvent) -> Vec<DependencyEntry> {
        if event.path.starts_with(&self.compute_path_prefix) {
            return Vec::new();
        }
        self.dependency_index.lookup(&event.path)
    }
}

/// ⛔ **ONE reaction, both roads**: what a dependency change does to a
/// subgraph, from its metadata.
enum Reaction {
    Skip,
    /// Cascade depth ≥ 16 → freeze (§7.3), at this result path.
    Freeze(String),
    Evaluate,
}

impl Reaction {
    fn of(sg_entity: &Entity, ctx: &ExecutionContext) -> Self {
        let Some(sg_data) = decode_data(sg_entity) else {
            return Self::Skip;
        };
        if data_str(&sg_data, "status").unwrap_or_default() == "frozen" {
            return Self::Skip;
        }
        let Some(result_path) = data_str(&sg_data, "result_path") else {
            return Self::Skip;
        };
        if ctx.cascade_depth >= CASCADE_DEPTH_COMPUTE_FREEZE {
            return Self::Freeze(result_path);
        }
        Self::Evaluate
    }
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
    use ciborium::Value;
    use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

    // ⚠ **MUST decode as a peer-id, not merely look Base58** — 0.8.2.29 /
    // 0.8.3.20 canonicalize both operands of the `peers` match (§3.6 rule 4), and
    // a value that does not decode is unresolvable, which DENIES. The previous
    // literal here was readable and decoded to nothing; it reddened 13 rows for a
    // reason none of them was about. This is
    // `PeerId::from_public_key(&[0x11; 32])` — re-derive, never hand-edit.
    const TEST_PID: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";

    fn make_literal_int(n: i64) -> Entity {
        let data = entity_ecf::cbor_map! {
            "value" => entity_ecf::integer(n)
        };
        Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&data)).unwrap()
    }

    fn make_tree_lookup(path: &str) -> Entity {
        let data = entity_ecf::cbor_map! {
            "path" => entity_ecf::text(path)
        };
        Entity::new(TYPE_LOOKUP_TREE, entity_ecf::to_ecf(&data)).unwrap()
    }

    fn make_subgraph_metadata(root_path: &str, result_path: &str) -> Entity {
        let author = Hash::compute("test", b"author");
        let grant = Hash::compute("test", b"grant");
        let root_hash = Hash::compute("test", b"root");
        let data = entity_ecf::cbor_map! {
            "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
            "installed_by" => Value::Bytes(author.to_bytes().to_vec()),
            "result_path" => entity_ecf::text(result_path),
            "root_expression" => Value::Bytes(root_hash.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text(root_path),
            "status" => entity_ecf::text("active")
        };
        Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&data)).unwrap()
    }

    #[test]
    fn test_dependency_index_add_lookup() {
        let index = DependencyIndex::new();
        index.add(
            "app/data/x",
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/abc".into(),
            },
        );

        let entries = index.lookup("app/data/x");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].expression_uri, "app/expr/1");
    }

    #[test]
    fn test_dependency_index_remove_subgraph() {
        let index = DependencyIndex::new();
        index.add(
            "app/data/x",
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/abc".into(),
            },
        );
        index.add(
            "app/data/x",
            DependencyEntry {
                expression_uri: "app/expr/2".into(),
                subgraph_path: "system/compute/processes/def".into(),
            },
        );

        index.remove_subgraph("system/compute/processes/abc");

        let entries = index.lookup("app/data/x");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].subgraph_path, "system/compute/processes/def");
    }

    #[tokio::test]
    async fn test_register_subgraph_dependencies() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        let lookup = make_tree_lookup("app/data/x");
        cs.put(lookup.clone()).unwrap();

        let dep_paths = engine
            .dependency_paths("app/expr/1", &lookup)
            .await
            .unwrap();
        engine.register_dependency_paths("system/compute/processes/test1", "app/expr/1", dep_paths);

        // Index stores qualified paths — matching event.path format
        let qualified = format!("/{}/app/data/x", TEST_PID);
        let entries = engine.dependency_index.lookup(&qualified);
        assert_eq!(entries.len(), 1);
    }

    #[tokio::test]
    async fn test_self_guard() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        let event = TreeChangeEvent {
            path: format!("/{}/system/compute/processes/abc", TEST_PID),
            hash: Hash::compute("test", b"x"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"x")),
            change_type: entity_store::ChangeType::Created,
            context: None,
        };

        let mut ctx = ExecutionContext::default();
        let result = engine.on_tree_change_async(&event, &mut ctx).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_reactive_re_evaluation() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        // Store a literal at app/data/x
        let lit = make_literal_int(42);
        let lit_h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);

        // Create a tree lookup expression for app/data/x
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup.clone()).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // Create subgraph metadata
        let metadata = make_subgraph_metadata("app/expr/1", "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        // Register dependency with qualified path (matching event.path format)
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );

        // Trigger re-evaluation
        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // Check that result was written
        let result_path = format!("/{}/app/results/1", TEST_PID);
        assert!(li.get(&result_path).is_some());
    }

    /// §2.4 — the **SA-1 value form** of a `compute/error` reaching the §7.2
    /// `result_path` materializes **code-only**, exactly as the minted form
    /// does. §2.4 names `result_path` and the SA-9 `store` crossing in the same
    /// sentence, so the boundary ruled for `store` (ROUTING-2026-08-16-f §1)
    /// governs here too.
    ///
    /// Without this, an error entity authored with `message`/`at` flows through
    /// `to_result_entity` unchanged and is written verbatim — so two conformant
    /// peers writing the *same* error to the *same* path produce different
    /// hashes, breaking the convergence check right below the write site and
    /// every reactive consumer keyed on the result hash. `entity-core-go`
    /// routes both forms through `ToMaterializedEntity` at this site
    /// (`reEvaluate`, `ext/compute/engine.go` @ `5190a75`); this test pins the
    /// same behaviour here.
    #[tokio::test]
    async fn test_value_form_error_at_result_path_materializes_code_only() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        // An authored compute/error carrying in-flight diagnostics, sitting in
        // the tree as ordinary data.
        let authored_data = entity_ecf::cbor_map! {
            "at" => entity_ecf::text("impl/attribution/point"),
            "code" => entity_ecf::text("not_found"),
            "message" => entity_ecf::text("unpinned impl prose")
        };
        let authored = Entity::new(TYPE_ERROR, entity_ecf::to_ecf(&authored_data)).unwrap();
        let authored_h = cs.put(authored).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), authored_h);

        // The subgraph root reads that path — SA-1 returns the error as a
        // *value* (compute/error is not a compute expression), so the engine's
        // minted-error arm never fires and the write goes down the result path.
        let lookup_h = cs.put(make_tree_lookup("app/data/x")).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // A *resolvable* installation grant: an unresolvable hash freezes the
        // subgraph with `installation_grant_invalid`, and no grant at all means
        // no capability, so the §7.2 tree read mints `permission_denied` — both
        // would exercise the minted arm instead of the value-form one.
        let grant = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("test", b"granter")),
            grantee: Hash::compute("test", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant_h = cs.put(grant.to_entity().unwrap()).unwrap();

        let meta_data = entity_ecf::cbor_map! {
            "installation_grant" => Value::Bytes(grant_h.to_bytes().to_vec()),
            "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
            "result_path" => entity_ecf::text("app/results/1"),
            "root_expression" => Value::Bytes(lookup_h.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text("app/expr/1"),
            "status" => entity_ecf::text("active")
        };
        let meta_h = cs
            .put(Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&meta_data)).unwrap())
            .unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );

        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: authored_h,
            previous_hash: None,
            new_hash: Some(authored_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let result_path = format!("/{}/app/results/1", TEST_PID);
        let written_h = li.get(&result_path).expect("result written");
        let written = cs
            .load(&written_h)
            .await
            .unwrap()
            .expect("result entity present");

        assert_eq!(written.entity_type, TYPE_ERROR);
        let data = decode_data(&written).expect("decodable");
        match &data {
            Value::Map(fields) => assert_eq!(
                fields.len(),
                1,
                "§2.4: materialized compute/error is code-only, got {fields:?}"
            ),
            other => panic!("error data must be a map, got {other:?}"),
        }
        assert_eq!(data_str(&data, "code").as_deref(), Some("not_found"));
        assert_eq!(
            written.content_hash,
            ComputeError::NotFound(String::new())
                .to_entity()
                .content_hash,
            "must converge with the minted code-only form for the same code"
        );
        assert_ne!(
            written_h, authored_h,
            "the diagnostic-carrying value must not be written verbatim"
        );
    }

    /// PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §1 regression — end-to-end
    /// bare-path → recompute. Locks in the invariant that
    /// `register_subgraph_dependencies` canonicalizes a bare lookup path
    /// (`app/data/x`) into the qualified form (`/peer/app/data/x`) at the
    /// dep-index entry, so a subsequent write at the canonical tree-write
    /// path matches and triggers recompute. Go found the verbatim-no-track
    /// shape pre-fix; this test prevents Rust from drifting back into it.
    #[tokio::test]
    async fn test_bare_path_lookup_canonicalized_at_registration_fires_recompute() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        // Seed the dependency-target binding at the QUALIFIED path (where
        // tree-writes actually land per V7 §5.4).
        let lit = make_literal_int(42);
        let lit_h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);

        // Lookup expression carries a BARE path (`app/data/x`, relative
        // false/absent) — the case the proposal calls out.
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup.clone()).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        let metadata = make_subgraph_metadata("app/expr/1", "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        // Register through the real path — walker emits the bare path,
        // engine.register_dependency_paths canonicalizes at the index
        // entry. No manual `dependency_index.add` (which would mask the bug).
        let dep_paths = engine
            .dependency_paths("app/expr/1", &lookup)
            .await
            .unwrap();
        engine.register_dependency_paths("system/compute/processes/test1", "app/expr/1", dep_paths);

        // The dep-index entry MUST be keyed by the qualified path —
        // otherwise the change event below would not match.
        let qualified = format!("/{}/app/data/x", TEST_PID);
        let entries = engine.dependency_index.lookup(&qualified);
        assert_eq!(
            entries.len(),
            1,
            "bare-path dep MUST canonicalize to qualified form at registration"
        );

        // Fire a write at the canonical path; recompute must run.
        let event = TreeChangeEvent {
            path: qualified.clone(),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let result_path = format!("/{}/app/results/1", TEST_PID);
        assert!(
            li.get(&result_path).is_some(),
            "recompute MUST fire when a bare-path dep matches a write at its canonical form"
        );
    }

    #[tokio::test]
    async fn test_convergence_check() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        // Store literal
        let lit = make_literal_int(42);
        let lit_h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);

        // Expression
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup.clone()).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // Subgraph
        let metadata = make_subgraph_metadata("app/expr/1", "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );

        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        // First evaluation — writes result
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();
        let result_hash_1 = li.get(&format!("/{}/app/results/1", TEST_PID));
        assert!(result_hash_1.is_some());

        // Second evaluation with same data — convergence check should prevent new write
        // (The hash should be the same)
        let mut ctx2 = ExecutionContext::default();
        engine
            .on_tree_change_async(&event, &mut ctx2)
            .await
            .unwrap();
        let result_hash_2 = li.get(&format!("/{}/app/results/1", TEST_PID));
        assert_eq!(result_hash_1, result_hash_2);
    }

    #[tokio::test]
    async fn test_rebuild_index() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = Hash::compute("test", b"identity");

        // Store a tree lookup expression
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // Store subgraph metadata
        let metadata = make_subgraph_metadata("app/expr/1", "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );

        let engine =
            ComputeEngine::new(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        // Rebuild should find the subgraph and register its dependency
        engine.rebuild_index_async().await.unwrap();

        let qualified = format!("/{}/app/data/x", TEST_PID);
        let entries = engine.dependency_index.lookup(&qualified);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].expression_uri, "app/expr/1");
    }

    /// A subgraph over `app/data/x` whose installation grant is `grant`,
    /// bound with its expression in `li`; returns the subgraph path.
    fn install_over(cs: &Arc<dyn ContentStore>, li: &dyn LocationIndex, grant: Hash) -> String {
        let lookup_h = cs.put(make_tree_lookup("app/data/x")).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);
        let meta_data = entity_ecf::cbor_map! {
            "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
            "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
            "result_path" => entity_ecf::text("app/results/1"),
            "root_expression" => Value::Bytes(lookup_h.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text("app/expr/1"),
            "status" => entity_ecf::text("active")
        };
        let meta_h = cs
            .put(Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&meta_data)).unwrap())
            .unwrap();
        let path = format!("/{}/system/compute/processes/test1", TEST_PID);
        li.set(&path, meta_h);
        path
    }

    async fn status_of(cs: &Arc<dyn ContentStore>, li: &dyn LocationIndex, path: &str) -> String {
        let e = cs.load(&li.get(path).unwrap()).await.unwrap().unwrap();
        data_str(&decode_data(&e).unwrap(), "status").unwrap()
    }

    /// ⛔ **An installation grant that has EXPIRED freezes the subgraph** (§7.2)
    /// — judged by §5.5's validity predicate on the millisecond clock. The
    /// check compared `expires_at` (ms) with the clock in SECONDS, so a grant
    /// that expired an hour ago read as live for another five decades and
    /// kept the subgraph evaluating. Control: a grant with no `expires_at`
    /// stays active. Driven through a real `NotifyingLocationIndex` write.
    #[tokio::test]
    async fn an_expired_installation_grant_freezes_the_subgraph() {
        use entity_store::WritePipeline;
        for expired in [false, true] {
            let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let index = Arc::new(entity_store::NotifyingLocationIndex::new(
                Arc::new(MemoryLocationIndex::new()),
                Arc::new(|_| {}),
            ));
            let now = entity_capability::wall_clock_ms();
            let token = entity_capability::CapabilityToken {
                minted_under: None,
                grants: entity_capability::wildcard_handler_grant(),
                granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
                grantee: Hash::compute("t", b"grantee"),
                parent: None,
                created_at: now - 7_200_000,
                // An hour ago, in ms: past every skew allowance.
                expires_at: expired.then_some(now - 3_600_000),
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let grant = cs.put(token.to_entity().unwrap()).unwrap();
            let sg = install_over(&cs, index.as_ref(), grant);
            let engine = Arc::new(ComputeEngine::new(
                cs.clone(),
                index.clone(),
                TEST_PID.to_string(),
                Hash::compute("test", b"identity"),
            ));
            engine.dependency_index.add(
                &format!("/{}/app/data/x", TEST_PID),
                DependencyEntry {
                    expression_uri: "app/expr/1".into(),
                    subgraph_path: "system/compute/processes/test1".into(),
                },
            );
            index.register_hook(engine.clone());
            let lit_h = cs.put(make_literal_int(42)).unwrap();
            let cascade = index
                .set_async(
                    &format!("/{}/app/data/x", TEST_PID),
                    lit_h,
                    ExecutionContext::default(),
                )
                .await;
            assert!(cascade.binding_committed);
            assert_eq!(
                status_of(&cs, index.as_ref(), &sg).await,
                if expired { "frozen" } else { "active" },
                "expired = {expired}: an expired installation grant evaluates nothing"
            );
        }
    }

    /// ⛔ **An awaited write whose subgraph's installation grant is held and
    /// cannot be READ halts the cascade `(500, storage_error)` and does NOT
    /// freeze the subgraph** (step 4). Before: the failed read was *grant not
    /// found*, which froze it `installation_grant_invalid` — permanently, over
    /// a grant that is held. Control: a grant NOT held does freeze, as §7.2
    /// says. Driven through a real `NotifyingLocationIndex` write.
    #[tokio::test]
    async fn an_unreadable_installation_grant_halts_and_does_not_freeze() {
        use entity_store::WritePipeline;
        for held in [false, true] {
            let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let cs: Arc<dyn ContentStore> = cold.clone();
            let index = Arc::new(entity_store::NotifyingLocationIndex::new(
                Arc::new(MemoryLocationIndex::new()),
                Arc::new(|_| {}),
            ));
            let grant = if held {
                let token = entity_capability::CapabilityToken {
                    minted_under: None,
                    grants: entity_capability::wildcard_handler_grant(),
                    granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
                    grantee: Hash::compute("t", b"grantee"),
                    parent: None,
                    created_at: 0,
                    expires_at: None,
                    not_before: None,
                    delegation_caveats: None,
                    nonce: None,
                };
                let h = cs.put(token.to_entity().unwrap()).unwrap();
                cold.make_unreadable(h);
                h
            } else {
                Hash::compute("t", b"a grant never stored")
            };
            let sg = install_over(&cs, index.as_ref(), grant);
            let engine = Arc::new(ComputeEngine::new(
                cs.clone(),
                index.clone(),
                TEST_PID.to_string(),
                Hash::compute("test", b"identity"),
            ));
            engine.dependency_index.add(
                &format!("/{}/app/data/x", TEST_PID),
                DependencyEntry {
                    expression_uri: "app/expr/1".into(),
                    subgraph_path: "system/compute/processes/test1".into(),
                },
            );
            index.register_hook(engine.clone());
            let lit_h = cs.put(make_literal_int(42)).unwrap();
            let cascade = index
                .set_async(
                    &format!("/{}/app/data/x", TEST_PID),
                    lit_h,
                    ExecutionContext::default(),
                )
                .await;
            assert!(cascade.binding_committed);
            let errored: Vec<_> = cascade
                .consumers_errored
                .iter()
                .map(|h| (h.consumer_name.as_str(), h.error_code, h.wire_code.as_str()))
                .collect();
            if held {
                assert_eq!(
                    errored,
                    vec![(REACTIVE, 500, "storage_error")],
                    "an unreadable grant must halt"
                );
                assert_eq!(
                    status_of(&cs, index.as_ref(), &sg).await,
                    "active",
                    "a held grant that could not be read froze the subgraph"
                );
            } else {
                assert!(cascade.is_complete(), "control: {cascade:?}");
                assert_eq!(
                    status_of(&cs, index.as_ref(), &sg).await,
                    "frozen",
                    "control"
                );
            }
        }
    }

    /// ⛔ **A body the expression reads while it re-evaluates, held and not
    /// READABLE, halts the cascade `(500, storage_error)` and the result is
    /// left as it was** (step 5 (c): the evaluator runs under
    /// `load_for_sync_walk`). Before: the synchronous evaluator read it as
    /// absent, evaluated the lookup `not_found` and WROTE that error over the
    /// result. Control: a readable body re-evaluates.
    #[tokio::test]
    async fn an_unreadable_body_the_expression_reads_halts_and_keeps_the_result() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = cs.put(token.to_entity().unwrap()).unwrap();
        install_over(&cs, li.as_ref(), grant);
        let engine = ComputeEngine::new(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            Hash::compute("test", b"identity"),
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let result_path = format!("/{}/app/results/1", TEST_PID);
        let changed = |h: Hash| TreeChangeEvent {
            path: data_path.clone(),
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        // Control: a readable body re-evaluates to its value.
        let forty_two = cs.put(make_literal_int(42)).unwrap();
        li.set(&data_path, forty_two);
        engine
            .on_tree_change_async(&changed(forty_two), &mut ExecutionContext::default())
            .await
            .expect("control: a readable body re-evaluates");
        let first = li.get(&result_path).expect("control: a result was written");
        let written = cs.load(&first).await.unwrap().unwrap();
        assert_ne!(written.entity_type, TYPE_ERROR, "control: {written:?}");

        let forty_three = cs.put(make_literal_int(43)).unwrap();
        li.set(&data_path, forty_three);
        cold.make_unreadable(forty_three);
        let halted = engine
            .on_tree_change_async(&changed(forty_three), &mut ExecutionContext::default())
            .await
            .expect_err("an unreadable body was evaluated as absent");
        assert_eq!(
            (halted.error_code, halted.wire_code.as_str()),
            (500, "storage_error")
        );
        assert_eq!(
            li.get(&result_path),
            Some(first),
            "an unreadable body was read as absent and its `not_found` written over the result"
        );
    }

    /// ⛔ Step 5 (d1): **a reactive `store` binds once, the value the whole
    /// evaluation computes.** The evaluator runs under `read_ahead`; a pass
    /// that has missed a body evaluated `store`'s value as an error (written
    /// code-only, §3.5 SA-9) and bound it before the next pass bound the real
    /// one.
    #[tokio::test]
    async fn a_reactive_store_binds_once_across_the_read_ahead() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let li: Arc<dyn entity_store::WritePipeline> =
            Arc::new(entity_store::Unhooked::new(probe.clone()));
        let put = |ty: &str, data: Value| {
            cs.put(Entity::new(ty, entity_ecf::to_ecf(&data)).unwrap())
                .unwrap()
        };
        let one = put(
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(1) },
        );
        let two = put(
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(2) },
        );
        let sum = put(
            TYPE_ARITHMETIC,
            entity_ecf::cbor_map! {
                "left" => Value::Bytes(one.to_bytes().to_vec()),
                "op" => entity_ecf::text("add"),
                "right" => Value::Bytes(two.to_bytes().to_vec())
            },
        );
        let out = put(
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::text("app/out") },
        );
        let store = put(
            TYPE_APPLY,
            entity_ecf::cbor_map! {
                "args" => Value::Map(vec![
                    (Value::Text("path".into()), Value::Bytes(out.to_bytes().to_vec())),
                    (Value::Text("value".into()), Value::Bytes(sum.to_bytes().to_vec())),
                ]),
                "operation" => entity_ecf::text("eval"),
                "path" => entity_ecf::text(crate::builtins::BUILTIN_STORE)
            },
        );
        li.set(&format!("/{}/app/expr/1", TEST_PID), store);
        // ⛔ A-67 §15.4: a re-evaluation reads a held program node only where
        // the installation grant may `get` it.
        for (i, h) in [one, two, sum, out].into_iter().enumerate() {
            li.set(&format!("/{}/app/program/{i}", TEST_PID), h);
        }
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = cs.put(token.to_entity().unwrap()).unwrap();
        let meta = put(
            TYPE_SUBGRAPH,
            entity_ecf::cbor_map! {
                "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
                "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
                "result_path" => entity_ecf::text("app/results/1"),
                "root_expression" => Value::Bytes(store.to_bytes().to_vec()),
                "root_expression_path" => entity_ecf::text("app/expr/1"),
                "status" => entity_ecf::text("active")
            },
        );
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta,
        );
        let engine = ComputeEngine::new(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            Hash::compute("test", b"identity"),
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let h = cs.put(make_literal_int(5)).unwrap();
        let event = TreeChangeEvent {
            path: data_path,
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("re-evaluates");
        let out_path = format!("/{}/app/out", TEST_PID);
        let writes: Vec<_> = probe
            .writes()
            .into_iter()
            .filter(|(p, _)| *p == out_path)
            .collect();
        assert_eq!(writes.len(), 1, "store bound more than once: {writes:?}");
        let bound = li.get(&out_path).expect("bound");
        let entity = cs.load(&bound).await.unwrap().expect("held");
        assert_eq!(entity.entity_type, "primitive/any", "{entity:?}");
    }

    /// `add(1, 2)` installed at `app/expr/1`, its operands bound at
    /// `app/program/{1,2}`, re-evaluated under an installation grant reading
    /// `resources`; the entity written at the result path.
    async fn reevaluate_add_under(resources: entity_capability::PathScope) -> Entity {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let one = cs.put(make_literal_int(1)).unwrap();
        let two = cs.put(make_literal_int(2)).unwrap();
        li.set(&format!("/{}/app/program/1", TEST_PID), one);
        li.set(&format!("/{}/app/program/2", TEST_PID), two);
        let add = cs
            .put(
                Entity::new(
                    TYPE_ARITHMETIC,
                    entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                        "left" => Value::Bytes(one.to_bytes().to_vec()),
                        "op" => entity_ecf::text("add"),
                        "right" => Value::Bytes(two.to_bytes().to_vec())
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), add);
        let mut grants = entity_capability::wildcard_handler_grant();
        grants[0].resources = resources;
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants,
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = cs.put(token.to_entity().unwrap()).unwrap();
        let meta = cs
            .put(
                Entity::new(
                    TYPE_SUBGRAPH,
                    entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                        "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
                        "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
                        "result_path" => entity_ecf::text("app/results/1"),
                        "root_expression" => Value::Bytes(add.to_bytes().to_vec()),
                        "root_expression_path" => entity_ecf::text("app/expr/1"),
                        "status" => entity_ecf::text("active")
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta,
        );
        let engine = ComputeEngine::new(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            Hash::compute("test", b"identity"),
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let h = cs.put(make_literal_int(5)).unwrap();
        let event = TreeChangeEvent {
            path: data_path,
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("re-evaluates");
        let written = li
            .get(&format!("/{}/app/results/1", TEST_PID))
            .expect("a result was written");
        cs.load(&written).await.unwrap().expect("held")
    }

    /// ⛔ **A-67 §15.4 on the reactive road: a re-evaluation reads a held
    /// program node only where the installation grant may `get` it.** Install
    /// admits nothing by holding. Control: the grant reading the operands
    /// evaluates.
    #[tokio::test]
    async fn a_reevaluation_reads_its_program_only_where_the_installation_grant_may() {
        let full = reevaluate_add_under(entity_capability::PathScope::all()).await;
        assert_eq!(full.entity_type, TYPE_RESULT, "control: {full:?}");
        let excluded = reevaluate_add_under(entity_capability::PathScope::with_exclude(
            vec!["*".into()],
            vec!["app/program/*".into()],
        ))
        .await;
        let code = decode_data(&excluded).and_then(|d| data_str(&d, "code"));
        assert_eq!(
            (excluded.entity_type.as_str(), code.as_deref()),
            (TYPE_ERROR, Some("not_found")),
            "{excluded:?}"
        );
    }

    /// ⛔ **The boot rebuild refuses over a subgraph it could not READ, and
    /// leaves the index as it was** (step 4): the synchronous rebuild skips
    /// it, so it never re-evaluates. Control: readable, it registers one.
    #[tokio::test]
    async fn the_awaited_rebuild_refuses_over_an_unreadable_subgraph() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let sg = install_over(&cs, li.as_ref(), Hash::compute("t", b"grant"));
        let engine = ComputeEngine::new(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            Hash::compute("test", b"identity"),
        );
        assert_eq!(engine.rebuild_index_async().await.unwrap(), 1, "control");
        assert_eq!(engine.dependency_index.len(), 1, "control");

        cold.make_unreadable(li.get(&sg).unwrap());
        let rebuilt = engine.rebuild_index_async().await;
        assert!(
            rebuilt.is_err(),
            "an unreadable subgraph was skipped: {rebuilt:?}"
        );
        assert_eq!(
            engine.dependency_index.len(),
            1,
            "a refused rebuild touched the index"
        );
    }
}

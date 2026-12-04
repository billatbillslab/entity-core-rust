// result_large_err: evaluation plumbing uses `Result<_, ComputeValue>`
// — the Err IS a full compute value (the §6 error-value channel), by
// design, so evaluation errors flow as ordinary values. Cold path;
// boxing would churn every evaluator seam.
#![allow(clippy::result_large_err)]

pub mod builtins;
pub mod builtins_v324;
pub mod engine;
pub mod eval;
pub mod memo;
pub mod resolve;
mod tree_effects;
pub mod types;
pub mod walker;

use std::sync::Arc;

use async_trait::async_trait;
use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::{Entity, EntityUri};
use entity_handler::{
    Bounds, ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult,
    STATUS_BAD_REQUEST, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
};
#[cfg(test)]
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

use crate::eval::EvalContext;
use crate::types::*;

use entity_store::load_for_sync_walk;

/// The entity bound at `qualified`: `Ok(None)` when unbound or not held, `Err`
/// when the index or the body could not be read (K-41).
async fn load_bound(
    location_index: &dyn LocationIndex,
    content_store: &dyn ContentStore,
    qualified: &str,
) -> Result<Option<Entity>, entity_store::StoreError> {
    let Some(hash) = location_index.lookup(qualified).await? else {
        return Ok(None);
    };
    content_store.load(&hash).await
}

/// Unwrap a handler result into a ComputeValue.
///
/// compute/result entities are unwrapped to their inner value (the eval handler
/// wraps primitive results in compute/result{expression, value}).
/// compute/error entities are converted back to ComputeError.
/// All other entities are returned as ComputeValue::Entity.
///
/// The dispatch bridge (native) and a refused `store` bind (every target,
/// `tree_effects`) consume this.
pub(crate) fn unwrap_handler_result(result: &HandlerResult) -> ComputeValue {
    if result.status >= 400 {
        if let Some(data) = decode_data(&result.result) {
            let code = data_str(&data, "code").unwrap_or_default();
            let message = data_str(&data, "message").unwrap_or_default();
            return ComputeError::InvalidExpression(format!("{}: {}", code, message)).to_value();
        }
        return ComputeError::InvalidExpression(format!(
            "Handler dispatch failed: status {}",
            result.status
        ))
        .to_value();
    }

    let entity = &result.result;
    if entity.entity_type == TYPE_RESULT {
        if let Some(data) = decode_data(entity) {
            if let Some(value) = data.get("value") {
                return ComputeValue::Primitive(value.clone());
            }
        }
    }
    if entity.entity_type == TYPE_ERROR {
        if let Some(data) = decode_data(entity) {
            let code = data_str(&data, "code").unwrap_or_default();
            let message = data_str(&data, "message").unwrap_or_default();
            return ComputeError::InvalidExpression(format!("{}: {}", code, message)).to_value();
        }
    }
    ComputeValue::Entity(entity.clone())
}

// ---------------------------------------------------------------------------
// ComputeHandler
// ---------------------------------------------------------------------------

pub struct ComputeHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    local_peer_id: String,
    qualified_pattern: String,
    engine: Option<Arc<engine::ComputeEngine>>,
    /// The peer's declared retentions (companion DRAFT 8 item 20): install
    /// retains the installation grant's chain and every static-literal chain
    /// under its bound-authority generation at the subgraph path
    /// ([`installation_authority`]), and the retention ends when that
    /// authority is no longer bound there (DRAFT 9 item 6): §3.4 uninstall, a
    /// plain `tree:put` removal, or a replacement. Shared with the peer's
    /// `system/signature` handler via [`Self::with_retentions`].
    retentions: Arc<entity_store::Retentions>,
}

/// The authority a `system/compute/subgraph` binds — its installation grant
/// and the expression whose embedded capabilities it keeps. A rebinding that
/// changes only `status` (a frozen subgraph) binds the same authority, and so
/// releases nothing (companion DRAFT 10 item 6).
fn installation_authority(entity: &Entity) -> Option<String> {
    if entity.entity_type != TYPE_SUBGRAPH {
        return None;
    }
    let Some(Value::Map(fields)) = decode_data(entity) else {
        return None;
    };
    let field = |name: &str| {
        fields.iter().find_map(|(k, v)| match (k, v) {
            (Value::Text(t), Value::Bytes(b)) if t == name => Some(hex_of(b)),
            _ => None,
        })
    };
    Some(format!(
        "compute:{}/{}",
        field("installation_grant")?,
        field("root_expression")?
    ))
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl ComputeHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/compute", local_peer_id);
        Self {
            content_store,
            location_index,
            local_peer_id,
            qualified_pattern,
            engine: None,
            retentions: Self::registered(Arc::new(entity_store::Retentions::new())),
        }
    }

    /// Share the peer's declared retentions (see the field).
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        self.retentions = Self::registered(retentions);
        self
    }

    /// `retentions`, told which authority a subgraph binds — so the commit
    /// observer can end an installation's retention at a write this handler
    /// did not make.
    fn registered(retentions: Arc<entity_store::Retentions>) -> Arc<entity_store::Retentions> {
        retentions.register_authority("compute/install", Arc::new(installation_authority));
        retentions
    }

    pub fn with_engine(mut self, engine: Arc<engine::ComputeEngine>) -> Self {
        self.engine = Some(engine);
        self
    }

    /// The pipeline install and uninstall write through: the engine's — the
    /// peer's own. `None` for a handler built without an engine.
    fn pipeline(&self) -> Option<&Arc<dyn entity_store::WritePipeline>> {
        self.engine.as_ref().map(|e| e.pipeline())
    }

    /// The pipeline a bind or unbind goes through: the engine's, or — for a
    /// handler built without an engine — an [`entity_store::Unhooked`] over
    /// this handler's own index (on a peer the dispatcher, whose synchronous
    /// write runs the consumers: the awaited write polled once).
    fn writes(&self) -> Arc<dyn entity_store::WritePipeline> {
        match self.pipeline() {
            Some(pipeline) => pipeline.clone(),
            None => Arc::new(entity_store::Unhooked::new(self.location_index.clone())),
        }
    }

    /// Bind `path → hash`. ⛔ Through the pipeline, a bind refused before it
    /// bound is `Some(refusal)` — never an installation answered that is not
    /// there.
    async fn bind(&self, path: &str, hash: entity_hash::Hash, what: &str) -> Option<HandlerResult> {
        let cascade = self
            .writes()
            .set_async(path, hash, entity_store::ExecutionContext::default())
            .await;
        entity_handler::write_refusal_result(&cascade, what)
    }

    /// Unbind `path`; [`Self::bind`]'s rule.
    async fn unbind(&self, path: &str, what: &str) -> Option<HandlerResult> {
        let (_, cascade) = self
            .writes()
            .remove_async(path, entity_store::ExecutionContext::default())
            .await;
        entity_handler::write_refusal_result(&cascade, what)
    }

    /// Keep `chain` under `effect`, through the pipeline's awaited keep.
    /// ⛔ **A handler built without an engine has no pipeline, and keeps
    /// nothing**: refused, never kept through the synchronous index (step 5;
    /// the peer always wires the engine).
    async fn keep(
        &self,
        chain: &[Entity],
        included: &std::collections::HashMap<entity_hash::Hash, Entity>,
        effect: &str,
    ) -> Result<(), entity_handler::KeepRefusal> {
        let Some(pipeline) = self.pipeline() else {
            return Err(entity_handler::KeepRefusal::Internal(
                "compute: no write pipeline is wired (a handler built without an engine keeps \
                 nothing)"
                    .into(),
            ));
        };
        entity_handler::keep_chain_async(
            chain,
            included,
            effect,
            self.content_store.as_ref(),
            pipeline.as_ref(),
            &self.retentions,
        )
        .await
    }

    /// End `generation` without its binding. A read that fails leaves it held
    /// (`abandon_loaded`), logged: the caller is already refusing.
    async fn abandon(&self, generation: entity_store::BoundRetention<'_>) {
        if let Err(e) = generation
            .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await
        {
            tracing::error!(error = %e, "compute: an abandoned generation stays held");
        }
    }

    async fn handle_eval(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE §3.1, P-COMPUTE-1):
        // the expression path is carried in resource, not params. Single-target
        // URI-only resource shape — anything else is 400 ambiguous_resource.
        // §3.3 + §5.2's subject rule (0.8.2.20): one function answers the
        // arity AND returns the element, so the count and the index cannot
        // come from different lists. The block this replaces required
        // `rt.exclude.is_empty()` and answered `ambiguous_resource` to any
        // request carrying one — the reading 0.8.2.20 withdraws. It also had
        // no `malformed_resource` arm for a lone pattern target.
        let expression_uri = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "eval (the expression path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };

        let params_data = decode_data(&ctx.params);

        // Resource targets are peer-qualified by dispatch (connection.rs); the
        // call below is idempotent so it works for both qualified and bare.
        let qualified = eval::qualify_path(&expression_uri, &self.local_peer_id);

        // ⛔ An expression this peer holds and cannot READ is `500`, never
        // `404 not_found` (K-41).
        let expression = match load_bound(
            self.location_index.as_ref(),
            self.content_store.as_ref(),
            &qualified,
        )
        .await
        {
            Ok(Some(e)) => e,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/compute:eval: the expression",
                ))
            }
            Ok(None) => {
                let err = make_error_entity(
                    "not_found",
                    &format!("No entity at path: {}", expression_uri),
                );
                return Ok(HandlerResult::error(STATUS_NOT_FOUND, err));
            }
        };

        // §4.7: Only compute expression types are valid eval targets
        if !is_compute_expression(&expression) {
            let err = make_error_entity(
                "invalid_expression",
                &format!(
                    "Entity at path is not a compute expression (type: {})",
                    expression.entity_type
                ),
            );
            return Ok(HandlerResult::error(STATUS_BAD_REQUEST, err));
        }

        // ⛔ The evaluator is synchronous: it runs under `read_ahead`, so every
        // body it reads is loaded first and one it could not read is `500
        // storage_error`, never an absent one evaluated as `not_found`. It
        // runs once per pass, so each pass starts from the same budget; a pass
        // that has missed a body makes no effect (`EvalContext::may_effect`),
        // a dispatch an earlier pass sent is replayed, never sent again
        // (`DispatchMemo`),
        // and every tree read and `store` bind is made once across them, the
        // bind through the pipeline (`TreeEffects`).
        let memo = DispatchMemo::default();
        let writes = self.writes();
        let tree = tree_effects::TreeEffects::new(writes.as_ref(), store_context(ctx));
        let evaluated = loop {
            // The index is read ahead for one thing only: the listing A-67
            // §15.4's *bound at a path the caller may `get`* is answered from
            // (`EvalContext::listing`). Tree reads stay `TreeEffects`'.
            let pass = entity_store::read_ahead(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &std::collections::HashMap::new(),
                |ra| {
                    let bodies = ra.resolver();
                    let incomplete = || ra.incomplete();
                    let listing = |prefix: &str| ra.list(prefix);
                    let tree = tree.pass();
                    let mut budget = init_budget(
                        params_data.as_ref(),
                        ctx.matching_grant.as_ref(),
                        ctx.bounds.as_ref(),
                    );
                    let dispatch_execute = build_dispatch_execute(
                        ctx,
                        &self.local_peer_id,
                        Arc::clone(&self.content_store),
                        &memo,
                    );
                    // Explicit eval (proposal §6.1): ctx.capability = caller's cap
                    // (the eval authority), ctx.caller_capability = absent (the
                    // caller IS the source — there is no separate external
                    // attribution to record).
                    let mut eval_ctx = EvalContext::new(
                        self.content_store.as_ref(),
                        self.location_index.as_ref(),
                        &ctx.included,
                        &self.local_peer_id,
                    )
                    .with_capability(ctx.caller_capability.as_ref())
                    .with_subgraph_root(Some(expression_uri.clone()))
                    .with_dispatch_execute(dispatch_execute)
                    .with_bodies(Some(&bodies))
                    .with_incomplete(Some(&incomplete))
                    .with_tree(Some(&tree))
                    .with_listing(Some(&listing))
                    // ⛔ §6.8 row 3 — the owner's peer-root `eval` — is the
                    // peer's own act, which core `-L` does not judge (as
                    // `core/tree`'s `admission_applies`, REVISION's
                    // `Reader::Owner`). Every other caller's held program
                    // node resolves only as A-67 §15.4 admits it.
                    .with_peer_own_act(ctx.peer_root);
                    eval::evaluate(&expression, &Scope::new(), &mut budget, &mut eval_ctx)
                },
            )
            .await;
            let again = tree.settle().await;
            if pass.is_err() || !again {
                break pass;
            }
        };
        let result = match evaluated {
            Ok(result) => result,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/compute:eval: a body the expression reads",
                ))
            }
        };

        // PROPOSAL-COMPUTE-NAVIGATION-AND-ERROR-SURFACE §3 (F10): an evaluated
        // compute/error is a *value*, not a dispatch failure. Return it at
        // status 200 as the result entity directly (the caller distinguishes
        // by `result.type == "compute/error"`); 4xx is reserved for dispatch /
        // transport / auth failures, which are emitted earlier in this handler.
        match &result {
            // F10 / §2.4 (amended): the status-200 error-as-value keeps its
            // diagnostic `message` (dispatch form). The engine's own
            // materialized writes (result_path, construct fields, subtrees) use
            // the code-only `to_entity` for cross-peer hash convergence.
            ComputeValue::Error(err) => Ok(HandlerResult::ok(err.to_dispatch_entity())),
            _ => Ok(HandlerResult::ok(
                result.to_result_entity(&expression.content_hash),
            )),
        }
    }

    /// `install` (§3.3).
    ///
    /// ⛔ **Every 403 this function emits is `capability_denied`, never
    /// `permission_denied` `[MUST]` (`EXTENSION-COMPUTE` 3.34; 0.8.3.13; §6.6
    /// item 2 as corrected by 0.8.3.17).** The two 403 codes were one code until
    /// 0.8.3.13 split them by **whose** authority failed, and §6.6 item 2 now
    /// names both: a **caller** whose capability does not cover the access is
    /// `capability_denied`; `permission_denied` is reserved for **the handler's
    /// own grant** being absent or failing §6.8 validation. Every refusal below
    /// is the caller's — an uncovered read, handler, result write, write, or
    /// data-hash hint — so emitting `permission_denied` here now collides with
    /// the code the dispatcher uses for a fact about the operator's grant, which
    /// is exactly the ambiguity the split removed.
    ///
    /// **The three absent-capability arms carry it too, and that is a reading,
    /// not a transcription.** 3.34's pseudocode rules on an *uncovered* caller
    /// and says nothing about an **absent, undecodable or unresolvable** one —
    /// arch holds that half open (`ROUTING-2026-10-01-d` §2.3). It is still
    /// decided here, because the alternative is decided too: `permission_denied`
    /// on an absent caller capability asserts a fact about the handler's grant
    /// that is not in evidence. A caller presenting nothing is covered by
    /// nothing, so it is the same class as the five, and we refuse it **closed**
    /// — which `0.8.3.17` has since made the general rule (`check_path_permission`
    /// on a null or undecodable authority is `DENY`). Routed for confirmation.
    ///
    /// `embedded_cap_unauthorized` (the CP1 in-chain check) and `missing_author`
    /// are **not** this class and are unchanged: the first is COMPUTE's own code
    /// for a distinct fact and all three seats emit it conformantly
    /// (`ROUTING-2026-10-01-e`), the second is not an authorization verdict.
    /// Eval-time impure-op denial stays a **200** `compute/error{permission_denied}`
    /// **value** (§3.19c) — a different surface, and the code there is correct.
    async fn handle_install(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // §3.3: Installation requires a caller capability — it becomes the
        // installation grant that authorizes all reactive re-evaluation.
        // The capability may be available as a decoded token (caller_capability)
        // or as a raw entity in the included map (capability_hash + included).
        // ⛔ **The installation grant is stored AS PRESENTED** (R-23a-2 (b), ruled
        // before the tag): the entity the envelope carried under
        // `capability_hash`, never a re-encoding of the decoded token. This read
        // `caller_capability` first, which the wire dispatch always sets, so it
        // stored `to_entity()` — the token re-hashed under the HOME — and a
        // grant a floor caller presented at a non-floor peer was kept under a
        // hash that is not its own, its chain then not found (fail closed:
        // `capability_denied` at every later apply, go C1's `v38`/`v310`/`v314`).
        // ⚠ The re-encoding stays only for a dispatch that presented no entity
        // (in-process: `caller_capability` is the propagated attribution).
        let presented = presented_entity(ctx);
        let (caller_cap, cap_entity_for_storage) = match (presented, ctx.caller_capability.as_ref())
        {
            (Some(raw), _) => match entity_capability::CapabilityToken::from_entity(&raw) {
                Ok(token) => (token, Some(raw)),
                Err(_) => {
                    let err = make_error_entity(
                        "capability_denied",
                        "Install requires a valid caller capability (installation grant)",
                    );
                    return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
                }
            },
            (None, Some(c)) => {
                let entity = c.to_entity().expect("serialize capability");
                (c.clone(), Some(entity))
            }
            (None, None) => {
                // Neither a presented entity nor a decoded capability.
                let err = make_error_entity(
                    "capability_denied",
                    "Install requires a caller capability (installation grant)",
                );
                return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
            }
        };

        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE §3.1, P-COMPUTE-2):
        // the root expression path is carried in resource. result_path stays
        // in params — it's a handler-write target under the install grant, not
        // an authorization target the caller needs separate cover for.
        // §3.3 + §5.2's subject rule (0.8.2.20): one function answers the
        // arity AND returns the element, so the count and the index cannot
        // come from different lists. The block this replaces required
        // `rt.exclude.is_empty()` and answered `ambiguous_resource` to any
        // request carrying one — the reading 0.8.2.20 withdraws. It also had
        // no `malformed_resource` arm for a lone pattern target.
        let qualified_resource = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "install (the root expression path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        // Walker, dependency index, and stored subgraph metadata all expect a
        // bare path; resource arrives peer-qualified from dispatch, so strip
        // the prefix once here.
        let root_path = EntityUri::strip_peer_prefix(&qualified_resource).to_string();

        // Params is optional now — empty or absent means "no overrides".
        let params_data = decode_data(&ctx.params);

        let result_path = params_data
            .as_ref()
            .and_then(|d| data_str(d, "result_path"))
            .unwrap_or_else(|| format!("{}/result", root_path));

        let qualified_root = eval::qualify_path(&root_path, &self.local_peer_id);

        let expression = match load_bound(
            self.location_index.as_ref(),
            self.content_store.as_ref(),
            &qualified_root,
        )
        .await
        {
            Ok(Some(e)) => e,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/compute:install: the root expression",
                ))
            }
            Ok(None) => {
                let err = make_error_entity(
                    "not_found",
                    &format!("No expression at path: {}", root_path),
                );
                return Ok(HandlerResult::error(STATUS_NOT_FOUND, err));
            }
        };

        if !is_compute_expression(&expression) {
            let err = make_error_entity(
                "invalid_expression",
                "Entity at path is not a compute expression",
            );
            return Ok(HandlerResult::error(STATUS_BAD_REQUEST, err));
        }

        // Phase 1: Audit subgraph.
        //
        // ⛔ A sub-expression this peer holds and cannot READ is `500`, never
        // skipped: a skipped one is a handler dispatch, a read or a write the
        // audit never saw, installed under a grant that was never checked
        // against it (K-41).
        let included = &ctx.included;
        let auditor = match load_for_sync_walk(self.content_store.as_ref(), included, |resolve| {
            walker::audit_subgraph_with(&expression, resolve, Some(&root_path))
        })
        .await
        {
            Ok(a) => a,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/compute:install: the expression graph",
                ))
            }
        };

        // F5 install-time enforcement (v3.10): static structural errors collected
        // by the walker (compute/apply with `capability` but no `resource`) are
        // category errors that fail before we audit capabilities.
        if let Some(msg) = auditor.structural_errors.first() {
            let err = make_error_entity("invalid_expression", msg);
            return Ok(HandlerResult::error(STATUS_BAD_REQUEST, err));
        }

        // CP1 (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY): R1 chain-root check
        // on every static-literal `compute/apply.capability` reference, via
        // the unified primitive (V7 §5.5 check_creator_authority,
        // PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE).
        //
        // The installer's identity (EXECUTE author) MUST appear in each cap's
        // authority chain. Runs BEFORE F3 resource-coverage (proposal §6.1:
        // chain-root is cheaper and more fundamental). Dynamic capability
        // values fall through to runtime dual-check (F2). On success, each
        // cap's full chain is persisted to the local store (coherent-cap §2)
        // so reactive evaluation can resolve the literal cap by hash without
        // requiring re-delivery.
        // The static-literal chains this install relies on at re-evaluation,
        // kept below once the subgraph is bound (companion item 20).
        let mut static_chains: Vec<Entity> = Vec::new();
        if !auditor.static_literal_capabilities.is_empty() {
            let author = match ctx.author {
                Some(a) => a,
                None => {
                    let err = make_error_entity(
                        "missing_author",
                        "compute install requires authenticated author",
                    );
                    return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
                }
            };
            let included_ref = &ctx.included;
            let mut chains_to_persist: Vec<Vec<Entity>> = Vec::new();
            for cap_hash in &auditor.static_literal_capabilities {
                // ⛔ A link this peer cannot READ is `500`, never `404
                // chain_unreachable` (K-41).
                let walked =
                    load_for_sync_walk(self.content_store.as_ref(), included_ref, |resolve| {
                        entity_protocol::check_creator_authority(
                            cap_hash,
                            &author,
                            included_ref,
                            resolve,
                        )
                    })
                    .await;
                let walked = match walked {
                    Ok(w) => w,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            "system/compute:install: a compute/apply.capability chain",
                        ))
                    }
                };
                let auth_result = match walked {
                    Ok(r) => r,
                    Err(_) => {
                        let err = make_error_entity(
                            "chain_unreachable",
                            "compute/apply.capability authority chain has unreachable links",
                        );
                        return Ok(HandlerResult::error(STATUS_NOT_FOUND, err));
                    }
                };
                if !auth_result.found {
                    let err = make_error_entity(
                        "embedded_cap_unauthorized",
                        "installer identity not in static compute/apply.capability chain",
                    );
                    return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
                }
                chains_to_persist.push(auth_result.chain);
            }
            // Persist only after every static-literal cap passed (proposal
            // §3.2: persistence on found=true; for CP1 we extend to "all
            // checks passed" since one install may carry multiple chains) —
            // retained and their signatures kept once the subgraph binds.
            static_chains.extend(chains_to_persist.into_iter().flatten());
        }

        // ⛔ **§6.8 ROW 1 for the install-time coverage checks below
        // (`0.8.3.1`, ceiling `0.8.3.2`).** `EXTENSION-COMPUTE` 3.34 routes
        // them through `check_caller_path`, and §6.3 lists `EXTENSION-COMPUTE`
        // §7.2 among its three worked examples for the frame. The caller is
        // directing this handler to read and write paths on its behalf — the
        // installation grant is §6.8's *"standing capability a principal
        // armed for this handler"* — so the authority is the principal's
        // capability AND this handler's serve bound, both MUST pass.
        //
        // The bound is `ctx.serve_bound`, which is compute's own grant unless
        // its manifest declares a `max_scope` (`EXTENSION-COMPUTE` 3.33 does
        // declare one). ⚠ **Absent bound DENIES** — *"never absent"* is a
        // MUST, and a context assembled without a dispatcher has no business
        // installing an expression that will re-evaluate under this grant
        // forever.
        //
        // ⚠ **Placed HERE, after §3.3's resource arity check, and the order
        // is observable.** An install with an absent `resource` is `400
        // path_required`; resolving the ceiling first turned that into a 403
        // and reddened
        // `absent_resource_is_path_required_and_two_targets_is_ambiguous`.
        // Lowest-numbered-failing-step, as §9.1 pins for the §4.6 ladder.
        //
        // PR-8: the principal's patterns canonicalize against **its own**
        // granter, resolved from the envelope. This was `check_permission`,
        // which takes one peer id and therefore evaluated the grant in the
        // LOCAL frame — the V1' shape, and it matters here more than most
        // because what is being authorized is a **standing** grant.
        let install_ceiling = match ctx.serve_bound.as_ref() {
            Some(b) => b.clone(),
            None => {
                let err = make_error_entity(
                    "capability_denied",
                    "no serve bound on the handler execution context — §6.8 \
                     row 1's ceiling is never absent (0.8.3.2), so its absence \
                     denies",
                );
                return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
            }
        };
        let install_granter = match entity_capability::resolve_granter_peer_id(
            &caller_cap.granter,
            &self.local_peer_id,
            |h| ctx.included.get(h),
        ) {
            Some(g) => g,
            None => {
                let err = make_error_entity(
                    "capability_denied",
                    "capability granter is unresolvable — cannot evaluate path scope",
                );
                return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
            }
        };
        let covers_tree_path = |operation: &str, path: &str| {
            entity_capability::check_caller_path(
                operation,
                path,
                &caller_cap,
                &install_ceiling,
                // The frame is the handler that OWNS the operation (§6.3,
                // 0.8.2.23): a tree read or write reached through the compute
                // surface is `system/tree`'s authority being spent.
                "system/tree",
                &self.local_peer_id,
                &install_granter,
            )
        };

        // Phase 2: Verify caller's capability covers all impure operations
        for path in &auditor.read_paths {
            if !covers_tree_path("get", path) {
                let err = make_error_entity(
                    "capability_denied",
                    &format!("Capability does not cover read: {}", path),
                );
                return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
            }
        }

        for target in &auditor.handler_targets {
            // ⛔ **NOT converted to row 1, deliberately: this is a DISPATCH
            // entitlement, not a path access.** The question is *does the
            // caller's capability cover dispatching `operation` at
            // `target.path`* — §5.2's four-dimension question, including
            // `peers`, which §6.3's handler-level check does not ask. Putting
            // the serve bound on it would demand compute's own declared reach
            // cover every handler an installed expression may call, which is
            // the shape `entity-core-go`'s gate caught at `registry:pin-bindings`
            // (`ROUTING-2026-10-01-i` §2). The row-1 coverage of what those
            // dispatches then TOUCH is the read/write loops around it.
            //
            // F3 (v3.10): static literal resources audited at full resolution;
            // dynamic / absent resources fall back to handler+operation coverage
            // (target.resource = None — preserves prior behavior).
            if !entity_capability::check_permission(
                &target.operation,
                &format!("/{}/{}", self.local_peer_id, target.path),
                &self.local_peer_id,
                target.resource.as_ref(),
                &caller_cap,
                &self.local_peer_id,
            ) {
                let err = make_error_entity(
                    "capability_denied",
                    &format!(
                        "Capability does not cover handler: {}.{}",
                        target.path, target.operation
                    ),
                );
                return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
            }
        }

        if !covers_tree_path("put", &result_path) {
            let err = make_error_entity(
                "capability_denied",
                &format!("Capability does not cover result write: {}", result_path),
            );
            return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
        }

        for path in &auditor.write_paths {
            if !covers_tree_path("put", path) {
                let err = make_error_entity(
                    "capability_denied",
                    &format!("Capability does not cover write: {}", path),
                );
                return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
            }
        }

        // Phase 2b: Validate compute/lookup/hash data references (v3.7 D5)
        let mut authorized_data_hashes: Vec<Vec<u8>> = Vec::new();
        {
            for (hash, path_hint) in &auditor.data_hashes {
                if let Some(hint_path) = path_hint {
                    let qualified_hint = eval::qualify_path(hint_path, &self.local_peer_id);
                    let hint_hash = match self.location_index.lookup(&qualified_hint).await {
                        Ok(Some(h)) => h,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "system/compute:install: a lookup/hash path hint",
                            ))
                        }
                        Ok(None) => {
                            let err = make_error_entity(
                                "not_found",
                                &format!("No entity at hint path: {}", hint_path),
                            );
                            return Ok(HandlerResult::error(STATUS_NOT_FOUND, err));
                        }
                    };
                    if hint_hash != *hash {
                        let err = make_error_entity(
                            "hash_mismatch",
                            &format!(
                                "Entity at {} has different hash than expression references",
                                hint_path
                            ),
                        );
                        return Ok(HandlerResult::error(STATUS_BAD_REQUEST, err));
                    }
                    if !entity_capability::check_permission(
                        "get",
                        &format!("/{}/system/tree", self.local_peer_id),
                        &self.local_peer_id,
                        Some(&entity_capability::ResourceTarget {
                            targets: vec![hint_path.clone()],
                            exclude: vec![],
                        }),
                        &caller_cap,
                        &self.local_peer_id,
                    ) {
                        let err = make_error_entity(
                            "capability_denied",
                            &format!("Caller grant does not cover tree GET at: {}", hint_path),
                        );
                        return Ok(HandlerResult::error(STATUS_FORBIDDEN, err));
                    }
                    authorized_data_hashes.push(hash.to_bytes().to_vec());
                } else {
                    let err = make_error_entity(
                        "no_authorization_path",
                        "compute/lookup/hash without path hint requires content_store_access",
                    );
                    return Ok(HandlerResult::error(STATUS_BAD_REQUEST, err));
                }
            }
        }

        // Phase 3: Create subgraph metadata
        let subgraph_id = walker::deterministic_id(&root_path);
        let subgraph_path = format!("system/compute/processes/{}", subgraph_id);

        let author = ctx
            .author
            .unwrap_or_else(|| entity_hash::Hash::compute("empty", b""));

        // Persist the installation grant to the content store so the reactive
        // engine can load it for §7.2 grant validation.
        let cap_hash_for_chain = cap_entity_for_storage.as_ref().map(|e| e.content_hash);
        let cap_hash = if let Some(entity) = cap_entity_for_storage {
            let h = entity.content_hash;
            let _ = self.content_store.put(entity);
            h
        } else {
            ctx.capability_hash
                .unwrap_or_else(|| entity_hash::Hash::compute("empty", b""))
        };

        // ⛔ `authorized_data_hashes` is ABSENT when empty, never `[]` (arch
        // `-27-a` §3.2, T-4): absent and empty are two hashes for one
        // subgraph. `load_authorized_hashes` reads absent as empty.
        let mut metadata_fields = Vec::new();
        if !authorized_data_hashes.is_empty() {
            metadata_fields.push((
                Value::Text("authorized_data_hashes".into()),
                Value::Array(
                    authorized_data_hashes
                        .into_iter()
                        .map(Value::Bytes)
                        .collect(),
                ),
            ));
        }
        metadata_fields.extend([
            (
                Value::Text("installation_grant".into()),
                Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
            (
                Value::Text("installed_by".into()),
                Value::Bytes(author.to_bytes().to_vec()),
            ),
            (
                Value::Text("result_path".into()),
                entity_ecf::text(&result_path),
            ),
            (
                Value::Text("root_expression".into()),
                Value::Bytes(expression.content_hash.to_bytes().to_vec()),
            ),
            (
                Value::Text("root_expression_path".into()),
                entity_ecf::text(&root_path),
            ),
            (Value::Text("status".into()), entity_ecf::text("active")),
        ]);
        let metadata_data = Value::Map(metadata_fields);
        let metadata_entity = Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&metadata_data))
            .expect("subgraph metadata entity");

        let qualified_subgraph = eval::qualify_path(&subgraph_path, &self.local_peer_id);

        // ⛔ **Stored authority keeps its chain** (companion DRAFT 8 item 20:
        // *"COMPUTE §3.3 stores only the leaf … and §7.2 re-evaluation
        // dispatches through `verify_request`, which needs the chain. Install
        // stores the chain as above. The authority ends at §3.4's
        // uninstall."*). The installation grant's whole chain (parents from
        // this request's `included`, then the store) and every static-literal
        // chain are retained under this installation's effect, and each link's
        // granter signature carried here is kept through `keep`.
        //
        // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6). The
        // generation is this authority's at this path, begun BEFORE the
        // subgraph binds, so a re-evaluation the binding triggers finds the
        // chain kept. The binding's commit ends every other generation at
        // the path — the replaced installation's — and a link this chain also
        // holds stays held. A write that never binds releases nothing.
        let authority = installation_authority(&metadata_entity).ok_or_else(|| {
            HandlerError::Internal("compute install: the subgraph names no authority".into())
        })?;
        let mut kept_chain = static_chains;
        if let Some(leaf) = cap_hash_for_chain {
            // ⛔ A link this peer cannot READ is `500`: dropping the chain kept
            // an installation whose re-evaluation cannot verify (K-41). Read
            // before the generation begins, so nothing is held on a refusal.
            let collected =
                match load_for_sync_walk(self.content_store.as_ref(), &ctx.included, |resolve| {
                    entity_protocol::collect_authority_chain(&leaf, resolve)
                })
                .await
                {
                    Ok(c) => c,
                    Err(e) => {
                        return Ok(entity_handler::store_refusal_result(
                            &e,
                            "system/compute:install: the installation grant's chain",
                        ))
                    }
                };
            if let Ok(chain) = collected {
                kept_chain.extend(chain.into_iter().map(|(e, _)| e));
            }
        }
        // Phase 4's walk (§3.3), read before anything is held: ⛔ a
        // sub-expression this peer cannot READ is `500`, never an installation
        // whose reactive dependencies silently miss the paths beneath it.
        let dep_paths = match &self.engine {
            Some(engine) => match engine.dependency_paths(&root_path, &expression).await {
                Ok(paths) => Some(paths),
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/compute:install: the expression's dependencies",
                    ))
                }
            },
            None => None,
        };
        let generation = self.retentions.begin_bound(&qualified_subgraph, &authority);
        match self
            .keep(&kept_chain, &ctx.included, generation.effect())
            .await
        {
            Ok(()) => {}
            Err(entity_handler::KeepRefusal::Internal(e)) => {
                self.abandon(generation).await;
                return Err(HandlerError::Internal(format!(
                    "compute install: keep the installation's chain: {e}"
                )));
            }
            Err(refusal @ entity_handler::KeepRefusal::Storage { .. }) => {
                self.abandon(generation).await;
                let (status, code) = refusal.status_code();
                return Ok(HandlerResult::error(
                    status,
                    entity_handler::error_entity(
                        code,
                        &format!(
                            "system/compute:install: keep the installation's chain: {}",
                            refusal.message()
                        ),
                    ),
                ));
            }
            Err(_) => {}
        }
        let metadata_hash = match self.content_store.put(metadata_entity) {
            Ok(h) => h,
            Err(e) => {
                self.abandon(generation).await;
                return Err(HandlerError::Internal(format!(
                    "compute install: store the subgraph: {e}"
                )));
            }
        };
        if let Some(refused) = self
            .bind(&qualified_subgraph, metadata_hash, "system/compute:install")
            .await
        {
            self.abandon(generation).await;
            return Ok(refused);
        }
        let settled = generation
            .settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await;

        // Phase 4: Register dependencies for reactive mode (§3.3). The
        // subgraph is bound, so it is registered whatever the settle read.
        if let (Some(engine), Some(dep_paths)) = (&self.engine, dep_paths) {
            engine.register_dependency_paths(&subgraph_path, &root_path, dep_paths);
        }
        if let Err(e) = settled {
            // Bound, and its retention left held (the safe side).
            return Ok(entity_handler::store_refusal_result(
                &e,
                "system/compute:install: the installed subgraph",
            ));
        }

        // Return result
        let impure_data = entity_ecf::cbor_map! {
            "handler_targets" => Value::Array(auditor.handler_targets.iter().map(|t| {
                let mut fields = vec![
                    (Value::Text("operation".into()), entity_ecf::text(&t.operation)),
                    (Value::Text("path".into()), entity_ecf::text(&t.path)),
                ];
                if let Some(ref rt) = t.resource {
                    fields.push((
                        Value::Text("resource".into()),
                        Value::Map(vec![
                            (Value::Text("exclude".into()),
                             Value::Array(rt.exclude.iter().map(entity_ecf::text).collect())),
                            (Value::Text("targets".into()),
                             Value::Array(rt.targets.iter().map(entity_ecf::text).collect())),
                        ]),
                    ));
                }
                fields.sort_by(|(a, _), (b, _)| {
                    let ab = entity_ecf::to_ecf(a);
                    let bb = entity_ecf::to_ecf(b);
                    ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
                });
                Value::Map(fields)
            }).collect()),
            "read_paths" => Value::Array(auditor.read_paths.iter().map(entity_ecf::text).collect()),
            "write_paths" => Value::Array(auditor.write_paths.iter().map(entity_ecf::text).collect())
        };

        let result_data = entity_ecf::cbor_map! {
            "impure_operations" => impure_data,
            "result_path" => entity_ecf::text(&result_path),
            "subgraph_path" => entity_ecf::text(&subgraph_path)
        };
        let result_entity = Entity::new(
            "system/compute/install-result",
            entity_ecf::to_ecf(&result_data),
        )
        .expect("install result");

        Ok(HandlerResult::ok(result_entity))
    }

    async fn handle_uninstall(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE §3.1, P-COMPUTE-3):
        // the subgraph path is carried in resource; the
        // `system/compute/uninstall-request` wrapper is eliminated. Params is
        // the empty-params shape (`primitive/any` with `a0` data) — decoded
        // but unused.
        // §3.3 + §5.2's subject rule (0.8.2.20): one function answers the
        // arity AND returns the element, so the count and the index cannot
        // come from different lists. The block this replaces required
        // `rt.exclude.is_empty()` and answered `ambiguous_resource` to any
        // request carrying one — the reading 0.8.2.20 withdraws. It also had
        // no `malformed_resource` arm for a lone pattern target.
        let qualified_resource = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "uninstall (the subgraph path)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        let subgraph_path = EntityUri::strip_peer_prefix(&qualified_resource).to_string();

        let qualified = eval::qualify_path(&subgraph_path, &self.local_peer_id);
        // ⛔ An installed subgraph this peer cannot READ is `500`, never `404`:
        // answered as not installed, it went on re-evaluating (K-41).
        let subgraph = match load_bound(
            self.location_index.as_ref(),
            self.content_store.as_ref(),
            &qualified,
        )
        .await
        {
            Ok(Some(e)) => e,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/compute:uninstall: the subgraph",
                ))
            }
            Ok(None) => {
                let err = make_error_entity("not_found", "No installed subgraph at path");
                return Ok(HandlerResult::error(STATUS_NOT_FOUND, err));
            }
        };

        if subgraph.entity_type != TYPE_SUBGRAPH {
            let err = make_error_entity("not_found", "Entity at path is not a subgraph");
            return Ok(HandlerResult::error(STATUS_NOT_FOUND, err));
        }

        // ⛔ An unbind the pipeline refused is that refusal's answer: the
        // subgraph is still bound, so it stays registered and retained.
        if let Some(refused) = self.unbind(&qualified, "system/compute:uninstall").await {
            return Ok(refused);
        }

        // Remove dependency registrations (§3.4)
        if let Some(ref engine) = self.engine {
            engine.dependency_index.remove_subgraph(&subgraph_path);
        }

        // The authority ends at §3.4 uninstall: release its retention
        // (companion item 20), after the unbinding. A link another effect
        // retains stays held.
        self.retentions.release_bound_at(&qualified);

        let status_data = entity_ecf::cbor_map! {
            "status" => entity_ecf::integer(200)
        };
        let status_entity = Entity::new("system/protocol/status", entity_ecf::to_ecf(&status_data))
            .expect("status entity");
        Ok(HandlerResult::ok(status_entity))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for ComputeHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "eval" => self.handle_eval(ctx).await,
            "install" => self.handle_install(ctx).await,
            "uninstall" => self.handle_uninstall(ctx).await,
            other => {
                let err = make_error_entity(
                    "unsupported_operation",
                    &format!("Unknown operation: {}", other),
                );
                Ok(HandlerResult::error(STATUS_NOT_SUPPORTED, err))
            }
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "compute"
    }

    fn operations(&self) -> &[&str] {
        &["eval", "install", "uninstall"]
    }

    /// ⛔ **The whole local space, and it authorizes nothing by itself —
    /// `system/continuation`'s case exactly** (arch 2026-10-13 §2, ruling on go
    /// `-10-12-a` §4.1: *"E1 reads the handler's grant as landed. The
    /// continuation handler declares the whole space; that grant authorizes
    /// nothing by itself, because every continuation dispatch also presents a
    /// capability."*).
    ///
    /// `apply` dispatches a handler and operation **the caller's graph names**,
    /// and landed §5.2 E1 gates dimensions 1–3 of every outbound sub-dispatch on
    /// the executing handler's grant — so a narrower declaration cannot be
    /// written without knowing the caller's program. The bound is the capability
    /// [`build_dispatch_execute`] presents on every dispatch, which is why that
    /// function **refuses when it has none** rather than falling through: the
    /// ruling's premise is an invariant here, not an observation. Gate:
    /// `compute_presents_a_capability_on_every_dispatch`.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::unrestricted_handler_scope())
    }

    /// ⛔ **`install`'s row-1 ceiling, which was the DEFAULT until revision
    /// 14** (S-15; `EXTENSION-COMPUTE` 3.34 routes the install-time coverage
    /// checks through `check_caller_path`, and §6.3 lists §7.2 among its three
    /// worked examples for the frame).
    ///
    /// ⚠ **Absent, this handler refuses `install` outright with its own
    /// message** — *"no serve bound on the handler execution context"* — which
    /// is the fail-closed answer and reads like a dispatcher bug.
    ///
    /// Frame `system/tree`: a tree read or write reached through compute is
    /// authorized as the operation's owner (§6.3, `0.8.2.23`).
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree", "system/compute"],
            &["get", "put", "eval"],
        ))
    }

    /// S-13: `system/compute` is a nested constraint map
    /// (`max_compute_operations`, `max_compute_depth`) this handler reads at
    /// `extract_compute_constraints`. The declared key is the **container**,
    /// because that is the key a grant entry carries — S-13's rule is keyed on
    /// the container, never on the field inside it.
    fn constraint_keys(&self) -> &[&str] {
        &["system/compute"]
    }

    /// ⛔ **S-13 rev 6 — fail-closed INSIDE `system/compute` `[MUST]`.**
    ///
    /// The value is a **map**, so it is a container. This handler enforces
    /// `max_compute_operations` and `max_compute_depth`
    /// (`compute_limits_from_constraints`) and nothing else; a third field
    /// makes the entry unreadable here rather than being ignored.
    ///
    /// ⚠ **`EXTENSION-COMPUTE`'s own *Forward compatibility* paragraph states
    /// the rule S-13 REPLACES** (ignore what you do not know), so a seat that
    /// read the companion and not the core item fails open here by following
    /// its documentation. Rev 6 §12.2 #12 names that passage for the fold.
    fn constraint_value_understood(&self, key: &str, value: &ciborium::Value) -> bool {
        if key != "system/compute" {
            return true;
        }
        let Some(map) = value.as_map() else {
            return false;
        };
        map.iter().all(|(k, _)| {
            matches!(
                k.as_text(),
                Some("max_compute_operations") | Some("max_compute_depth")
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Entity-native handler dispatch (V7 §6.6 / PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH)
// ---------------------------------------------------------------------------

/// Run entity-native dispatch for a handler whose manifest carries `expression_path`.
///
/// Per V7 §6.6:
///   1. Caller already verified handler grant exists and is non-empty (§7.1).
///   2. Loads expression at `expression_path` (404 if missing).
///   3. Builds scope `{operation, params, resource, caller_capability}` from the
///      request context (E1).
///   4. Sets `ctx.capability = handler_grant`, `ctx.caller_capability = caller's cap`,
///      `ctx.subgraph_root = expression_path` (E2 + relative-path resolution).
///   5. Invokes `evaluate()` with the prepared context.
///   6. Unwraps the result to a `HandlerResult` (E3) — `compute/error` → 400,
///      bare primitives wrapped at the dispatch boundary using the operation's
///      declared `output_type` (defaults to `primitive/any`), entities pass
///      through as-is.
///
/// `output_type` is the declared output type for `ctx.operation` from the
/// handler's interface entity (`system/handler/{pattern}.operations[op].output_type`).
/// Pass `None` to default to `primitive/any` for primitive wrapping.
///
/// Returns `Ok(HandlerResult)` for any outcome representable as a handler response;
/// `Err(HandlerError)` only for infrastructure failures (entity not loadable, etc.).
///
/// With the expression read through `load`: an
/// expression this peer holds and cannot READ is `500 storage_error`, never
/// `404 handler_expression_missing` (K-41).
pub async fn dispatch_entity_native_async(
    expression_path: &str,
    handler_grant: &entity_capability::CapabilityToken,
    content_store: Arc<dyn ContentStore>,
    pipeline: Arc<dyn entity_store::WritePipeline>,
    local_peer_id: &str,
    ctx: &HandlerContext,
    output_type: Option<&str>,
) -> Result<HandlerResult, HandlerError> {
    let location_index: Arc<dyn LocationIndex> = pipeline.clone();
    let qualified_expr = eval::qualify_path(expression_path, local_peer_id);
    let expr_hash = match location_index.lookup(&qualified_expr).await {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(handler_expression_missing(expression_path)),
        Err(e) => {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "entity-native dispatch: the handler expression",
            ))
        }
    };
    let expression = match content_store.load(&expr_hash).await {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(handler_expression_not_held(expression_path)),
        Err(e) => {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "entity-native dispatch: the handler expression",
            ))
        }
    };
    // ⛔ The evaluation reads every body through what `read_ahead` loaded:
    // one it could not read is `500 storage_error`, never absent. No effect
    // is made in a pass that has missed a body, and a dispatch is sent once
    // across the passes (`DispatchMemo`).
    // Every tree read and `store` bind is made once across the passes, the
    // bind through the pipeline under the handler grant (E2).
    let memo = DispatchMemo::default();
    let tree = tree_effects::TreeEffects::new(
        pipeline.as_ref(),
        entity_store::ExecutionContext {
            capability: handler_grant.to_entity().ok().map(|e| e.content_hash),
            ..store_context(ctx)
        },
    );
    let dispatched = loop {
        // The index is read ahead for A-67 §15.4's listing only (`eval`'s).
        let pass = entity_store::read_ahead(
            content_store.as_ref(),
            location_index.as_ref(),
            &std::collections::HashMap::new(),
            |ra| {
                let bodies = ra.resolver();
                let incomplete = || ra.incomplete();
                let listing = |prefix: &str| ra.list(prefix);
                let tree = tree.pass();
                dispatch_entity_native_over(
                    &expression,
                    expression_path,
                    handler_grant,
                    &content_store,
                    &location_index,
                    local_peer_id,
                    ctx,
                    output_type,
                    (&bodies, &incomplete, &tree, &listing),
                    &memo,
                )
            },
        )
        .await;
        let again = tree.settle().await;
        if pass.is_err() || !again {
            break pass;
        }
    };
    match dispatched {
        Ok(result) => result,
        Err(e) => Ok(entity_handler::store_refusal_result(
            &e,
            "entity-native dispatch: a body the expression reads",
        )),
    }
}

fn handler_expression_missing(expression_path: &str) -> HandlerResult {
    let err = make_error_entity(
        "handler_expression_missing",
        &format!("No expression at expression_path: {}", expression_path),
    );
    HandlerResult::error(STATUS_NOT_FOUND, err)
}

fn handler_expression_not_held(expression_path: &str) -> HandlerResult {
    let err = make_error_entity(
        "handler_expression_missing",
        &format!(
            "Expression entity missing in content store: {}",
            expression_path
        ),
    );
    HandlerResult::error(STATUS_NOT_FOUND, err)
}

/// The body of [`dispatch_entity_native`] once the expression is read: under a
/// read-ahead, every body the evaluation reads through its resolver and no
/// effect made in a pass it reports incomplete (`None` reads the store
/// synchronously, once); every dispatch through `memo`.
#[allow(clippy::too_many_arguments)]
fn dispatch_entity_native_over(
    expression: &Entity,
    expression_path: &str,
    handler_grant: &entity_capability::CapabilityToken,
    content_store: &Arc<dyn ContentStore>,
    location_index: &Arc<dyn LocationIndex>,
    local_peer_id: &str,
    ctx: &HandlerContext,
    output_type: Option<&str>,
    read_ahead: (
        eval::BodyResolver<'_>,
        &dyn Fn() -> bool,
        &dyn eval::TreeAccess,
        eval::ListingResolver<'_>,
    ),
    memo: &DispatchMemo,
) -> Result<HandlerResult, HandlerError> {
    if !is_compute_expression(expression) {
        let err = make_error_entity(
            "invalid_expression",
            &format!(
                "Entity at expression_path is not a compute expression (type: {})",
                expression.entity_type
            ),
        );
        return Ok(HandlerResult::error(STATUS_BAD_REQUEST, err));
    }

    // E1: pre-populate scope with the four request-context bindings.
    let mut scope = Scope::new();
    scope.set(
        "operation".to_string(),
        ComputeValue::Primitive(Value::Text(ctx.operation.clone())),
    );
    scope.set(
        "params".to_string(),
        ComputeValue::Entity(ctx.params.clone()),
    );
    scope.set(
        "resource".to_string(),
        match &ctx.resource_target {
            Some(rt) => ComputeValue::Entity(resource_target_to_entity(rt)),
            None => ComputeValue::Primitive(Value::Null),
        },
    );
    scope.set(
        "caller_capability".to_string(),
        match caller_capability_as_presented(ctx) {
            Some(e) => ComputeValue::Entity(e),
            None => ComputeValue::Primitive(Value::Null),
        },
    );

    // §7.1 verified by the caller; budget is constrained by the handler grant
    // (its compute constraints, if any) plus request bounds.
    let mut budget = init_budget(None, ctx.matching_grant.as_ref(), ctx.bounds.as_ref());

    let dispatch_execute =
        build_dispatch_execute(ctx, local_peer_id, Arc::clone(content_store), memo);

    // E2: ctx.capability = handler_grant; ctx.caller_capability = caller's cap.
    let mut eval_ctx = EvalContext::new(
        content_store.as_ref(),
        location_index.as_ref(),
        &ctx.included,
        local_peer_id,
    )
    .with_capability(Some(handler_grant))
    .with_caller_capability(ctx.caller_capability.as_ref())
    .with_subgraph_root(Some(expression_path.to_string()))
    .with_dispatch_execute(dispatch_execute)
    .with_bodies(Some(read_ahead.0))
    .with_incomplete(Some(read_ahead.1))
    .with_tree(Some(read_ahead.2))
    // ⛔ G-22a-5 / A-67 §15.4: a handler's authority is its grant, including
    // reading its own program. Never the peer's own act, whoever called: a
    // program node resolves when the request supplied it or the handler grant
    // may `get` a path binding it, else `compute/error{not_found}`.
    .with_listing(Some(read_ahead.3));

    let result = eval::evaluate(expression, &scope, &mut budget, &mut eval_ctx);

    Ok(unwrap_native_dispatch_result(result, output_type))
}

/// Convert a ResourceTarget into a `system/protocol/resource-target` entity for
/// scope binding.
fn resource_target_to_entity(rt: &entity_capability::ResourceTarget) -> Entity {
    let data = entity_ecf::cbor_map! {
        "exclude" => Value::Array(rt.exclude.iter().map(entity_ecf::text).collect()),
        "targets" => Value::Array(rt.targets.iter().map(entity_ecf::text).collect())
    };
    Entity::new("system/protocol/resource-target", entity_ecf::to_ecf(&data))
        .expect("resource target entity")
}

/// Unwrap a ComputeValue into a HandlerResult per PROPOSAL §4 (E3, revised) and
/// PROPOSAL-COMPUTE-NAVIGATION-AND-ERROR-SURFACE §3 (F10).
///
/// The dispatch boundary unwraps `compute/result` and `compute/error`; everything
/// else passes through. Bare primitives are wrapped at the boundary using the
/// operation's declared `output_type` (defaults to `primitive/any` when absent
/// or empty) so the wire response is always a typed entity.
///
///   compute/error → 200, error-as-value (caller detects via `result.type`)
///   compute/result → 200, unwrap to inner value (entity or wrapped primitive)
///   any other entity → 200, pass-through
///   primitive → 200, wrapped as `{type: output_type, data: <cbor of primitive>}`
///   closure → 400 (closures have no wire representation; expression author error)
fn unwrap_native_dispatch_result(value: ComputeValue, output_type: Option<&str>) -> HandlerResult {
    match value {
        ComputeValue::Error(err) => HandlerResult::ok(err.to_entity()),
        ComputeValue::Entity(e) => {
            if e.entity_type == TYPE_ERROR {
                HandlerResult::ok(e)
            } else if e.entity_type == TYPE_RESULT {
                // compute/result wrapper from explicit eval — unwrap data.value.
                // If the value is an inline entity reference we pass through; if
                // primitive, re-wrap with the operation's output_type per spec.
                unwrap_compute_result_entity(&e, output_type)
            } else {
                HandlerResult::ok(e)
            }
        }
        ComputeValue::Primitive(p) => HandlerResult::ok(wrap_primitive(p, output_type)),
        ComputeValue::Uint(u) => HandlerResult::ok(wrap_primitive(
            Value::Integer(ciborium::value::Integer::from(u)),
            output_type,
        )),
        ComputeValue::Closure(_) => {
            let err = make_error_entity(
                "invalid_expression",
                "Entity-native handler returned a closure — closures have no wire representation",
            );
            HandlerResult::error(STATUS_BAD_REQUEST, err)
        }
    }
}

/// Wrap a CBOR primitive value into an entity using the declared `output_type`,
/// or `primitive/any` when none is declared. The data field is the canonical
/// ECF encoding of the primitive value itself — no `{value: …}` nesting.
fn wrap_primitive(value: Value, output_type: Option<&str>) -> Entity {
    let entity_type = output_type
        .filter(|s| !s.is_empty())
        .unwrap_or("primitive/any");
    let data = entity_ecf::to_ecf(&value);
    Entity::new(entity_type, data).expect("wrap primitive entity")
}

/// Unwrap a `compute/result` entity at the dispatch boundary. The wrapper
/// carries `value` as a CBOR field — could be a primitive or an entity hash
/// reference. We surface the inner value as a wrapped entity using the
/// operation's `output_type`.
fn unwrap_compute_result_entity(entity: &Entity, output_type: Option<&str>) -> HandlerResult {
    let data = match decode_data(entity) {
        Some(d) => d,
        None => return HandlerResult::ok(entity.clone()),
    };
    let value = match data.get("value") {
        Some(v) => v.clone(),
        None => return HandlerResult::ok(entity.clone()),
    };
    HandlerResult::ok(wrap_primitive(value, output_type))
}

/// Read `expression_path` from a `system/handler` manifest entity, if present.
///
/// Returns `None` for non-handler entities, missing field, or decode failure.
/// Caller is responsible for verifying the handler grant exists (§7.1) before
/// invoking `dispatch_entity_native`.
pub fn extract_expression_path(handler_entity: &Entity) -> Option<String> {
    if handler_entity.entity_type != "system/handler" {
        return None;
    }
    let data = decode_data(handler_entity)?;
    data_str(&data, "expression_path")
}

// ---------------------------------------------------------------------------
// Budget initialization (§5.2)
// ---------------------------------------------------------------------------

pub fn init_budget(
    params_data: Option<&Value>,
    matching_grant: Option<&entity_capability::GrantEntry>,
    bounds: Option<&Bounds>,
) -> Budget {
    let request_budget = params_data
        .and_then(|d| d.get("budget"))
        .and_then(|v| v.as_u64())
        .unwrap_or(u64::MAX);

    let bounds_budget = bounds
        .and_then(|b| b.budget)
        .unwrap_or(PEER_DEFAULT_MAX_OPS);

    let (cap_ops, cap_depth) = extract_compute_constraints(matching_grant);

    let operations = request_budget.min(bounds_budget).min(cap_ops);

    Budget::new(operations, cap_depth)
}

fn extract_compute_constraints(grant: Option<&entity_capability::GrantEntry>) -> (u64, u64) {
    let grant = match grant {
        Some(g) => g,
        None => return (PEER_DEFAULT_MAX_OPS, PEER_DEFAULT_MAX_DEPTH),
    };

    let constraints = match &grant.constraints {
        Some(c) => c,
        None => return (PEER_DEFAULT_MAX_OPS, PEER_DEFAULT_MAX_DEPTH),
    };

    let compute = match constraints.get("system/compute") {
        Some(c) => c,
        None => return (PEER_DEFAULT_MAX_OPS, PEER_DEFAULT_MAX_DEPTH),
    };

    let ops = compute
        .get("max_compute_operations")
        .and_then(|v| v.as_u64())
        .unwrap_or(PEER_DEFAULT_MAX_OPS);

    let depth = compute
        .get("max_compute_depth")
        .and_then(|v| v.as_u64())
        .unwrap_or(PEER_DEFAULT_MAX_DEPTH);

    (ops, depth)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The context a `store` bind is attributed to on the explicit and the
/// entity-native road: the request's chain, author and capability, as
/// `system/tree:put` records its own writes (SA-10 — uniform attribution).
fn store_context(ctx: &HandlerContext) -> entity_store::ExecutionContext {
    entity_store::ExecutionContext {
        chain_id: ctx.bounds.as_ref().and_then(|b| b.chain_id.clone()),
        parent_chain_id: ctx.bounds.as_ref().and_then(|b| b.parent_chain_id.clone()),
        author: ctx.author,
        caller_capability: ctx.capability_hash,
        request_id: Some(ctx.request_id.clone()),
        capability: ctx.capability_hash,
        handler_grant: ctx.handler_grant_hash,
        handler_pattern: Some("system/compute".to_string()),
        operation: Some(ctx.operation.clone()),
        ..Default::default()
    }
}

/// What a dispatch sends: the path, the operation, the resource, the params
/// and the capability it presents.
type DispatchKey = (
    String,
    String,
    Option<(Vec<String>, Vec<String>)>,
    entity_hash::Hash,
    Option<entity_hash::Hash>,
);

/// ⛔ **A dispatch an evaluation sends is sent once.** The evaluator is
/// synchronous, and an awaited caller runs it under [`load_for_sync_walk`],
/// which runs it again until it reads nothing new. A dispatch is a side
/// effect, so a pass must not send one an earlier pass sent: each pass numbers
/// the calls it makes with the same [`DispatchKey`] (the n-th such call), and a
/// call an earlier pass made is answered with what that pass got back. The
/// evaluation is deterministic over what it reads, so a pass that read more
/// makes the same calls, in the same order, up to where the last one stopped.
#[derive(Default)]
pub(crate) struct DispatchMemo {
    answered: std::sync::Mutex<std::collections::HashMap<(DispatchKey, usize), ComputeValue>>,
}

impl DispatchMemo {
    fn replay(&self, call: &(DispatchKey, usize)) -> Option<ComputeValue> {
        let answered = self.answered.lock().unwrap_or_else(|e| e.into_inner());
        answered.get(call).cloned()
    }

    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    fn record(&self, call: (DispatchKey, usize), answered: ComputeValue) {
        let mut all = self.answered.lock().unwrap_or_else(|e| e.into_inner());
        all.insert(call, answered);
    }
}

/// The entity the request presented as its capability (`capability_hash` in
/// `included`), byte for byte.
fn presented_entity(ctx: &HandlerContext) -> Option<Entity> {
    ctx.capability_hash
        .and_then(|h| ctx.included.get(&h).cloned())
}

/// ⛔ **The caller's capability as it was PRESENTED, never a re-encoding** (the
/// carried-format class, arch `-24-a` §2.3: an entity a peer received keeps the
/// format its `content_hash` declares). Re-encoded from the decoded token only
/// when nothing was presented — an in-process dispatch, whose `caller_capability`
/// is the propagated attribution.
fn caller_capability_as_presented(ctx: &HandlerContext) -> Option<Entity> {
    presented_entity(ctx).or_else(|| {
        ctx.caller_capability
            .as_ref()
            .and_then(|c| c.to_entity().ok())
    })
}

/// Build a dispatch callback from the handler context's execute_fn.
///
/// On native, uses `block_in_place` + `block_on` to bridge async → sync.
/// Returns None if execute_fn is not available (e.g. WASM or no dispatch wired).
///
/// `content_store` is the local content store where included entities from
/// a returned `HandlerResult` get written so that compute's downstream
/// navigation (which resolves hashes through the content store) can see
/// them — PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §2 dispatch-surface
/// result-equivalence.
fn build_dispatch_execute<'a>(
    ctx: &'a HandlerContext,
    local_peer_id: &'a str,
    content_store: Arc<dyn ContentStore>,
    memo: &'a DispatchMemo,
) -> Option<eval::DispatchExecuteFn<'a>> {
    let exec_fn = ctx.execute_fn.as_ref()?;
    // This pass's count of the calls made with each key: the n-th call with
    // the same arguments is the n-th, in every pass.
    let made: std::cell::RefCell<std::collections::HashMap<DispatchKey, usize>> =
        Default::default();
    let exec_fn = Arc::clone(exec_fn);
    // ⛔ The capability AS PRESENTED (R-23a-2's class; go `615dde44`): this was
    // `caller_capability.to_entity()`, the decoded token re-hashed at the HOME,
    // and the dispatch's standing-capability check then looked for a signature
    // over a hash nobody signed — a non-home caller's every `apply` in handler
    // mode refused `capability_denied` (go C1's `v38`/`v310`/`v314`).
    let default_cap_entity = caller_capability_as_presented(ctx);
    let local_peer_id = local_peer_id.to_string();

    let dispatch = move |path: &str,
                         operation: &str,
                         resource: Option<entity_capability::ResourceTarget>,
                         params: Entity,
                         cap_override: Option<Entity>|
          -> ComputeValue {
        let qualified_path = eval::qualify_path(path, &local_peer_id);
        // §6.6 / proposal §3.2: when compute/apply provides a capability field,
        // the dual-check has already passed at the eval call site — dispatch with
        // the provided capability. Otherwise fall back to ctx.capability (which
        // for explicit eval is the caller's cap).
        let dispatch_cap = cap_override.or_else(|| default_cap_entity.clone());

        // ⛔ **No capability to present ⇒ refuse, never dispatch.** This
        // handler's `internal_scope` is the whole local space, and arch's E1
        // ruling (2026-10-13 §2) is that such a grant *"authorizes nothing by
        // itself, because every dispatch also presents a capability."* A
        // dispatch with none would spend the breadth as if it were authority:
        // the target handler sees no §6.8 row-1 principal, falls to row 2, and
        // row 2 at `system/tree` is `/*/*` by construction. So the ruling's
        // premise is enforced here — the one place that can.
        let dispatch_cap = match dispatch_cap {
            Some(c) => Some(c),
            None => {
                return ComputeError::InvalidExpression(
                    "compute has no capability to present for this dispatch — \
                     its own grant is the whole local space and authorizes \
                     nothing by itself (§5.2 E1; arch 2026-10-13 §2)"
                        .into(),
                )
                .to_value();
            }
        };
        // F4 (v3.10): the constructed EXECUTE's `resource` field is set from the
        // resolved compute/apply.resource. When absent, the EXECUTE has no
        // resource field and the dispatch chain falls back to handler+operation
        // coverage only (V7 §5.2 — null resource skips the resource dimension).
        let call = {
            let key: DispatchKey = (
                qualified_path.clone(),
                operation.to_string(),
                resource
                    .as_ref()
                    .map(|r| (r.targets.clone(), r.exclude.clone())),
                params.content_hash,
                dispatch_cap.as_ref().map(|c| c.content_hash),
            );
            let mut made = made.borrow_mut();
            let nth = made.entry(key.clone()).or_insert(0);
            *nth += 1;
            (key, *nth)
        };
        if let Some(answered) = memo.replay(&call) {
            return answered;
        }
        let options = ExecuteOptions {
            resource,
            capability: dispatch_cap,
            ..Default::default()
        };

        #[cfg(not(target_arch = "wasm32"))]
        {
            let result = tokio::task::block_in_place(|| {
                let handle = tokio::runtime::Handle::current();
                handle.block_on((exec_fn)(
                    qualified_path,
                    operation.to_string(),
                    params,
                    options,
                ))
            });
            let answered = match result {
                Ok(handler_result) => {
                    // PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §2: when a
                    // dispatched handler returns a `system/envelope` result
                    // (or any shape that bundles supporting entities), the
                    // `result.included` map carries them. Without absorbing
                    // those into the content store here, compute's downstream
                    // navigation (e.g., walking a returned trie root's
                    // children) would fail to resolve the hashes because the
                    // entities are nowhere in the local resolution path —
                    // the silent subtree-lost shape Python found and the
                    // proposal §2 pins as a load-bearing invariant. Writes
                    // are content-addressed, so duplicates are no-ops.
                    for (_h, entity) in handler_result.included.iter() {
                        let _ = content_store.put(entity.clone());
                    }
                    unwrap_handler_result(&handler_result)
                }
                Err(e) => ComputeError::InvalidExpression(format!("Handler dispatch error: {}", e))
                    .to_value(),
            };
            memo.record(call, answered.clone());
            answered
        }

        #[cfg(target_arch = "wasm32")]
        {
            let _ = (qualified_path, options, params, operation, &exec_fn, call);
            let _ = &content_store;
            ComputeError::InvalidExpression("Handler dispatch not available in WASM context".into())
                .to_value()
        }
    };

    Some(Box::new(dispatch))
}

/// Build a `system/protocol/error` entity carrying `code` and `message`
/// for a **transport-level** dispatch failure (4xx/5xx).
///
/// Every caller pairs this with `HandlerResult::error(STATUS_*, …)`: a
/// missing path, ambiguous resource, type-check failure, or auth refusal —
/// i.e. the handler could not produce a value. Per
/// PROPOSAL-COMPUTE-NAVIGATION-AND-ERROR-SURFACE §3 (F10), these are
/// dispatch/transport/auth failures, distinct from an *evaluated*
/// `compute/error` VALUE (surfaced at status 200 via
/// [`ComputeError::to_entity`]). Transport failures therefore carry the
/// substrate's canonical `system/protocol/error` body so callers' status
/// mapping (`SdkError::from_handler_result`, `unwrap_handler_result`) can
/// extract `code` uniformly — matching the Go reference, which uses
/// `handler.NewErrorResponse` (→ `system/protocol/error`) at the same sites.
fn make_error_entity(code: &str, message: &str) -> Entity {
    entity_handler::error_entity(code, message)
}

// ---------------------------------------------------------------------------
// Entity-native dispatch tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod entity_native_tests {
    // Rows build fixtures with the index's synchronous reads and writes
    // (storage primitives the lock names; they stay).
    #![allow(clippy::disallowed_methods)]
    use super::*;

    /// The handler's operations wait now (PLAN-2026-11-18-a step 3). A
    /// multi-thread runtime: an `apply` dispatch is `block_in_place`.
    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }
    use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
    use std::collections::HashMap;

    // ⚠ **MUST decode as a peer-id, not merely look Base58** — 0.8.2.29 /
    // 0.8.3.20 canonicalize both operands of the `peers` match (§3.6 rule 4), and
    // a value that does not decode is unresolvable, which DENIES. The previous
    // literal here was readable and decoded to nothing; it reddened 13 rows for a
    // reason none of them was about. This is
    // `PeerId::from_public_key(&[0x11; 32])` — re-derive, never hand-edit.
    const TEST_PID: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";

    fn wildcard_grant() -> entity_capability::CapabilityToken {
        entity_capability::CapabilityToken {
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
        }
    }

    fn make_handler_entity(expression_path: Option<&str>) -> Entity {
        let mut fields = vec![(
            Value::Text("interface".into()),
            entity_ecf::text("system/handler/app/echo"),
        )];
        if let Some(p) = expression_path {
            fields.push((Value::Text("expression_path".into()), entity_ecf::text(p)));
        }
        fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        Entity::new("system/handler", entity_ecf::to_ecf(&Value::Map(fields))).unwrap()
    }

    #[test]
    fn test_extract_expression_path_present() {
        let h = make_handler_entity(Some("app/echo/expr"));
        assert_eq!(
            extract_expression_path(&h),
            Some("app/echo/expr".to_string())
        );
    }

    #[test]
    fn test_extract_expression_path_absent() {
        let h = make_handler_entity(None);
        assert_eq!(extract_expression_path(&h), None);
    }

    #[test]
    fn test_extract_expression_path_wrong_type() {
        let data = entity_ecf::cbor_map! {
            "expression_path" => entity_ecf::text("app/foo")
        };
        let e = Entity::new("system/handler/interface", entity_ecf::to_ecf(&data)).unwrap();
        assert_eq!(extract_expression_path(&e), None);
    }

    /// The engine a handler that keeps owes (step 5: `keep` refuses without
    /// a pipeline), writing through `pipeline`.
    fn engine_over(
        cs: &Arc<dyn ContentStore>,
        pipeline: Arc<dyn entity_store::WritePipeline>,
    ) -> Arc<engine::ComputeEngine> {
        Arc::new(engine::ComputeEngine::new(
            cs.clone(),
            pipeline,
            TEST_PID.to_string(),
            Hash::compute("test", b"identity"),
        ))
    }

    fn make_handler_context(operation: &str) -> HandlerContext {
        // Minimal HandlerContext for entity-native dispatch tests.
        let exec_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "operation" => entity_ecf::text(operation),
            "uri" => entity_ecf::text("entity://test/app/echo")
        });
        let execute = Entity::new("system/protocol/execute", exec_data).unwrap();
        let params_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "message" => entity_ecf::text("hello")
        });
        let params = Entity::new("primitive/map", params_data).unwrap();

        HandlerContext {
            handler_grant: Some(wildcard_grant()),
            caller_capability: Some(wildcard_grant()),
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute,
            params,
            pattern: format!("/{}/app/echo", TEST_PID),
            suffix: String::new(),
            resource_target: None,
            author: Some(Hash::compute("test", b"author")),
            session_peer_id: None,
            request_id: "test-req".to_string(),
            operation: operation.to_string(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            capability_hash: Some(Hash::compute("test", b"cap")),
            handler_grant_hash: Some(Hash::compute("test", b"hgrant")),
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        }
    }

    #[test]
    fn test_dispatch_entity_native_construct_returns_typed_entity() {
        // Expression: construct{entity_type: "app/echo/result", fields: {echoed: lookup/scope("operation")}}
        // Entity-native dispatch should run it under the handler grant and return the constructed entity.
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        // lookup/scope("operation")
        let scope_lookup_data = entity_ecf::cbor_map! {
            "name" => entity_ecf::text("operation")
        };
        let scope_lookup =
            Entity::new(TYPE_LOOKUP_SCOPE, entity_ecf::to_ecf(&scope_lookup_data)).unwrap();
        let scope_lookup_h = cs.put(scope_lookup).unwrap();

        // construct{entity_type: "app/echo/result", fields: {echoed: <scope_lookup_h>}}
        let construct_data = entity_ecf::cbor_map! {
            "entity_type" => entity_ecf::text("app/echo/result"),
            "fields" => Value::Map(vec![
                (Value::Text("echoed".into()), Value::Bytes(scope_lookup_h.to_bytes().to_vec())),
            ])
        };
        let construct = Entity::new(TYPE_CONSTRUCT, entity_ecf::to_ecf(&construct_data)).unwrap();
        let construct_h = cs.put(construct).unwrap();

        // Bind expression at app/echo/expr, and its field where the grant reads it.
        li.set(&format!("/{}/app/echo/expr", TEST_PID), construct_h);
        bind_program(li.as_ref(), &[scope_lookup_h]);

        let grant = wildcard_grant();
        let ctx = make_handler_context("run");

        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &grant,
            cs.clone(),
            entity_store::Unhooked::over(li.clone()),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");

        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, "app/echo/result");

        // Decode and verify the echoed field carries the operation name.
        // v3.19c α (revised): a compute-constructed entity's data
        // is bare per V7 §1.4 — same shape as a hand-built entity. The
        // echoed field is the bare CBOR text value "run".
        let data: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode result");
        let echoed = data.get("echoed").and_then(|v| v.as_text()).unwrap();
        assert_eq!(echoed, "run");
    }

    #[test]
    fn test_dispatch_entity_native_missing_expression_returns_404() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let grant = wildcard_grant();
        let ctx = make_handler_context("run");

        let result = block_on(dispatch_entity_native_async(
            "app/echo/missing",
            &grant,
            cs,
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");
        assert_eq!(result.status, STATUS_NOT_FOUND);
        // Transport failure → substrate `system/protocol/error` (not the
        // `compute/error` value type), so callers extract `code` uniformly.
        let (code, _) = entity_handler::decode_error_entity(&result.result)
            .expect("transport error decodes as system/protocol/error");
        assert_eq!(code.as_deref(), Some("handler_expression_missing"));
    }

    /// ⛔ The waiting form: a handler expression this peer holds and cannot
    /// read is `(500, storage_error)`, never `404 handler_expression_missing`;
    /// an unbound one is still the `404` (the control).
    #[test]
    fn dispatch_entity_native_async_answers_an_unreadable_expression_storage_error() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = store.clone();
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let expr = Entity::new(
            "compute/literal",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "value" => entity_ecf::integer(7) }),
        )
        .unwrap();
        let h = cs.put(expr).unwrap();
        li.set(&format!("/{}/app/echo/expr", TEST_PID), h);
        store.make_unreadable(h);
        let grant = wildcard_grant();
        let ctx = make_handler_context("run");
        let run = |path: &'static str| {
            block_on(dispatch_entity_native_async(
                path,
                &grant,
                cs.clone(),
                entity_store::Unhooked::over(li.clone()),
                TEST_PID,
                &ctx,
                None,
            ))
            .expect("dispatch ok")
        };
        let code =
            |r: &HandlerResult| entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
        let r = run("app/echo/expr");
        assert_eq!(
            (r.status, code(&r).as_deref()),
            (500, Some("storage_error"))
        );
        let r = run("app/echo/missing");
        assert_eq!(
            (r.status, code(&r).as_deref()),
            (STATUS_NOT_FOUND, Some("handler_expression_missing"))
        );
    }

    #[test]
    fn test_dispatch_entity_native_non_compute_expression_returns_400() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        let not_compute = Entity::new(
            "app/foo",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "x" => entity_ecf::integer(1) }),
        )
        .unwrap();
        let h = cs.put(not_compute).unwrap();
        li.set(&format!("/{}/app/echo/expr", TEST_PID), h);

        let grant = wildcard_grant();
        let ctx = make_handler_context("run");

        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &grant,
            cs,
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        // Transport failure → substrate `system/protocol/error` (not the
        // `compute/error` value type), so callers extract `code` uniformly.
        let (code, _) = entity_handler::decode_error_entity(&result.result)
            .expect("transport error decodes as system/protocol/error");
        assert_eq!(code.as_deref(), Some("invalid_expression"));
    }

    #[test]
    fn test_dispatch_entity_native_primitive_result_wraps_with_output_type() {
        // PROPOSAL §4 (revised): bare-primitive results are wrapped at the
        // dispatch boundary using the operation's declared output_type.
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        let lit_data = entity_ecf::cbor_map! { "value" => entity_ecf::integer(42) };
        let lit = Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&lit_data)).unwrap();
        let h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/echo/expr", TEST_PID), h);

        let grant = wildcard_grant();
        let ctx = make_handler_context("run");

        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &grant,
            cs,
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            Some("primitive/integer"),
        ))
        .expect("dispatch ok");
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, "primitive/integer");
        let v: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode primitive");
        assert_eq!(v.as_integer().map(|i| i128::from(i) as i64), Some(42));
    }

    #[test]
    fn test_dispatch_entity_native_primitive_result_defaults_to_primitive_any() {
        // PROPOSAL §4: when output_type is absent, default to primitive/any.
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        let lit_data = entity_ecf::cbor_map! { "value" => entity_ecf::text("hello") };
        let lit = Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&lit_data)).unwrap();
        let h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/echo/expr", TEST_PID), h);

        let grant = wildcard_grant();
        let ctx = make_handler_context("run");

        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &grant,
            cs,
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, "primitive/any");
        let v: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode primitive");
        assert_eq!(v.as_text(), Some("hello"));
    }

    /// PROPOSAL-COMPUTE-NAVIGATION-AND-ERROR-SURFACE §3 (F10): explicit `eval`
    /// must also surface an evaluated `compute/error` at status 200 (as the bare
    /// `compute/error` entity, not wrapped in `compute/result`) — the caller
    /// reads `result.type == "compute/error"` and propagates.
    #[test]
    fn test_handle_eval_evaluated_error_returns_200_with_compute_error() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        let arr_data = entity_ecf::cbor_map! {
            "value" => Value::Array(vec![entity_ecf::integer(1)])
        };
        let arr_h = cs
            .put(Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&arr_data)).unwrap())
            .unwrap();
        let idx_data = entity_ecf::cbor_map! { "value" => entity_ecf::integer(-1) };
        let idx_h = cs
            .put(Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&idx_data)).unwrap())
            .unwrap();
        let index_data = entity_ecf::cbor_map! {
            "array" => Value::Bytes(arr_h.to_bytes().to_vec()),
            "index" => Value::Bytes(idx_h.to_bytes().to_vec())
        };
        let index_h = cs
            .put(Entity::new(TYPE_INDEX, entity_ecf::to_ecf(&index_data)).unwrap())
            .unwrap();

        let expr_path = format!("/{}/app/work/expr", TEST_PID);
        li.set(&expr_path, index_h);
        bind_program(li.as_ref(), &[arr_h, idx_h]);

        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let mut ctx = make_handler_context("eval");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["app/work/expr".to_string()],
            exclude: vec![],
        });

        let result = block_on(handler.handle_eval(&ctx)).expect("handle_eval ok");
        assert_eq!(
            result.status, 200,
            "evaluated compute/error must surface at 200"
        );
        assert_eq!(result.result.entity_type, TYPE_ERROR);
        let data: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode error");
        assert_eq!(
            data_str(&data, "code").as_deref(),
            Some("index_out_of_range")
        );
    }

    /// **ENTITY-CORE-PROTOCOL §3.3 (0.8.2.18), swept into `EXTENSION-COMPUTE`
    /// v3.30 for all three path-taking ops.** `eval` / `install` / `uninstall`
    /// each derive their path from `EXECUTE.resource.targets[0]`, so each
    /// requires a resource: ABSENT answers `path_required`, MORE THAN ONE
    /// answers `ambiguous_resource`. All three collapsed both into
    /// `ambiguous_resource`, which §3.3 calls *"non-conformant on the absent
    /// case"* — the remedy for absent is *supply a resource*, and telling the
    /// caller to pick one of the zero targets they sent is not that.
    ///
    /// The two shapes are asserted side by side because the fix and its
    /// degenerate form — deleting one of the two codes — are one line apart.
    ///
    /// **Mutation RUN, not predicted**: deleting the three new `path_required`
    /// arms reddens this test on its first absent row (`eval / absent`,
    /// `left: "ambiguous_resource"`); relabelling the three catch-alls
    /// `path_required` reddens it on `eval / two targets` instead. Both were run;
    /// the `{op} / {label}` message is what tells the two reds apart, since a
    /// table test short-circuits at its first failing assertion.
    #[test]
    fn absent_resource_is_path_required_and_two_targets_is_ambiguous() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let handler = ComputeHandler::new(cs, li, TEST_PID.to_string());

        for op in ["eval", "install", "uninstall"] {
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
                        targets: vec!["app/a/expr".to_string(), "app/b/expr".to_string()],
                        exclude: vec![],
                    }),
                    "ambiguous_resource",
                ),
            ];
            for (label, rt, want) in cases {
                let mut ctx = make_handler_context(op);
                ctx.resource_target = rt;
                let r = match op {
                    "eval" => block_on(handler.handle_eval(&ctx)),
                    "install" => block_on(handler.handle_install(&ctx)),
                    _ => block_on(handler.handle_uninstall(&ctx)),
                }
                .expect("handler returns a response");
                assert_eq!(r.status, 400, "{op} / {label}");
                let got = entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .unwrap_or_default();
                assert_eq!(got, want, "{op} / {label}");
            }
        }
    }

    /// PROPOSAL-COMPUTE-NAVIGATION-AND-ERROR-SURFACE §3 (F10): an evaluated
    /// `compute/error` is a value, not a dispatch failure. Entity-native dispatch
    /// must surface it at **status 200** with the `compute/error` entity as the
    /// result body so a caller can read `result.type == "compute/error"` and
    /// propagate it NaN-style. 4xx is reserved for dispatch/transport/auth
    /// failures (handler missing, malformed request, etc.).
    #[test]
    fn test_dispatch_entity_native_evaluated_error_returns_200_with_compute_error() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        // compute/index over a 1-element literal array with index = -1 →
        // ComputeError::IndexOutOfRange (negative index, eval/construct.rs).
        let arr_data = entity_ecf::cbor_map! {
            "value" => Value::Array(vec![entity_ecf::integer(1)])
        };
        let arr_lit = Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&arr_data)).unwrap();
        let arr_h = cs.put(arr_lit).unwrap();

        let idx_data = entity_ecf::cbor_map! { "value" => entity_ecf::integer(-1) };
        let idx_lit = Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&idx_data)).unwrap();
        let idx_h = cs.put(idx_lit).unwrap();

        let index_data = entity_ecf::cbor_map! {
            "array" => Value::Bytes(arr_h.to_bytes().to_vec()),
            "index" => Value::Bytes(idx_h.to_bytes().to_vec())
        };
        let index_expr = Entity::new(TYPE_INDEX, entity_ecf::to_ecf(&index_data)).unwrap();
        let index_h = cs.put(index_expr).unwrap();
        li.set(&format!("/{}/app/echo/expr", TEST_PID), index_h);
        bind_program(li.as_ref(), &[arr_h, idx_h]);

        let grant = wildcard_grant();
        let ctx = make_handler_context("run");

        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &grant,
            cs,
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");
        assert_eq!(
            result.status, 200,
            "evaluated compute/error must surface at 200"
        );
        assert_eq!(result.result.entity_type, TYPE_ERROR);
        let data: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode error");
        assert_eq!(
            data_str(&data, "code").as_deref(),
            Some("index_out_of_range")
        );
    }

    /// EXTENSION-COMPUTE v3.19c §3.2 (spec body merged): an
    /// **impure-op `permission_denied` during eval** surfaces at status **200**
    /// with a `compute/error{code:"permission_denied"}` body — exactly like
    /// any other propagated error value (§1.5 / F10). 4xx is reserved for
    /// authorization of the request itself (the eval EXECUTE unauthorized
    /// before evaluation, install pre-audit rejecting an under-capable
    /// subgraph). This locks in the residual ruling — pre-flight-403-vs-
    /// runtime-200 split keyed on static-determinability would be impl-
    /// dependent, exactly the divergence class this arc closed.
    ///
    /// Exercises the path with `compute/lookup/tree` on a path the supplied
    /// capability does NOT cover — eval-time denial → `200 + compute/error`.
    /// ⛔ **`EXTENSION-COMPUTE` 3.34 `[MUST]` — an uncovered caller at `install`
    /// is `403 capability_denied`, never `permission_denied`.**
    ///
    /// The two 403 codes were one code until `0.8.3.13` split them by **whose**
    /// authority failed, and `§6.6` item 2 (as corrected by `0.8.3.17`) now names
    /// both in one sentence: the caller's is `capability_denied`, and
    /// `permission_denied` is reserved for the **handler's own grant** being
    /// absent or failing §6.8 validation. Every 403 `handle_install` emits is the
    /// caller's, so `permission_denied` here asserted a fact about the operator's
    /// installation that was not in evidence — and collides with the code the
    /// dispatcher now uses for exactly that fact.
    ///
    /// **Row 2 is the one with no spec sentence behind it, and it is marked.**
    /// 3.34 rules on an *uncovered* caller and says nothing about an **absent**
    /// one; arch holds that half open (`ROUTING-2026-10-01-d` §2.3). We answer it
    /// the same way, because the alternative is also an answer and this one is
    /// the one that does not misattribute. Flagged in the packet, not silently
    /// decided.
    ///
    /// Row 3 is the control: the eval surface is a different rule and does NOT
    /// move — an impure-op denial during evaluation stays a **200** carrying
    /// `compute/error{permission_denied}` as a propagated *value* (§3.19c), which
    /// is what the test directly below this one asserts.
    /// ⛔ **§6.8 ROW 1 at `install`: the caller's capability AND compute's
    /// SERVE BOUND, both MUST pass `[MUST]`** (`EXTENSION-COMPUTE` 3.34 routes
    /// the coverage checks through `check_caller_path`; `0.8.3.1`, ceiling
    /// `0.8.3.2`).
    ///
    /// ⚠ **This test exists because every other install row in this file is a
    /// NEGATIVE one, and a negative security test can pass for the wrong
    /// reason.** When the ceiling landed, all of them stayed green while
    /// `install` had become unreachable — they assert `403` and the new gate
    /// also answers `403`. Row (a) is the positive control that makes the rest
    /// of them evidence; it is the row that fails if the ceiling refuses what
    /// it should admit.
    ///
    /// Row (c) is the discriminating one: the installer covers the path and
    /// compute's declared reach does not. An installation grant is **standing**
    /// — it authorizes reactive re-evaluation for as long as the subgraph
    /// lives — so a ceiling omitted here is omitted forever, not for one
    /// request.
    #[test]
    fn install_requires_the_caller_and_the_serve_bound_to_both_cover_the_reads() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        let expr = Entity::new(
            "compute/lookup/tree",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "path" => entity_ecf::text("app/src/doc")
            }),
        )
        .unwrap();
        let expr_h = cs.put(expr).unwrap();
        li.set(&format!("/{}/app/work/installed", TEST_PID), expr_h);

        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string())
            .with_engine(engine_over(&cs, entity_store::Unhooked::over(li.clone())));
        let resource = entity_capability::ResourceTarget {
            targets: vec!["app/work/installed".to_string()],
            exclude: vec![],
        };

        // The granter is the LOCAL peer: the caller's grants below are written
        // peer-relative, and PR-8 canonicalizes them into their GRANTER's
        // namespace. `TEST_PID` is this entity's peer id.
        let granter_entity =
            entity_crypto::peer_entity_from_components(&[0x11u8; 32]).expect("peer entity");
        let granter_hash = granter_entity.content_hash;

        let entry = |handlers: Vec<String>, ops: Vec<String>, resources: Vec<String>| {
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(handlers),
                resources: entity_capability::PathScope::new(resources),
                operations: entity_capability::IdScope::new(ops),
                peers: None,
                constraints: None,
                allowances: None,
            }
        };
        let token =
            |grants: Vec<entity_capability::GrantEntry>| entity_capability::CapabilityToken {
                minted_under: None,
                grants,
                granter: entity_capability::Granter::Single(granter_hash),
                grantee: Hash::compute("test", b"grantee"),
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
        // An installer who may install here and read/write the whole tree.
        let installer = token(vec![
            entry(
                vec!["system/compute".into()],
                vec!["install".into()],
                vec!["app/work/installed".into()],
            ),
            entry(
                vec!["system/tree".into()],
                vec!["get".into(), "put".into()],
                vec!["/*/*".into()],
            ),
        ]);
        let ctx_for = |bound_resources: Vec<String>| {
            let mut ctx = make_handler_context("install");
            ctx.resource_target = Some(resource.clone());
            ctx.caller_capability = Some(installer.clone());
            ctx.included.insert(granter_hash, granter_entity.clone());
            ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
                Some(vec![entry(
                    vec!["system/tree".into()],
                    vec!["get".into(), "put".into()],
                    bound_resources,
                )]),
                &wildcard_grant(),
            ));
            ctx
        };

        // (a) POSITIVE CONTROL — both authorities cover the read and the
        // result write. Without this row the file asserts only refusals.
        let ok = block_on(handler.handle_install(&ctx_for(vec!["/*/*".into()])))
            .expect("handle_install returns");
        assert_eq!(
            ok.status, 200,
            "a covered installer under a wide serve bound installs — this is \
             the row that makes every 403 in this file attributable"
        );

        // (b) no serve bound at all → DENY. *"Never absent"* is a MUST, and a
        // standing grant is the worst place to default a ceiling open.
        let mut no_bound = ctx_for(vec!["/*/*".into()]);
        no_bound.serve_bound = None;
        assert_eq!(
            block_on(handler.handle_install(&no_bound))
                .expect("handle_install returns")
                .status,
            403,
            "an absent ceiling denies (§6.8, 0.8.3.2) — it is not an absent \
             question"
        );

        // (c) THE DISCRIMINATOR — the installer covers `app/src/doc`, compute's
        // declared reach does not. A peer that checks only the caller's
        // capability answers 200 here.
        let refused =
            block_on(handler.handle_install(&ctx_for(vec![format!("/{}/other/*", TEST_PID)])))
                .expect("handle_install returns");
        assert_eq!(
            refused.status, 403,
            "the serve bound does not cover the read the installed expression \
             will perform — *Both MUST pass*, and this one binds for the life \
             of the subgraph"
        );
        let data: ciborium::Value =
            ciborium::from_reader(refused.result.data.as_slice()).expect("decode error");
        assert_eq!(
            data_str(&data, "code").as_deref(),
            Some("capability_denied"),
            "and it is the CALLER's code, not the handler's: §6.8 gives the \
             principal half and the ceiling half the same refusal, because \
             naming the ceiling would leak the handler's declared reach"
        );
    }

    fn pair(r: &HandlerResult) -> (u32, Option<String>) {
        (
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
        )
    }

    /// ⛔ **A sub-expression this peer holds and cannot read is not one the
    /// audit may skip** (PLAN-2026-11-18-a step 3, K-41). The root adds a
    /// literal to a `compute/lookup/tree` of `app/secret/doc`, a read compute's
    /// serve bound does not cover. Readable, the audit sees the read and the
    /// install is `403 capability_denied` (the control). Read with `get`, the
    /// unreadable lookup was skipped, the audit saw no read, and the install
    /// was `200` — a standing grant over a read nobody checked. Now
    /// `(500, storage_error)`, and nothing is installed.
    #[test]
    fn an_unreadable_sub_expression_at_install_is_a_storage_error_not_an_unaudited_install() {
        let granter_entity =
            entity_crypto::peer_entity_from_components(&[0x11u8; 32]).expect("peer entity");
        let granter_hash = granter_entity.content_hash;
        let entry = |handlers: Vec<String>, ops: Vec<String>, resources: Vec<String>| {
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(handlers),
                resources: entity_capability::PathScope::new(resources),
                operations: entity_capability::IdScope::new(ops),
                peers: None,
                constraints: None,
                allowances: None,
            }
        };
        let installer = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![
                entry(
                    vec!["system/compute".into()],
                    vec!["install".into()],
                    vec!["app/work/installed".into()],
                ),
                entry(
                    vec!["system/tree".into()],
                    vec!["get".into(), "put".into()],
                    vec!["/*/*".into()],
                ),
            ],
            granter: entity_capability::Granter::Single(granter_hash),
            grantee: Hash::compute("test", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let secret = Entity::new(
            "compute/lookup/tree",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "path" => entity_ecf::text("app/secret/doc")
            }),
        )
        .unwrap();
        let one = Entity::new(
            "compute/literal",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "value" => entity_ecf::integer(1) }),
        )
        .unwrap();
        let root = Entity::new(
            "compute/arithmetic",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "left" => Value::Bytes(secret.content_hash.to_bytes().to_vec()),
                "op" => entity_ecf::text("add"),
                "right" => Value::Bytes(one.content_hash.to_bytes().to_vec())
            }),
        )
        .unwrap();

        for unreadable in [false, true] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let cs: Arc<dyn ContentStore> = store.clone();
            let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
            cs.put(secret.clone()).unwrap();
            cs.put(one.clone()).unwrap();
            li.set(
                &format!("/{}/app/work/installed", TEST_PID),
                cs.put(root.clone()).unwrap(),
            );
            if unreadable {
                store.make_unreadable(secret.content_hash);
            }
            let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
            let mut ctx = make_handler_context("install");
            ctx.resource_target = Some(entity_capability::ResourceTarget {
                targets: vec!["app/work/installed".to_string()],
                exclude: vec![],
            });
            ctx.caller_capability = Some(installer.clone());
            ctx.included.insert(granter_hash, granter_entity.clone());
            // compute's reach covers its result write, not `app/secret/*`.
            ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
                Some(vec![entry(
                    vec!["system/tree".into()],
                    vec!["get".into(), "put".into()],
                    vec![format!("/{}/app/work/*", TEST_PID)],
                )]),
                &wildcard_grant(),
            ));
            let r = block_on(handler.handle_install(&ctx)).unwrap();
            if unreadable {
                assert_eq!(
                    pair(&r),
                    (500, Some("storage_error".into())),
                    "an unreadable sub-expression was skipped by the audit"
                );
                assert!(
                    li.list(&format!("/{}/system/compute/processes/", TEST_PID))
                        .is_empty(),
                    "nothing is installed on a failed read"
                );
            } else {
                assert_eq!(
                    pair(&r),
                    (403, Some("capability_denied".into())),
                    "control: the audit sees the uncovered read"
                );
            }
        }
    }

    /// ⛔ `eval` of an expression this peer holds and cannot read: `404
    /// not_found` with `get`. Now `(500, storage_error)`.
    #[test]
    fn evaluating_an_unreadable_expression_is_a_storage_error_not_not_found() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = store.clone();
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let expr = Entity::new(
            "compute/literal",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "value" => entity_ecf::integer(7) }),
        )
        .unwrap();
        let h = cs.put(expr).unwrap();
        li.set(&format!("/{}/app/expr", TEST_PID), h);
        store.make_unreadable(h);
        let handler = ComputeHandler::new(cs, li, TEST_PID.to_string());
        let mut ctx = make_handler_context("eval");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["app/expr".to_string()],
            exclude: vec![],
        });
        let r = block_on(handler.handle_eval(&ctx)).unwrap();
        assert_eq!(pair(&r), (500, Some("storage_error".into())));
    }

    /// ⛔ `uninstall` of a subgraph this peer holds and cannot read: `404
    /// not_found` with `get`, and the subgraph stayed installed while the
    /// caller was told there was none. Now `(500, storage_error)`.
    #[test]
    fn uninstalling_an_unreadable_subgraph_is_a_storage_error_not_not_found() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = store.clone();
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let subgraph = Entity::new(
            TYPE_SUBGRAPH,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "status" => entity_ecf::text("active") }),
        )
        .unwrap();
        let h = cs.put(subgraph).unwrap();
        let path = format!("/{}/system/compute/processes/x", TEST_PID);
        li.set(&path, h);
        store.make_unreadable(h);
        let handler = ComputeHandler::new(cs, li.clone(), TEST_PID.to_string());
        let mut ctx = make_handler_context("uninstall");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["system/compute/processes/x".to_string()],
            exclude: vec![],
        });
        let r = block_on(handler.handle_uninstall(&ctx)).unwrap();
        assert_eq!(pair(&r), (500, Some("storage_error".into())));
        assert_eq!(
            li.get(&path),
            Some(h),
            "nothing is unbound on a failed read"
        );
    }

    /// ⛔ **An `uninstall` whose unbind the pipeline refuses answers that
    /// refusal's pair, never `200`** (step 4). Before: the synchronous
    /// `remove` on the peer's pipeline was refused in silence, the answer was
    /// `200`, and the dependency registrations were dropped first — a
    /// subgraph still bound that no longer re-evaluates. A local peer id that
    /// is not a peer id (§5.4) is refused by every pipeline write, so the
    /// subgraph is seeded under the pipeline, in the index it wraps.
    #[test]
    fn an_uninstall_whose_unbind_is_refused_answers_the_refusal() {
        let peer = "peerx";
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(engine::ComputeEngine::new(
            cs.clone(),
            pipeline.clone(),
            peer.to_string(),
            Hash::compute("test", b"identity"),
        ));
        let subgraph = Entity::new(
            TYPE_SUBGRAPH,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "status" => entity_ecf::text("active") }),
        )
        .unwrap();
        let h = cs.put(subgraph).unwrap();
        let path = format!("/{peer}/system/compute/processes/x");
        inner.set(&path, h);
        engine.dependency_index.add(
            &format!("/{peer}/app/data/x"),
            engine::DependencyEntry {
                expression_uri: "app/expr".into(),
                subgraph_path: "system/compute/processes/x".into(),
            },
        );
        let handler =
            ComputeHandler::new(cs, pipeline, peer.to_string()).with_engine(engine.clone());
        let mut ctx = make_handler_context("uninstall");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["system/compute/processes/x".to_string()],
            exclude: vec![],
        });
        let r = block_on(handler.handle_uninstall(&ctx)).unwrap();
        assert_eq!(
            pair(&r),
            (400, Some("invalid_path".into())),
            "a refused unbind was answered as uninstalled"
        );
        assert_eq!(inner.get(&path), Some(h), "it stays bound");
        assert_eq!(engine.dependency_index.len(), 1, "and it stays reactive");
    }

    /// ⛔ **Stored authority keeps its chain, and its end releases it**
    /// (companion DRAFT 8 item 20; go's
    /// `security.signature_keep_released_at_its_end_event`). An install that
    /// presents a delegated link retains it, so a `keep` of the granter's
    /// signature over it answers `200`; after §3.4 uninstall the link is held
    /// by nothing and the same `keep` answers `404 target_not_held`.
    /// ⛔ **R-23a-2 (b): install stores the installation grant AS PRESENTED.** A
    /// grant authored at SHA-384, presented to a SHA-256-home peer the way the
    /// wire does (`capability_hash` naming the `included` entity, and the decoded
    /// token as `caller_capability`). The subgraph names the grant by ITS hash and
    /// the store holds those bytes. Before: `caller_capability.to_entity()` re-hashed
    /// it at the home, the subgraph named a hash that is not the grant's, and the
    /// chain was not found (go C1's `v38`/`v310`/`v314`). Control: a home grant.
    #[test]
    fn install_stores_the_installation_grant_as_presented() {
        for format in [
            entity_hash::HASH_ALGORITHM_SHA384,
            entity_hash::HASH_ALGORITHM_SHA256,
        ] {
            let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
            let expr = Entity::new(
                "compute/lookup/tree",
                entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "path" => entity_ecf::text("app/src/doc")
                }),
            )
            .unwrap();
            let expr_h = cs.put(expr).unwrap();
            li.set(&format!("/{}/app/work/installed", TEST_PID), expr_h);
            let pipeline = entity_store::Unhooked::over(li.clone());
            let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string())
                .with_engine(engine_over(&cs, pipeline.clone()));
            let granter_kp = entity_crypto::Keypair::from_seed([0x23; 32]);
            let granter = granter_kp.peer_entity().unwrap();
            let entry = |handlers: Vec<String>, ops: Vec<String>| entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(handlers),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(ops),
                peers: None,
                constraints: None,
                allowances: None,
            };
            let installer = entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![
                    entry(vec!["system/compute".into()], vec!["install".into()]),
                    entry(vec!["system/tree".into()], vec!["get".into(), "put".into()]),
                ],
                granter: entity_capability::Granter::Single(granter.content_hash),
                grantee: Hash::compute("test", b"grantee"),
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let link = installer.to_entity_with_format(format).unwrap();
            let sig = entity_types::SignatureData {
                target: link.content_hash,
                signer: granter.content_hash,
                signature: granter_kp.sign(&link.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            let mut ctx = make_handler_context("install");
            ctx.resource_target = Some(entity_capability::ResourceTarget {
                targets: vec!["app/work/installed".to_string()],
                exclude: vec![],
            });
            ctx.caller_capability = Some(installer.clone());
            ctx.capability_hash = Some(link.content_hash);
            for e in [&link, &granter, &sig] {
                ctx.included.insert(e.content_hash, e.clone());
            }
            ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
                Some(vec![entry(
                    vec!["system/tree".into()],
                    vec!["get".into(), "put".into()],
                )]),
                &wildcard_grant(),
            ));
            assert_eq!(block_on(handler.handle_install(&ctx)).unwrap().status, 200);
            assert!(
                cs.has(&link.content_hash),
                "format {format}: the grant is stored under its own hash"
            );
            let subgraph = li
                .list(&format!("/{}/system/compute/processes/", TEST_PID))
                .into_iter()
                .next()
                .expect("the subgraph is bound");
            let body = block_on(cs.load(&subgraph.hash)).unwrap().unwrap();
            let named = link.content_hash.to_bytes();
            assert!(
                body.data
                    .windows(named.len())
                    .any(|w| w == named.as_slice()),
                "format {format}: the subgraph's installation_grant is the presented grant's hash"
            );
        }
    }

    #[test]
    fn install_retains_its_chain_and_uninstall_releases_it() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let retentions = Arc::new(entity_store::Retentions::new());
        let expr = Entity::new(
            "compute/lookup/tree",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "path" => entity_ecf::text("app/src/doc")
            }),
        )
        .unwrap();
        let expr_h = cs.put(expr).unwrap();
        li.set(&format!("/{}/app/work/installed", TEST_PID), expr_h);
        let pipeline = entity_store::Unhooked::over(li.clone());
        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string())
            .with_engine(engine_over(&cs, pipeline.clone()))
            .with_retentions(retentions.clone());

        let granter_kp = entity_crypto::Keypair::from_seed([0x21; 32]);
        let granter = granter_kp.peer_entity().unwrap();
        let entry = |handlers: Vec<String>, ops: Vec<String>, resources: Vec<String>| {
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(handlers),
                resources: entity_capability::PathScope::new(resources),
                operations: entity_capability::IdScope::new(ops),
                peers: None,
                constraints: None,
                allowances: None,
            }
        };
        let installer = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![
                entry(
                    vec!["system/compute".into()],
                    vec!["install".into(), "uninstall".into()],
                    vec!["/*/*".into()],
                ),
                entry(
                    vec!["system/tree".into()],
                    vec!["get".into(), "put".into()],
                    vec!["/*/*".into()],
                ),
            ],
            granter: entity_capability::Granter::Single(granter.content_hash),
            grantee: Hash::compute("test", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let link = installer.to_entity().unwrap();
        let sig = entity_types::SignatureData {
            target: link.content_hash,
            signer: granter.content_hash,
            signature: granter_kp.sign(&link.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();

        let mut ctx = make_handler_context("install");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["app/work/installed".to_string()],
            exclude: vec![],
        });
        ctx.caller_capability = Some(installer.clone());
        for e in [&link, &granter, &sig] {
            ctx.included.insert(e.content_hash, e.clone());
        }
        ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
            Some(vec![entry(
                vec!["system/tree".into()],
                vec!["get".into(), "put".into()],
                vec!["/*/*".into()],
            )]),
            &wildcard_grant(),
        ));
        assert_eq!(block_on(handler.handle_install(&ctx)).unwrap().status, 200);

        let keep = || {
            block_on(entity_handler::keep_with_identity_async(
                &sig,
                &granter,
                cs.as_ref(),
                pipeline.as_ref(),
                &retentions,
            ))
        };
        assert!(keep().is_ok(), "the installed authority's link is held");

        let subgraph = li
            .list(&format!("/{}/system/compute/processes/", TEST_PID))
            .into_iter()
            .next()
            .expect("the subgraph is bound")
            .path;
        // ⛔ arch `-27-a` §3.2: a program that seals no data hash writes no
        // `authorized_data_hashes` at all, never `[]`. Mutation run: the
        // `is_empty` guard at install removed → RED.
        let metadata = block_on(cs.load(&li.get(&subgraph).expect("bound")))
            .unwrap()
            .expect("held");
        let data: ciborium::Value = ciborium::from_reader(metadata.data.as_slice()).unwrap();
        assert!(
            data.get("authorized_data_hashes").is_none(),
            "an empty sealed set is absent, not written empty"
        );
        let mut un = make_handler_context("uninstall");
        un.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec![subgraph],
            exclude: vec![],
        });
        assert_eq!(block_on(handler.handle_uninstall(&un)).unwrap().status, 200);
        assert_eq!(
            keep().unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "after uninstall the link is held by nothing"
        );
    }

    /// One peer's worth of the retention model for the rows below: a
    /// NOTIFYING tree with the commit observer the peer registers
    /// ([`entity_store::RetentionEndHook`]), so a write this handler did not
    /// make — a plain `tree:put` — reaches the retention the way it does on
    /// the wire.
    struct ReleaseFixture {
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn LocationIndex>,
        pipeline: Arc<dyn entity_store::WritePipeline>,
        retentions: Arc<entity_store::Retentions>,
        handler: ComputeHandler,
        granter_kp: entity_crypto::Keypair,
        granter: Entity,
    }

    impl ReleaseFixture {
        fn new() -> Self {
            let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
                Arc::new(MemoryLocationIndex::new()),
                Arc::new(|_| {}),
            ));
            let retentions = Arc::new(entity_store::Retentions::new());
            notifying.register_hook(Arc::new(entity_store::RetentionEndHook::new(
                retentions.clone(),
                cs.clone(),
                TEST_PID,
            )));
            let pipeline: Arc<dyn entity_store::WritePipeline> = notifying.clone();
            let li: Arc<dyn LocationIndex> = notifying;
            let expr = Entity::new(
                "compute/lookup/tree",
                entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "path" => entity_ecf::text("app/src/doc")
                }),
            )
            .unwrap();
            let expr_h = cs.put(expr).unwrap();
            li.set(&format!("/{}/app/work/installed", TEST_PID), expr_h);
            let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string())
                .with_engine(engine_over(&cs, pipeline.clone()))
                .with_retentions(retentions.clone());
            let granter_kp = entity_crypto::Keypair::from_seed([0x23; 32]);
            let granter = granter_kp.peer_entity().unwrap();
            Self {
                cs,
                li,
                pipeline,
                retentions,
                handler,
                granter_kp,
                granter,
            }
        }

        /// A link by the fixture's granter, with `parent`, distinguished by
        /// `tag` — and its granter signature.
        fn link(
            &self,
            parent: Option<Hash>,
            tag: u64,
        ) -> (entity_capability::CapabilityToken, Entity, Entity) {
            let entry = |handlers: Vec<String>, ops: Vec<String>| entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(handlers),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(ops),
                peers: None,
                constraints: None,
                allowances: None,
            };
            let token = entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![
                    entry(
                        vec!["system/compute".into()],
                        vec!["install".into(), "uninstall".into()],
                    ),
                    entry(vec!["system/tree".into()], vec!["get".into(), "put".into()]),
                ],
                granter: entity_capability::Granter::Single(self.granter.content_hash),
                grantee: Hash::compute("test", b"grantee"),
                parent,
                created_at: tag,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let link = token.to_entity().unwrap();
            let sig = entity_types::SignatureData {
                target: link.content_hash,
                signer: self.granter.content_hash,
                signature: self.granter_kp.sign(&link.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            (token, link, sig)
        }

        /// `compute:install` of the fixture's expression under `leaf`, with
        /// `carried` in `included`; the bound subgraph path.
        fn install(
            &self,
            leaf: &entity_capability::CapabilityToken,
            carried: &[&Entity],
        ) -> String {
            let mut ctx = make_handler_context("install");
            ctx.resource_target = Some(entity_capability::ResourceTarget {
                targets: vec!["app/work/installed".to_string()],
                exclude: vec![],
            });
            ctx.caller_capability = Some(leaf.clone());
            for e in carried.iter().copied().chain([&self.granter]) {
                ctx.included.insert(e.content_hash, e.clone());
            }
            ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(
                None,
                &wildcard_grant(),
            ));
            let r = block_on(self.handler.handle_install(&ctx)).unwrap();
            assert_eq!(r.status, 200, "the install answers 200");
            let d = decode_data(&r.result).unwrap();
            format!("/{}/{}", TEST_PID, data_str(&d, "subgraph_path").unwrap())
        }

        /// `system/signature:keep` of `sig`, as the peer's handler runs it.
        fn keep(&self, sig: &Entity) -> Result<entity_handler::Kept, entity_handler::KeepRefusal> {
            block_on(entity_handler::keep_with_identity_async(
                sig,
                &self.granter,
                self.cs.as_ref(),
                self.pipeline.as_ref(),
                &self.retentions,
            ))
        }
    }

    /// ⛔ **The binding, not the operation, ends the retention** (companion
    /// DRAFT 9 item 6; go's
    /// `security.signature_keep_released_when_its_binding_is_removed`). The
    /// installation's binding removed by a plain write — no uninstall — and
    /// `keep` of its link's signature answers `404 target_not_held`.
    #[test]
    fn a_plain_removal_of_the_installation_releases_its_chain() {
        let f = ReleaseFixture::new();
        let (l, l_ent, l_sig) = f.link(None, 1);
        let path = f.install(&l, &[&l_ent, &l_sig]);
        assert!(f.keep(&l_sig).is_ok(), "while installed the link is held");
        assert!(
            f.li.remove(&path).is_some(),
            "a plain removal of the binding"
        );
        assert_eq!(
            f.keep(&l_sig).unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "the retention outlived the binding of the authority it serves"
        );
    }

    /// ⛔ **A replacement ends the replaced authority's retention — decided
    /// per target, AFTER the replacing write** (companion DRAFT 9 item 6; go's
    /// `security.signature_keep_released_when_its_authority_is_replaced`). A
    /// re-install at the same path under a link delegated from L keeps L; one
    /// under a link unrelated to L releases it.
    #[test]
    fn a_replacement_releases_what_the_new_chain_does_not_hold() {
        let f = ReleaseFixture::new();
        let (l, l_ent, l_sig) = f.link(None, 1);
        let first = f.install(&l, &[&l_ent, &l_sig]);
        assert!(f.keep(&l_sig).is_ok());

        let (child, child_ent, child_sig) = f.link(Some(l_ent.content_hash), 2);
        let again = f.install(&child, &[&child_ent, &child_sig, &l_ent, &l_sig]);
        assert_eq!(again, first, "the re-install binds the same path");
        assert!(
            f.keep(&l_sig).is_ok(),
            "a link the replacing authority also retains stays held"
        );

        let (other, other_ent, other_sig) = f.link(None, 3);
        let third = f.install(&other, &[&other_ent, &other_sig]);
        assert_eq!(third, first);
        assert_eq!(
            f.keep(&l_sig).unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "the replaced installation's retention outlived its binding"
        );
        assert_eq!(
            f.keep(&child_sig).unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "and so did the middle installation's own leaf"
        );
        assert!(
            f.keep(&other_sig).is_ok(),
            "the installation now bound holds its own"
        );
    }

    /// ⛔ **A rebinding that changes only state releases nothing** (companion
    /// DRAFT 10 item 6; go's `signature_keep_held_when_its_authority_is_rebound`):
    /// the installation rebound frozen by a plain write, grant and expression
    /// unchanged, still holds its chain. The control for the two rows above —
    /// a peer that keyed the retention on the bound entity's hash passes those
    /// and fails this.
    #[test]
    fn a_frozen_rebinding_of_the_installation_still_holds_its_chain() {
        let f = ReleaseFixture::new();
        let (l, l_ent, l_sig) = f.link(None, 1);
        let path = f.install(&l, &[&l_ent, &l_sig]);
        let bound = block_on(f.cs.load(&f.li.get(&path).unwrap()))
            .unwrap()
            .unwrap();
        let Some(Value::Map(mut fields)) = decode_data(&bound) else {
            panic!("the subgraph decodes")
        };
        for (k, v) in fields.iter_mut() {
            if k.as_text() == Some("status") {
                *v = entity_ecf::text("frozen");
            }
        }
        let frozen = Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&Value::Map(fields))).unwrap();
        assert_ne!(frozen.content_hash, bound.content_hash);
        let h = f.cs.put(frozen).unwrap();
        f.li.set(&path, h);
        assert!(
            f.keep(&l_sig).is_ok(),
            "a rebinding that keeps its chain released it"
        );
    }

    #[test]
    fn install_refuses_an_uncovered_caller_with_capability_denied() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        // A trivial expression to install, and a path for it.
        let expr = Entity::new(
            "compute/lookup/tree",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "path" => entity_ecf::text("restricted/path")
            }),
        )
        .unwrap();
        let expr_h = cs.put(expr).unwrap();
        let root = format!("/{}/app/work/installed", TEST_PID);
        li.set(&root, expr_h);

        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let resource = entity_capability::ResourceTarget {
            targets: vec!["app/work/installed".to_string()],
            exclude: vec![],
        };

        // Row 1 — a caller capability that is PRESENT and does not cover the
        // expression's impure reads. This is 3.34's own subject.
        let uncovering = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/compute".into()]),
                resources: entity_capability::PathScope::new(vec!["app/work/installed".into()]),
                operations: entity_capability::IdScope::new(vec!["install".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(Hash::compute("test", b"g")),
            grantee: Hash::compute("test", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let mut ctx = make_handler_context("install");
        ctx.resource_target = Some(resource.clone());
        ctx.caller_capability = Some(uncovering);
        let result = block_on(handler.handle_install(&ctx)).expect("handle_install returns");
        assert_eq!(
            result.status, 403,
            "an uncovered caller at install is refused"
        );
        let data: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode error");
        assert_eq!(
            data_str(&data, "code").as_deref(),
            Some("capability_denied"),
            "COMPUTE 3.34: the CALLER's code. `permission_denied` is now the \
             handler's-own-grant code (§6.8, §6.6 item 2) and emitting it here \
             blames the operator's installation for the caller's scope"
        );

        // Row 2 — NO caller capability at all. Not 3.34's subject (it rules on an
        // uncovered caller), so this is our reading: a caller presenting nothing
        // is covered by nothing, it is refused CLOSED, and it carries the caller's
        // code for the same reason row 1 does.
        let mut ctx = make_handler_context("install");
        ctx.resource_target = Some(resource);
        ctx.caller_capability = None;
        ctx.capability_hash = None;
        let result = block_on(handler.handle_install(&ctx)).expect("handle_install returns");
        assert_eq!(
            result.status, 403,
            "fail CLOSED on an absent capability — arch confirmed this half is \
             ours to keep (`ROUTING-2026-10-01-b` §1 item 6: 'Your install fails \
             closed on an absent cap — keep that')"
        );
        let data: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode error");
        assert_eq!(
            data_str(&data, "code").as_deref(),
            Some("capability_denied"),
            "and the code is the caller's. 0.8.3.17 has since made the general \
             rule explicit — `check_path_permission` on a null or undecodable \
             authority is DENY — which is this arm with the same reasoning"
        );
    }

    #[test]
    fn test_v319c_3_2_impure_op_permission_denied_during_eval_returns_200() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());

        // A target entity at a path the capability will NOT cover.
        let target = Entity::new(
            "app/data",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "x" => entity_ecf::integer(1) }),
        )
        .unwrap();
        let target_h = cs.put(target).unwrap();
        li.set(&format!("/{}/restricted/path", TEST_PID), target_h);

        // compute/lookup/tree("restricted/path")
        let lookup_data = entity_ecf::cbor_map! {
            "path" => entity_ecf::text("restricted/path")
        };
        let lookup = Entity::new("compute/lookup/tree", entity_ecf::to_ecf(&lookup_data)).unwrap();
        let lookup_h = cs.put(lookup).unwrap();

        let expr_path = format!("/{}/app/work/restricted-eval", TEST_PID);
        li.set(&expr_path, lookup_h);

        // Narrow capability: covers compute/eval on the expression but NOT
        // tree:get on "restricted/path" — eval-time check fails.
        let narrow_cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/compute".into()]),
                resources: entity_capability::PathScope::new(vec![
                    "app/work/restricted-eval".into()
                ]),
                operations: entity_capability::IdScope::new(vec!["eval".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(Hash::compute("test", b"narrow")),
            grantee: Hash::compute("test", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };

        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let mut ctx = make_handler_context("eval");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["app/work/restricted-eval".to_string()],
            exclude: vec![],
        });
        ctx.caller_capability = Some(narrow_cap);

        let result = block_on(handler.handle_eval(&ctx)).expect("handle_eval ok");
        assert_eq!(
            result.status, 200,
            "impure-op permission_denied during eval MUST surface at 200 \
             (v3.19c §3.2 — eval-time denial is an error value, not 4xx)"
        );
        assert_eq!(result.result.entity_type, TYPE_ERROR);
        let data: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).expect("decode error");
        assert_eq!(
            data_str(&data, "code").as_deref(),
            Some("permission_denied"),
            "the surfaced error must be compute/error{{code:\"permission_denied\"}}"
        );
    }

    /// PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §2 regression. When
    /// compute dispatches a handler internally and the handler returns a
    /// HandlerResult with `included` entities (the `system/envelope` shape),
    /// those entities MUST be threaded through so subsequent navigation can
    /// resolve them. Pre-fix Rust dropped them at the dispatch bridge,
    /// matching the Python lossy-internal-dispatch finding.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[cfg(not(target_arch = "wasm32"))]
    async fn test_dispatch_preserves_handler_result_included() {
        use entity_handler::HandlerResult;
        use std::sync::Arc;

        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());

        // Two entities that a hypothetical subtree-returning handler bundles
        // in `included` (e.g., trie nodes from `tree:snapshot`). They are
        // NOT pre-loaded into the local content store — they only flow
        // through dispatch.
        let inner_a = Entity::new("test/leaf", entity_ecf::to_ecf(&entity_ecf::text("a"))).unwrap();
        let inner_b = Entity::new("test/leaf", entity_ecf::to_ecf(&entity_ecf::text("b"))).unwrap();
        let hash_a = inner_a.content_hash;
        let hash_b = inner_b.content_hash;

        // Sanity: the entities are NOT in the store yet — without the fix,
        // navigation pointing at hash_a/hash_b after dispatch would fail.
        assert!(cs.load(&hash_a).await.unwrap().is_none());
        assert!(cs.load(&hash_b).await.unwrap().is_none());

        // Mock exec_fn that returns a HandlerResult bundling both entities
        // in `included` (no envelope wrapping needed for this test — the
        // observable property is "did dispatch absorb the bundle"). The
        // closure rebuilds the result each invocation because HandlerResult
        // isn't Clone — we capture the inputs that ARE cloneable.
        let inner_a_cap = inner_a.clone();
        let inner_b_cap = inner_b.clone();
        let exec_fn: entity_handler::ExecuteFn = Arc::new(move |_path, _op, _params, _opts| {
            let inner_a = inner_a_cap.clone();
            let inner_b = inner_b_cap.clone();
            Box::pin(async move {
                let mut included = std::collections::HashMap::new();
                included.insert(inner_a.content_hash, inner_a);
                included.insert(inner_b.content_hash, inner_b);
                let root_result = Entity::new(
                    "test/root",
                    entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                        "tag" => entity_ecf::text("ok")
                    }),
                )
                .unwrap();
                Ok(HandlerResult {
                    status: entity_handler::STATUS_OK,
                    result: root_result,
                    included,
                })
            })
        });

        // Minimal HandlerContext that carries the exec_fn — the only
        // ingredient build_dispatch_execute needs.
        let exec_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "operation" => entity_ecf::text("test"),
            "uri" => entity_ecf::text("test")
        });
        let execute = Entity::new("system/protocol/execute", exec_data).unwrap();
        let params = Entity::new("primitive/map", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap();
        let ctx = HandlerContext {
            handler_grant: None,
            // ⚠ **Armed, because a dispatch with NOTHING to present is a shape
            // the wire cannot produce.** `build_dispatch_execute` now refuses
            // rather than dispatching when it has no capability — that is what
            // bounds this handler's whole-local-space grant (§5.2 E1; arch
            // 2026-10-13 §2) — so a fixture left at `None` tested the refusal,
            // not the absorption this row is about.
            caller_capability: Some(wildcard_grant()),
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute,
            params,
            pattern: String::new(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: "test".into(),
            operation: "test".into(),
            execute_fn: Some(exec_fn),
            included: HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };

        let memo = DispatchMemo::default();
        let dispatch =
            build_dispatch_execute(&ctx, TEST_PID, Arc::clone(&cs), &memo).expect("dispatch built");
        let dummy_params =
            Entity::new("test/params", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap();
        let _ = dispatch("test/path", "test", None, dummy_params, None);

        // The bundled entities MUST now be resolvable through the local
        // content store — this is what makes compute's downstream
        // navigation (e.g., walking a returned root's children) work.
        assert!(
            cs.load(&hash_a).await.unwrap().is_some(),
            "PROPOSAL §2: included entity (hash_a) MUST be absorbed by dispatch"
        );
        assert!(
            cs.load(&hash_b).await.unwrap().is_some(),
            "PROPOSAL §2: included entity (hash_b) MUST be absorbed by dispatch"
        );
    }

    /// ⛔ **The invariant that makes this handler's whole-local-space
    /// `internal_scope` authorize nothing by itself** (§5.2 E1; arch
    /// 2026-10-13 §2, ruling go `-10-12-a` §4.1).
    ///
    /// The ruling permits the breadth *because* every dispatch also presents a
    /// capability. That is a premise about the code, so it is checked here: with
    /// neither a `cap_override` nor a `ctx.caller_capability`,
    /// `build_dispatch_execute` MUST refuse rather than dispatch. If it
    /// dispatched, the target handler would see no §6.8 row-1 principal and fall
    /// to row 2 — which at `system/tree` is `/*/*` by construction — and the
    /// breadth would be spent as authority.
    ///
    /// **The control is the `cap_override` arm below**: one argument is the
    /// difference between refused and dispatched, so this cannot pass as a
    /// gate-shaped no-op that refuses everything.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[cfg(not(target_arch = "wasm32"))]
    async fn compute_presents_a_capability_on_every_dispatch() {
        use entity_handler::HandlerResult;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let dispatched = Arc::new(AtomicUsize::new(0));

        let counter = Arc::clone(&dispatched);
        let exec_fn: entity_handler::ExecuteFn = Arc::new(move |_p, _o, _params, _opts| {
            let counter = Arc::clone(&counter);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(HandlerResult {
                    status: entity_handler::STATUS_OK,
                    result: Entity::new("test/ok", entity_ecf::to_ecf(&Value::Map(vec![])))
                        .unwrap(),
                    included: HashMap::new(),
                })
            })
        });

        let exec_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "operation" => entity_ecf::text("test"),
            "uri" => entity_ecf::text("test")
        });
        let ctx = HandlerContext {
            handler_grant: None,
            // The whole point: nothing to present.
            caller_capability: None,
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: Entity::new("system/protocol/execute", exec_data).unwrap(),
            params: Entity::new("primitive/map", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap(),
            pattern: String::new(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: "test".into(),
            operation: "test".into(),
            execute_fn: Some(exec_fn),
            included: HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };

        let memo = DispatchMemo::default();
        let dispatch =
            build_dispatch_execute(&ctx, TEST_PID, Arc::clone(&cs), &memo).expect("dispatch built");
        let params = Entity::new("test/params", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap();

        let refused = dispatch("test/path", "test", None, params.clone(), None);
        assert_eq!(
            dispatched.load(Ordering::SeqCst),
            0,
            "a dispatch with no capability to present MUST NOT reach the \
             dispatcher — compute's own grant is the whole local space and \
             authorizes nothing by itself (§5.2 E1)"
        );
        let rendered = format!("{:?}", refused);
        assert!(
            rendered.contains("no capability to present"),
            "the refusal MUST name its cause, got {rendered}"
        );

        // The control: the same call with a capability to present DOES dispatch.
        // One argument is the whole difference.
        let cap = wildcard_grant().to_entity().expect("capability encodes");
        let _ = dispatch("test/path", "test", None, params, Some(cap));
        assert_eq!(
            dispatched.load(Ordering::SeqCst),
            1,
            "the control arm: a dispatch that HAS a capability must reach the \
             dispatcher, else the assertion above passes for the wrong reason"
        );
    }

    // -- Step 5 (d1): the evaluation runs under `read_ahead` --------------------

    fn put_expr(cs: &dyn ContentStore, ty: &str, data: Value) -> Hash {
        cs.put(Entity::new(ty, entity_ecf::to_ecf(&data)).unwrap())
            .unwrap()
    }

    /// `let r = apply(app/target, go, {}) in r`, bound at `at`, with
    /// `app/target`'s handler and interface in the tree (input type
    /// `app/go-params`). Answers every hash the evaluation reads from the
    /// store, so a row can make them cold or unreadable: the apply, the
    /// handler, the interface and the let's body, in that order.
    fn dispatching_expression(
        cs: &dyn ContentStore,
        li: &dyn LocationIndex,
        at: &str,
    ) -> Vec<Hash> {
        let iface = put_expr(
            cs,
            "system/handler/interface",
            entity_ecf::cbor_map! {
                "operations" => entity_ecf::cbor_map! {
                    "go" => entity_ecf::cbor_map! {
                        "input_type" => entity_ecf::text("app/go-params")
                    }
                }
            },
        );
        li.set(&format!("/{TEST_PID}/app/target/interface"), iface);
        let handler = put_expr(
            cs,
            "system/handler",
            entity_ecf::cbor_map! { "interface" => entity_ecf::text("app/target/interface") },
        );
        li.set(&format!("/{TEST_PID}/app/target"), handler);
        let apply = put_expr(
            cs,
            TYPE_APPLY,
            entity_ecf::cbor_map! {
                "args" => Value::Map(vec![]),
                "operation" => entity_ecf::text("go"),
                "path" => entity_ecf::text("app/target")
            },
        );
        let body = put_expr(
            cs,
            TYPE_LOOKUP_SCOPE,
            entity_ecf::cbor_map! { "name" => entity_ecf::text("r") },
        );
        let root = put_expr(
            cs,
            TYPE_LET,
            entity_ecf::cbor_map! {
                "bindings" => Value::Array(vec![entity_ecf::cbor_map! {
                    "name" => entity_ecf::text("r"),
                    "value" => Value::Bytes(apply.to_bytes().to_vec())
                }]),
                "body" => Value::Bytes(body.to_bytes().to_vec())
            },
        );
        li.set(&format!("/{TEST_PID}/{at}"), root);
        bind_program(li, &[apply, body]);
        vec![apply, handler, iface, body]
    }

    /// An `execute_fn` that counts what it is sent and answers a typed entity:
    /// the count and the type of every params entity it received.
    fn counting_dispatch() -> (
        entity_handler::ExecuteFn,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&sent);
        let exec_fn: entity_handler::ExecuteFn = Arc::new(move |_path, _op, params, _opts| {
            seen.lock().unwrap().push(params.entity_type.clone());
            Box::pin(async move {
                Ok(HandlerResult {
                    status: entity_handler::STATUS_OK,
                    result: Entity::new(
                        "app/answer",
                        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                            "n" => entity_ecf::integer(41)
                        }),
                    )
                    .unwrap(),
                    included: HashMap::new(),
                })
            })
        });
        (exec_fn, sent)
    }

    fn eval_ctx_for(at: &str, exec_fn: Option<entity_handler::ExecuteFn>) -> HandlerContext {
        let mut ctx = make_handler_context("eval");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec![at.to_string()],
            exclude: vec![],
        });
        ctx.execute_fn = exec_fn;
        ctx
    }

    fn status_and_code(result: &HandlerResult) -> (u32, Option<String>) {
        (
            result.status,
            entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c),
        )
    }

    /// ⛔ Step 5 (d1): **`eval` reads every body through what it loaded, and a
    /// dispatch is sent once, with the params the whole evaluation computes.**
    /// The evaluation runs again until it reads nothing new, so a dispatch is
    /// replayed from the memo in a later pass and none is sent by a pass that
    /// has already missed a body (here, before the handler's interface was
    /// loaded its params would be `primitive/map`).
    #[test]
    fn eval_sends_each_dispatch_once_across_the_read_ahead() {
        let cs = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        for h in dispatching_expression(cs.as_ref(), li.as_ref(), "app/work/expr") {
            cs.make_cold(h);
        }
        cs.set_loads_wait_once(true);
        let handler = ComputeHandler::new(cs.clone(), li, TEST_PID.to_string());
        let (exec_fn, sent) = counting_dispatch();
        let ctx = eval_ctx_for("app/work/expr", Some(exec_fn));
        let result = block_on(handler.handle_eval(&ctx)).expect("handle_eval ok");
        assert_eq!(result.status, 200, "{:?}", result.result);
        assert_ne!(result.result.entity_type, TYPE_ERROR, "{:?}", result.result);
        assert!(cs.waited() > 0, "control: the bodies were read off memory");
        assert_eq!(
            *sent.lock().unwrap(),
            vec!["app/go-params".to_string()],
            "the dispatch was not sent exactly once, with the declared params"
        );
    }

    /// ⛔ Step 5 (d1): entity-native dispatch, the same rule.
    #[test]
    fn entity_native_dispatch_sends_each_dispatch_once_across_the_read_ahead() {
        let cs = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        for h in dispatching_expression(cs.as_ref(), li.as_ref(), "app/echo/expr") {
            cs.make_cold(h);
        }
        cs.set_loads_wait_once(true);
        let (exec_fn, sent) = counting_dispatch();
        let mut ctx = make_handler_context("run");
        ctx.execute_fn = Some(exec_fn);
        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &wildcard_grant(),
            cs.clone(),
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");
        assert_eq!(
            result.result.entity_type, "app/answer",
            "{:?}",
            result.result
        );
        assert!(cs.waited() > 0, "control: the bodies were read off memory");
        assert_eq!(
            *sent.lock().unwrap(),
            vec!["app/go-params".to_string()],
            "the dispatch was not sent exactly once, with the declared params"
        );
    }

    /// ⛔ Step 5 (d1), K-41: **a body `eval` reads, held and unreadable, is
    /// `500 storage_error`** — the synchronous read answered it absent, and
    /// the evaluation answered `200` with a `not_found` error value.
    #[test]
    fn eval_answers_storage_error_for_a_body_it_cannot_read() {
        let cs = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let read = dispatching_expression(cs.as_ref(), li.as_ref(), "app/work/expr");
        cs.make_unreadable(read[3]);
        let handler = ComputeHandler::new(cs.clone(), li, TEST_PID.to_string());
        let (exec_fn, _) = counting_dispatch();
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", Some(exec_fn))))
            .expect("handle_eval ok");
        assert_eq!(
            status_and_code(&result),
            (500, Some("storage_error".to_string())),
            "an unreadable body was evaluated as absent"
        );
    }

    /// ⛔ Step 5 (d1), K-41: entity-native dispatch, the same rule.
    #[test]
    fn entity_native_dispatch_answers_storage_error_for_a_body_it_cannot_read() {
        let cs = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let read = dispatching_expression(cs.as_ref(), li.as_ref(), "app/echo/expr");
        cs.make_unreadable(read[3]);
        let (exec_fn, _) = counting_dispatch();
        let mut ctx = make_handler_context("run");
        ctx.execute_fn = Some(exec_fn);
        let result = block_on(dispatch_entity_native_async(
            "app/echo/expr",
            &wildcard_grant(),
            cs.clone(),
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok");
        assert_eq!(
            status_and_code(&result),
            (500, Some("storage_error".to_string())),
            "an unreadable body was evaluated as absent"
        );
    }

    /// A memory store that counts its awaited `load`s apart from the reads it
    /// answers at once (`load_now`): every body answers at once.
    #[derive(Default)]
    struct CountingStore {
        inner: MemoryContentStore,
        loads: std::sync::atomic::AtomicUsize,
        now: std::sync::atomic::AtomicUsize,
    }

    impl ContentStore for CountingStore {
        fn put(&self, entity: Entity) -> Result<Hash, entity_store::StoreError> {
            self.inner.put(entity)
        }
        fn has(&self, hash: &Hash) -> bool {
            self.inner.has(hash)
        }
        fn header(&self, hash: &Hash) -> Option<entity_store::Header> {
            self.inner.header(hash)
        }
        fn load<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
            self.loads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.load(hash)
        }
        fn load_now(&self, hash: &Hash) -> Option<entity_store::LoadResult> {
            self.now.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(Ok(self.inner.get_now(hash)))
        }
        fn remove(&self, hash: &Hash) -> bool {
            self.inner.remove(hash)
        }
        fn len(&self) -> usize {
            self.inner.len()
        }
    }

    /// ⛔ K-66: **an evaluation over a store that answers at once is one pass,
    /// each body read once.** `1 + 1 + … + 1`, forty deep, each sum's left a
    /// body the last one names: under a pass per dependency level it was
    /// forty-one evaluations and every body an awaited `load`. A count, not a
    /// time: the one awaited read is the handler's of the expression itself.
    #[test]
    fn eval_over_a_store_that_never_waits_reads_each_body_once_in_one_pass() {
        let cs = Arc::new(CountingStore::default());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let one = put_expr(
            cs.as_ref(),
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(1) },
        );
        let mut at = one;
        let mut program = vec![one];
        for _ in 0..40 {
            program.push(at);
            at = put_expr(
                cs.as_ref(),
                TYPE_ARITHMETIC,
                entity_ecf::cbor_map! {
                    "left" => Value::Bytes(at.to_bytes().to_vec()),
                    "op" => entity_ecf::text("add"),
                    "right" => Value::Bytes(one.to_bytes().to_vec())
                },
            );
        }
        li.set(&format!("/{TEST_PID}/app/work/expr"), at);
        bind_program(li.as_ref(), &program);
        let handler = ComputeHandler::new(cs.clone(), li, TEST_PID.to_string());
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", None)))
            .expect("handle_eval ok");
        assert_eq!(result.status, 200, "{:?}", result.result);
        assert_ne!(result.result.entity_type, TYPE_ERROR, "{:?}", result.result);
        let order = std::sync::atomic::Ordering::Relaxed;
        assert_eq!(
            cs.loads.load(order),
            1,
            "a body the store answered at once was read by an awaited load: a pass per level"
        );
        // The root is the handler's read: the other 39 sums and the literal.
        assert_eq!(cs.now.load(order), 40, "a body was read more than once");
    }

    /// ⛔ Step 5 (d1): **`store` binds once, the value the whole evaluation
    /// computes.** A pass that has missed a body evaluated `store`'s value as
    /// an error (written code-only, §3.5 SA-9) and bound it, then the next
    /// pass bound the real one: a binding nobody computed, seen by every
    /// consumer of the path in between.
    #[test]
    fn eval_store_binds_once_across_the_read_ahead() {
        let cs = Arc::new(MemoryContentStore::new());
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let li: Arc<dyn LocationIndex> = probe.clone();
        let lit = |n: i64| {
            put_expr(
                cs.as_ref(),
                TYPE_LITERAL,
                entity_ecf::cbor_map! { "value" => entity_ecf::integer(n) },
            )
        };
        let (one, two) = (lit(1), lit(2));
        let sum = put_expr(
            cs.as_ref(),
            TYPE_ARITHMETIC,
            entity_ecf::cbor_map! {
                "left" => Value::Bytes(one.to_bytes().to_vec()),
                "op" => entity_ecf::text("add"),
                "right" => Value::Bytes(two.to_bytes().to_vec())
            },
        );
        let path = put_expr(
            cs.as_ref(),
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::text("app/out") },
        );
        let store = put_expr(
            cs.as_ref(),
            TYPE_APPLY,
            entity_ecf::cbor_map! {
                "args" => Value::Map(vec![
                    (Value::Text("path".into()), Value::Bytes(path.to_bytes().to_vec())),
                    (Value::Text("value".into()), Value::Bytes(sum.to_bytes().to_vec())),
                ]),
                "operation" => entity_ecf::text("eval"),
                "path" => entity_ecf::text(crate::builtins::BUILTIN_STORE)
            },
        );
        li.set(&format!("/{TEST_PID}/app/work/expr"), store);
        bind_program(li.as_ref(), &[one, two, sum, path]);
        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", None)))
            .expect("handle_eval ok");
        assert_eq!(result.status, 200, "{:?}", result.result);
        let out = format!("/{TEST_PID}/app/out");
        let writes: Vec<_> = probe
            .writes()
            .into_iter()
            .filter(|(p, _)| *p == out)
            .collect();
        assert_eq!(writes.len(), 1, "store bound more than once: {writes:?}");
        let bound = li.get(&out).expect("bound");
        let entity = block_on(cs.load(&bound)).unwrap().expect("held");
        assert_eq!(entity.entity_type, "primitive/any", "{entity:?}");
    }

    /// `apply(store, {path: <literal path>, value: value})`.
    fn store_expr(cs: &dyn ContentStore, path: &str, value: Hash) -> Hash {
        let path = put_expr(
            cs,
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::text(path) },
        );
        put_expr(
            cs,
            TYPE_APPLY,
            entity_ecf::cbor_map! {
                "args" => Value::Map(vec![
                    (Value::Text("path".into()), Value::Bytes(path.to_bytes().to_vec())),
                    (Value::Text("value".into()), Value::Bytes(value.to_bytes().to_vec())),
                ]),
                "operation" => entity_ecf::text("eval"),
                "path" => entity_ecf::text(crate::builtins::BUILTIN_STORE)
            },
        )
    }

    /// `let n₁ = v₁ … in body`.
    fn let_expr(cs: &dyn ContentStore, bindings: &[(&str, Hash)], body: Hash) -> Hash {
        let bindings = bindings
            .iter()
            .map(|(name, value)| {
                Value::Map(vec![
                    (Value::Text("name".into()), entity_ecf::text(*name)),
                    (
                        Value::Text("value".into()),
                        Value::Bytes(value.to_bytes().to_vec()),
                    ),
                ])
            })
            .collect();
        put_expr(
            cs,
            TYPE_LET,
            entity_ecf::cbor_map! {
                "bindings" => Value::Array(bindings),
                "body" => Value::Bytes(body.to_bytes().to_vec())
            },
        )
    }

    fn tree_lookup_expr(cs: &dyn ContentStore, path: &str) -> Hash {
        put_expr(
            cs,
            TYPE_LOOKUP_TREE,
            entity_ecf::cbor_map! { "path" => entity_ecf::text(path) },
        )
    }

    fn int_literal(cs: &dyn ContentStore, n: i64) -> Hash {
        put_expr(
            cs,
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(n) },
        )
    }

    /// ⛔ **A-67 Amendment 3 §15.4 (core `-L`): a held program node resolves
    /// only where the evaluation's authority may `get` it**, or when the
    /// request supplied it. A row about something else binds its program
    /// here, where every row's wildcard grant may read it, so it measures
    /// what it is about and not Tier 1. Bound on the index directly, as the
    /// fixtures' other bindings are.
    pub(super) fn bind_program(li: &dyn LocationIndex, nodes: &[Hash]) {
        for h in nodes {
            li.set(&format!("/{TEST_PID}/app/program/{}", h.to_hex()), *h);
        }
    }

    /// [`bind_program`] over every compute-typed entity `held` — a row whose
    /// program is built by helpers that return only its root.
    pub(super) fn bind_held_program(li: &dyn LocationIndex, held: Vec<(Hash, Entity)>) {
        let nodes: Vec<Hash> = held
            .into_iter()
            .filter(|(_, e)| is_compute_type(e))
            .map(|(h, _)| h)
            .collect();
        bind_program(li, &nodes);
    }

    /// ⛔ §3.5 *Sequencing side effects*: **a `store` completes before the next
    /// binding begins, so a later `compute/lookup/tree` of its path in the same
    /// evaluation reads what was stored.** The reading that defers the bind
    /// until the evaluation returns reads the path's old binding here.
    #[test]
    fn a_lookup_after_a_store_in_the_same_evaluation_reads_the_stored_value() {
        let cs = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let seven = int_literal(cs.as_ref(), 7);
        let store = store_expr(cs.as_ref(), "app/y", seven);
        let read = tree_lookup_expr(cs.as_ref(), "app/y");
        let expr = let_expr(cs.as_ref(), &[("_1", store)], read);
        li.set(&format!("/{TEST_PID}/app/work/expr"), expr);
        bind_held_program(li.as_ref(), cs.entries());
        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", None)))
            .expect("handle_eval ok");
        assert_eq!(result.status, 200, "{:?}", result.result);
        let bound = li.get(&format!("/{TEST_PID}/app/y")).expect("store bound");
        assert_eq!(
            result.result.content_hash, bound,
            "the lookup did not read what the store before it bound: {:?}",
            result.result
        );
    }

    /// ⛔ SA-10: **a bind the pipeline refuses is a `compute/error`, never
    /// `true`**, and nothing is bound. The synchronous write `store` used
    /// dropped the refusal and answered `true`. The refusal's code is carried,
    /// so the row asserts it.
    #[test]
    fn a_store_the_pipeline_refuses_is_an_error_value_not_true() {
        let mem = Arc::new(MemoryContentStore::new());
        let cs: Arc<dyn ContentStore> = mem.clone();
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(BindsWaitOnce(
            entity_store::Unhooked::new(inner.clone()),
            true,
        ));
        let one = int_literal(cs.as_ref(), 1);
        let store = store_expr(cs.as_ref(), "app/refused", one);
        inner.set(&format!("/{TEST_PID}/app/work/expr"), store);
        bind_held_program(inner.as_ref(), mem.entries());
        let handler = ComputeHandler::new(cs.clone(), inner.clone(), TEST_PID.to_string())
            .with_engine(engine_over(&cs, pipeline));
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", None)))
            .expect("handle_eval ok");
        assert_eq!(result.status, 200, "an eval-time refusal is a value (F10)");
        assert_eq!(
            result.result.entity_type, TYPE_ERROR,
            "a refused store answered success: {:?}",
            result.result
        );
        let data = decode_data(&result.result).unwrap();
        let message = data_str(&data, "message").unwrap_or_default();
        assert!(
            message.contains(entity_store::CODE_CASCADE_DEPTH_EXCEEDED),
            "not the pipeline's refusal: {message:?}"
        );
        assert!(inner.get(&format!("/{TEST_PID}/app/refused")).is_none());
    }

    /// ⛔ **A tree read answers every pass what it answered the first**
    /// (`tree_effects`). `let a = lookup(x); _ = store(x, "new"); c = <cold>
    /// in a`: the cold body ends the first pass after the store bound `x`.
    /// Read live, the second pass's `a` read the store's own write — a read
    /// AHEAD of the store answering what came after it — and the evaluation
    /// answered `"new"`.
    #[test]
    fn a_read_ahead_of_a_store_answers_the_same_on_every_pass() {
        let cs = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let li: Arc<dyn LocationIndex> = probe.clone();
        let x = format!("/{TEST_PID}/app/x");
        let old = cs
            .put(Entity::new("app/thing", entity_ecf::to_ecf(&entity_ecf::text("old"))).unwrap())
            .unwrap();
        li.set(&x, old);
        let read = tree_lookup_expr(cs.as_ref(), "app/x");
        let new = put_expr(
            cs.as_ref(),
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::text("new") },
        );
        let store = store_expr(cs.as_ref(), "app/x", new);
        let cold = int_literal(cs.as_ref(), 5);
        cs.make_cold(cold);
        cs.set_loads_wait_once(true);
        let body = put_expr(
            cs.as_ref(),
            TYPE_LOOKUP_SCOPE,
            entity_ecf::cbor_map! { "name" => entity_ecf::text("a") },
        );
        let expr = let_expr(
            cs.as_ref(),
            &[("a", read), ("_1", store), ("c", cold)],
            body,
        );
        li.set(&format!("/{TEST_PID}/app/work/expr"), expr);
        // Bound under `app/program/`, never at `x`: the row counts `x`'s writes.
        bind_held_program(li.as_ref(), cs.entries());
        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", None)))
            .expect("handle_eval ok");
        assert_eq!(result.status, 200, "{:?}", result.result);
        assert!(cs.waited() > 0, "control: the evaluation ran a second pass");
        assert_ne!(li.get(&x), Some(old), "control: the store bound x");
        assert_eq!(
            result.result.content_hash, old,
            "the read before the store answered the store's write: {:?}",
            result.result
        );
        let writes = probe.writes().into_iter().filter(|(p, _)| *p == x).count();
        assert_eq!(writes, 2, "the fixture's bind and the store's, once each");
    }

    /// A pipeline whose every bind waits once before it lands, as a write to
    /// a disk-backed store does — or, `refusing`, is refused before it binds
    /// (`409 cascade_depth_exceeded`, the §3.2 pre-write refusal).
    struct BindsWaitOnce(entity_store::Unhooked, bool);

    #[allow(clippy::disallowed_methods)]
    impl LocationIndex for BindsWaitOnce {
        fn set(&self, path: &str, hash: Hash) {
            self.0.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            self.0.get(path)
        }
        fn has(&self, path: &str) -> bool {
            self.0.has(path)
        }
        fn remove(&self, path: &str) -> Option<Hash> {
            self.0.remove(path)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            self.0.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.0.len_prefix(prefix)
        }
    }

    impl entity_store::WritePipeline for BindsWaitOnce {
        fn set_async<'a>(
            &'a self,
            path: &'a str,
            hash: Hash,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<'a, entity_store::CascadeResult> {
            Box::pin(async move {
                let mut pended = false;
                std::future::poll_fn(|cx| {
                    if pended {
                        return std::task::Poll::Ready(());
                    }
                    pended = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                })
                .await;
                if self.1 {
                    return entity_store::CascadeResult::rejected(
                        entity_store::CascadeHalt {
                            consumer_name: "system".into(),
                            error_code: 409,
                            wire_code: entity_store::CODE_CASCADE_DEPTH_EXCEEDED.into(),
                            error_message: "cascade depth exceeded".into(),
                            is_error: false,
                        },
                        32,
                    );
                }
                self.0.set_async(path, hash, ctx).await
            })
        }
        fn set_carrying_async<'a>(
            &'a self,
            path: &'a str,
            hash: Hash,
            ctx: entity_store::EmitContext,
            carried: &'a HashMap<Hash, Entity>,
            binds: &'a std::collections::HashSet<Hash>,
        ) -> entity_store::PipelineFuture<'a, entity_store::CascadeResult> {
            self.0.set_carrying_async(path, hash, ctx, carried, binds)
        }
        fn keep_before_bind_async<'a>(
            &'a self,
            path: &'a str,
            hash: Hash,
            carried: &'a HashMap<Hash, Entity>,
            binds: &'a std::collections::HashSet<Hash>,
        ) -> entity_store::PipelineFuture<'a, Vec<entity_store::PreBindRelease>> {
            self.0.keep_before_bind_async(path, hash, carried, binds)
        }
        fn merge_committed_async<'a>(
            &'a self,
            applied: &'a [(String, Hash)],
        ) -> entity_store::PipelineFuture<'a, ()> {
            self.0.merge_committed_async(applied)
        }
        fn remove_async<'a>(
            &'a self,
            path: &'a str,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<'a, (Option<Hash>, entity_store::CascadeResult)> {
            self.0.remove_async(path, ctx)
        }
        fn compare_and_swap_async<'a>(
            &'a self,
            path: &'a str,
            expected: Hash,
            new_hash: Hash,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<
            'a,
            Result<entity_store::CascadeResult, entity_store::CasError>,
        > {
            self.0.compare_and_swap_async(path, expected, new_hash, ctx)
        }
        fn compare_and_remove_async<'a>(
            &'a self,
            path: &'a str,
            expected: Hash,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<
            'a,
            Result<(Hash, entity_store::CascadeResult), entity_store::CasError>,
        > {
            self.0.compare_and_remove_async(path, expected, ctx)
        }
        fn compare_and_create_async<'a>(
            &'a self,
            path: &'a str,
            new_hash: Hash,
            ctx: entity_store::EmitContext,
        ) -> entity_store::PipelineFuture<
            'a,
            Result<entity_store::CascadeResult, entity_store::CasError>,
        > {
            self.0.compare_and_create_async(path, new_hash, ctx)
        }
    }

    /// ⛔ **A bind that waits ends the pass's effects, is awaited, and the
    /// evaluation runs again over it**: the lookup after the store reads the
    /// stored value, and the store is made once. Polled once and dropped where
    /// it waited — the synchronous write's shape — nothing was bound at all.
    #[test]
    fn a_store_whose_bind_waits_lands_before_the_lookup_after_it() {
        let mem = Arc::new(MemoryContentStore::new());
        let cs: Arc<dyn ContentStore> = mem.clone();
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(BindsWaitOnce(
            entity_store::Unhooked::new(inner.clone()),
            false,
        ));
        let seven = int_literal(cs.as_ref(), 7);
        let store = store_expr(cs.as_ref(), "app/y", seven);
        let read = tree_lookup_expr(cs.as_ref(), "app/y");
        let expr = let_expr(cs.as_ref(), &[("_1", store)], read);
        inner.set(&format!("/{TEST_PID}/app/work/expr"), expr);
        bind_held_program(inner.as_ref(), mem.entries());
        let handler = ComputeHandler::new(cs.clone(), inner.clone(), TEST_PID.to_string())
            .with_engine(engine_over(&cs, pipeline));
        let result = block_on(handler.handle_eval(&eval_ctx_for("app/work/expr", None)))
            .expect("handle_eval ok");
        assert_eq!(result.status, 200, "{:?}", result.result);
        let bound = inner
            .get(&format!("/{TEST_PID}/app/y"))
            .expect("the waiting bind never landed");
        assert_eq!(result.result.content_hash, bound, "{:?}", result.result);
    }

    /// ⛔ §6.3: **no capability covers no write.** `store` skipped its check
    /// when the evaluation had no capability and bound anyway, while
    /// `compute/lookup/tree` refused the read.
    #[test]
    fn a_store_with_no_capability_is_permission_denied() {
        let cs = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let one = int_literal(cs.as_ref(), 1);
        let store = store_expr(cs.as_ref(), "app/z", one);
        li.set(&format!("/{TEST_PID}/app/work/expr"), store);
        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let mut ctx = eval_ctx_for("app/work/expr", None);
        ctx.caller_capability = None;
        // No capability reads no binding (A-67 §15.4), so the request
        // supplies its program: the row reaches `store`'s own check.
        for (h, e) in cs.entries() {
            ctx.included.insert(h, e);
        }
        let result = block_on(handler.handle_eval(&ctx)).expect("handle_eval ok");
        let data = decode_data(&result.result).unwrap();
        assert_eq!(
            (
                result.result.entity_type.as_str(),
                data_str(&data, "code").as_deref()
            ),
            (TYPE_ERROR, Some("permission_denied")),
            "{:?}",
            result.result
        );
        assert!(li.get(&format!("/{TEST_PID}/app/z")).is_none());
    }

    /// ⛔ **The road row for core `-L` / A-67 §12.3 (COMPUTE §2.3 N4), through
    /// `eval`'s real entry point.** The request carries a pre-computed closure
    /// whose environment binds `s` to H(X) and whose body is
    /// `lookup/scope("s")`; X is held here for somebody else (bound at no path
    /// this request names). `held`/`supplied` place X. Returns the answer.
    fn eval_a_request_named_closure(held: bool, supplied: bool) -> HandlerResult {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let secret = Entity::new(
            "app/secret",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "pin" => entity_ecf::integer(4711) }),
        )
        .unwrap();
        if held {
            cs.put(secret.clone()).unwrap();
        }
        let body = Entity::new(
            TYPE_LOOKUP_SCOPE,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "name" => entity_ecf::text("s") }),
        )
        .unwrap();
        let env = Entity::new(
            TYPE_SCOPE,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "bindings" => Value::Map(vec![(
                    Value::Text("s".into()),
                    Value::Map(vec![
                        (Value::Text("kind".into()), Value::Text("entity".into())),
                        (
                            Value::Text("entity_hash".into()),
                            Value::Bytes(secret.content_hash.to_bytes().to_vec()),
                        ),
                    ]),
                )])
            }),
        )
        .unwrap();
        let closure = Entity::new(
            TYPE_CLOSURE,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "body" => Value::Bytes(body.content_hash.to_bytes().to_vec()),
                "env" => Value::Bytes(env.content_hash.to_bytes().to_vec()),
                "params" => Value::Array(vec![])
            }),
        )
        .unwrap();
        let apply = Entity::new(
            TYPE_APPLY,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "args" => Value::Map(vec![]),
                "fn" => Value::Bytes(closure.content_hash.to_bytes().to_vec())
            }),
        )
        .unwrap();
        let apply_h = cs.put(apply).unwrap();
        li.set(&format!("/{TEST_PID}/app/work/expr"), apply_h);
        let handler = ComputeHandler::new(cs.clone(), li.clone(), TEST_PID.to_string());
        let mut ctx = eval_ctx_for("app/work/expr", None);
        for e in [body, env, closure] {
            ctx.included.insert(e.content_hash, e);
        }
        if supplied {
            ctx.included.insert(secret.content_hash, secret);
        }
        block_on(handler.handle_eval(&ctx)).expect("handle_eval ok")
    }

    #[test]
    fn eval_of_a_request_named_closure_admits_a_binding_by_supplied_never_by_held() {
        let held = eval_a_request_named_closure(true, false);
        let data = decode_data(&held.result).unwrap();
        assert_eq!(
            (
                held.status,
                held.result.entity_type.as_str(),
                data_str(&data, "code").as_deref()
            ),
            (200, TYPE_ERROR, Some("scope_unreachable")),
            "a held binding the request did not supply is not admitted: {:?}",
            held.result
        );
        // L2: byte-identical to a binding not held at all.
        let unheld = eval_a_request_named_closure(false, false);
        assert_eq!(
            (held.status, &held.result.entity_type, &held.result.data),
            (
                unheld.status,
                &unheld.result.entity_type,
                &unheld.result.data
            ),
            "held-not-admitted must answer exactly as not-held"
        );
        // The positive half: supplied is admitted.
        let supplied = eval_a_request_named_closure(true, true);
        assert_eq!(
            (supplied.status, supplied.result.entity_type.as_str()),
            (200, "app/secret"),
            "a supplied binding is admitted: {:?}",
            supplied.result
        );
    }

    // -----------------------------------------------------------------------
    // ⛔ A-67 Amendment 3 §15.4 (arch `-22-a` A-LC-1): COMPUTE Tier 1 admits
    // by supply, by this evaluation, by the sealed set, or by a readable path
    // — never by being a compute type. Every row drives a real entry point.
    // -----------------------------------------------------------------------

    /// A grant reading `include` less `exclude`, every handler and operation
    /// — `wildcard_grant` narrowed on the one axis Tier 1 reads.
    fn grant_reading(include: &[&str], exclude: &[&str]) -> entity_capability::CapabilityToken {
        let mut g = wildcard_grant();
        g.grants[0].resources = entity_capability::PathScope::with_exclude(
            include.iter().map(|s| s.to_string()).collect(),
            exclude.iter().map(|s| s.to_string()).collect(),
        );
        g
    }

    /// Another principal's data, wrapped as a compute type: `compute/literal`
    /// carries arbitrary data (A-67 §15.4).
    fn held_literal() -> Entity {
        Entity::new(
            TYPE_LITERAL,
            entity_ecf::to_ecf(&entity_ecf::cbor_map! { "value" => entity_ecf::text("pin 4711") }),
        )
        .unwrap()
    }

    /// Where the literal is, for one `eval`.
    #[derive(Clone, Copy)]
    struct Placed<'a> {
        held: bool,
        bound_at: Option<&'a str>,
        supplied: bool,
        /// `included` carries ANOTHER literal under the literal's hash.
        mis_keyed: bool,
        peer_root: bool,
    }

    const NOWHERE: Placed<'static> = Placed {
        held: true,
        bound_at: None,
        supplied: false,
        mis_keyed: false,
        peer_root: false,
    };

    /// `eval` of `lookup/hash(H(literal))`, bound at `app/work/expr`, by a
    /// caller holding `cap`, with the literal placed as `at` says.
    fn eval_naming_the_literal(
        cap: entity_capability::CapabilityToken,
        at: Placed<'_>,
    ) -> HandlerResult {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let literal = held_literal();
        if at.held {
            cs.put(literal.clone()).unwrap();
        }
        if let Some(path) = at.bound_at {
            li.set(&format!("/{TEST_PID}/{path}"), literal.content_hash);
        }
        let root = put_expr(
            cs.as_ref(),
            TYPE_LOOKUP_HASH,
            entity_ecf::cbor_map! {
                "hash" => Value::Bytes(literal.content_hash.to_bytes().to_vec())
            },
        );
        li.set(&format!("/{TEST_PID}/app/work/expr"), root);
        let handler = ComputeHandler::new(cs, li, TEST_PID.to_string());
        let mut ctx = eval_ctx_for("app/work/expr", None);
        ctx.caller_capability = Some(cap);
        ctx.peer_root = at.peer_root;
        if at.mis_keyed {
            let other = Entity::new(
                TYPE_LITERAL,
                entity_ecf::to_ecf(
                    &entity_ecf::cbor_map! { "value" => entity_ecf::text("pin 4711!") },
                ),
            )
            .unwrap();
            ctx.included.insert(literal.content_hash, other);
        }
        if at.supplied {
            ctx.included.insert(literal.content_hash, literal);
        }
        block_on(handler.handle_eval(&ctx)).expect("handle_eval ok")
    }

    /// `(status, result type, compute/error code)`.
    fn answer(result: &HandlerResult) -> (u32, String, Option<String>) {
        let code = decode_data(&result.result).and_then(|d| data_str(&d, "code"));
        (result.status, result.result.entity_type.clone(), code)
    }

    fn not_found() -> (u32, String, Option<String>) {
        (200, TYPE_ERROR.to_string(), Some("not_found".to_string()))
    }

    /// Whether `eval` answered the literal's value.
    fn resolved(result: &HandlerResult) -> bool {
        result.status == 200
            && result.result.entity_type == TYPE_RESULT
            && result.result.data.windows(8).any(|w| w == b"pin 4711")
    }

    /// ⛔ **Held, not supplied, bound nowhere: not found** — and byte for byte
    /// what a peer that never held it answers (L2). Before §15.4 Tier 1
    /// returned it because it is a `compute/literal`.
    #[test]
    fn tier1_a_held_compute_literal_the_request_did_not_supply_is_not_found() {
        let held = eval_naming_the_literal(wildcard_grant(), NOWHERE);
        assert_eq!(answer(&held), not_found(), "{:?}", held.result);
        let unheld = eval_naming_the_literal(
            wildcard_grant(),
            Placed {
                held: false,
                ..NOWHERE
            },
        );
        assert_eq!(
            (held.status, &held.result.entity_type, &held.result.data),
            (
                unheld.status,
                &unheld.result.entity_type,
                &unheld.result.data
            ),
            "held-not-admitted must answer exactly as not-held"
        );
    }

    /// The positive half: **supplied in `included` resolves**, held or not.
    #[test]
    fn tier1_a_supplied_compute_literal_resolves() {
        for held in [true, false] {
            let r = eval_naming_the_literal(
                wildcard_grant(),
                Placed {
                    held,
                    supplied: true,
                    ..NOWHERE
                },
            );
            assert!(resolved(&r), "supplied (held={held}): {:?}", r.result);
        }
    }

    /// *Supplied* is keyed by the hash the peer COMPUTES: an `included` entry
    /// under H(literal) whose entity is something else supplies nothing, and
    /// the held literal stays unadmitted.
    #[test]
    fn tier1_supplied_is_keyed_by_the_hash_the_peer_computes() {
        let r = eval_naming_the_literal(
            wildcard_grant(),
            Placed {
                mis_keyed: true,
                ..NOWHERE
            },
        );
        assert_eq!(answer(&r), not_found(), "{:?}", r.result);
    }

    /// ⛔ **Bound only where the caller's grant excludes: not found**; the
    /// control, bound at a path the same grant may `get`, resolves (go's
    /// `compute.tier1_held_literal_bound_only_where_excluded_is_not_found`).
    #[test]
    fn tier1_a_literal_bound_only_where_excluded_is_not_found_and_readable_resolves() {
        let cap = || grant_reading(&["*"], &["app/private/*"]);
        let excluded = eval_naming_the_literal(
            cap(),
            Placed {
                bound_at: Some("app/private/pin"),
                ..NOWHERE
            },
        );
        assert_eq!(answer(&excluded), not_found(), "{:?}", excluded.result);
        let readable = eval_naming_the_literal(
            cap(),
            Placed {
                bound_at: Some("app/public/pin"),
                ..NOWHERE
            },
        );
        assert!(
            resolved(&readable),
            "control: bound where the caller may get resolves: {:?}",
            readable.result
        );
    }

    /// The owner's peer-root `eval` (§6.8 row 3) is the peer's own act, which
    /// core `-L` does not judge (`core/tree`, REVISION's `Owner`): a held node
    /// resolves for it. The rows above, one flag apart.
    #[test]
    fn tier1_the_peers_own_eval_reads_what_it_holds() {
        let own = eval_naming_the_literal(
            wildcard_grant(),
            Placed {
                peer_root: true,
                ..NOWHERE
            },
        );
        assert!(resolved(&own), "{:?}", own.result);
    }

    /// `add(1, 2)` as an entity-native handler's program: the root at
    /// `app/echo/expr`, each operand bound at `app/program/ops/{n}`,
    /// dispatched under `grant` (go's
    /// `entity_native.handler_grant_must_cover_its_program`, COMPUTE §4.1 D6).
    fn run_add_under(grant: &entity_capability::CapabilityToken) -> HandlerResult {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let one = int_literal(cs.as_ref(), 1);
        let two = int_literal(cs.as_ref(), 2);
        li.set(&format!("/{TEST_PID}/app/program/ops/1"), one);
        li.set(&format!("/{TEST_PID}/app/program/ops/2"), two);
        let add = put_expr(
            cs.as_ref(),
            TYPE_ARITHMETIC,
            entity_ecf::cbor_map! {
                "left" => Value::Bytes(one.to_bytes().to_vec()),
                "op" => entity_ecf::text("add"),
                "right" => Value::Bytes(two.to_bytes().to_vec())
            },
        );
        li.set(&format!("/{TEST_PID}/app/echo/expr"), add);
        let ctx = make_handler_context("run");
        block_on(dispatch_entity_native_async(
            "app/echo/expr",
            grant,
            cs,
            entity_store::Unhooked::over(li),
            TEST_PID,
            &ctx,
            None,
        ))
        .expect("dispatch ok")
    }

    /// ⛔ **G-22a-5: a handler's authority is its grant, including reading its
    /// own program.** Registration admits nothing: a grant naming only the
    /// root answers `200 compute/error{not_found}`. Control: the grant naming
    /// the root and both operands evaluates — so neither a broken program nor
    /// a missing surface can pass as the refusal.
    #[test]
    fn a_handler_grant_must_cover_its_program() {
        let full = run_add_under(&grant_reading(
            &["app/echo/expr", "app/program/ops/1", "app/program/ops/2"],
            &[],
        ));
        assert_eq!(
            (full.status, full.result.entity_type.as_str()),
            (200, "primitive/any"),
            "control: {:?}",
            full.result
        );
        assert_eq!(
            ciborium::from_reader::<Value, _>(full.result.data.as_slice()).ok(),
            Some(entity_ecf::integer(3)),
            "control: add(1, 2): {:?}",
            full.result
        );
        let root_only = run_add_under(&grant_reading(&["app/echo/expr"], &[]));
        assert_eq!(answer(&root_only), not_found(), "{:?}", root_only.result);
    }
}

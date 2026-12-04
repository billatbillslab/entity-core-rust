//! Compute expression evaluator (§4.1).
//!
//! Decomposed into category submodules:
//!
//!   * [`lookup`]     — `compute/literal`, `compute/lookup/{scope,tree,hash}`
//!   * [`apply`]      — `compute/apply` closure + handler dispatch
//!   * [`control`]    — `compute/{if,let,lambda}`
//!   * [`ops`]        — `compute/{arithmetic,compare,logic}` + pure math
//!   * [`construct`]  — `compute/{field,construct}`
//!   * [`scope`]      — closure scope serialize / load / parse
//!
//! This module owns the entry point ([`evaluate`]), the trampoline that
//! flattens tail calls to O(1) depth, the [`EvalContext`] threaded through
//! every evaluator, and a handful of cross-cutting helpers
//! ([`eval_hash_ref`], [`compute_value_to_cbor`], [`canonical_sorted_pairs`],
//! [`qualify_path`], [`resolve_relative_path`]).

use std::collections::{HashMap, HashSet};

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationEntry, LocationIndex};

use crate::resolve::{resolve, resolve_or_error};
use crate::types::*;

mod apply;
mod construct;
mod control;
mod lookup;
mod ops;
mod scope;

// Bring submodule expression evaluators into local scope so `evaluate_inner`
// dispatches without per-call qualification, and so the test module under
// `mod tests` reaches them via `use super::*`.
use apply::eval_apply;
use construct::{eval_construct, eval_field, eval_index, eval_length};
use control::{eval_if, eval_lambda, eval_let};
use lookup::{eval_literal, eval_lookup_hash, eval_lookup_scope, eval_lookup_tree};
use ops::{eval_arithmetic, eval_compare, eval_logic};

// External crates depend on these by name as `crate::eval::*` — re-export.
pub use ops::{apply_arithmetic, apply_compare};
// v3.19b: scope load is shared by builtins (filter/map/fold closures).
pub(crate) use scope::load_scope as load_scope_kind_tagged;
// v3.19c α: the kind-tagged construct encoder is gone — construct
// produces bare V7 §1.4 form directly (`encode_construct_field_bare` in
// `eval/construct.rs`); the prior `load_scope_kind_tagged_encode` re-export is
// withdrawn.

// ---------------------------------------------------------------------------
// EvalContext — evaluation context threaded through calls
// ---------------------------------------------------------------------------

/// Handler dispatch callback type for compute/apply handler mode.
///
/// Arguments: `(handler_path, operation, resource, params, capability_override)`.
///
/// `resource` is the resolved value of `compute/apply.resource` (F1, v3.10) —
/// passed to the constructed EXECUTE so the dispatch chain runs full-resolution
/// scope checks. `None` means no resource field on the EXECUTE (handler+operation
/// coverage only; same as omitting `resource` from `compute/apply`).
///
/// `capability_override` is `None` to use `ctx.capability`, or `Some(entity)`
/// to use the resolved value of `compute/apply.capability` (§3.2 voluntary
/// restriction). Dual-check enforcement against `ctx.capability` AT FULL
/// RESOLUTION happens at the call site before invoking this — see F2.
pub type DispatchExecuteFn<'a> = Box<
    dyn Fn(
            &str,
            &str,
            Option<entity_capability::ResourceTarget>,
            Entity,
            Option<Entity>,
        ) -> ComputeValue
        + 'a,
>;

/// ⛔ **The evaluator's tree: every index read and every `store` bind, in
/// program order.** An awaited caller runs the synchronous evaluator once per
/// read-ahead pass, so a tree read must answer every pass what it answered
/// the first, and a bind is made once — or a read ahead of a `store` sees the
/// store's own write in the next pass, and the store then writes again with a
/// different value. The roads that evaluate supply [`crate::tree_effects`]'s.
pub trait TreeAccess {
    /// The hash bound at `path` (qualified). `recordable` is whether the pass
    /// has read everything it asked for so far, so the answer is the last
    /// pass's (`EvalContext::may_effect`).
    fn get(&self, path: &str, recordable: bool) -> Option<Hash>;

    /// Bind `path → hash` through the write pipeline (SA-10): `true` once
    /// the binding has committed, else the refusal as a `compute/error`
    /// value. Called only when the pass may make an effect.
    fn bind(&self, path: &str, hash: Hash) -> ComputeValue;

    /// Whether a bind this pass made is still waiting: the pass makes no
    /// further effect, and runs again once it lands.
    fn waiting(&self) -> bool;
}

/// A synchronous read of a body by hash: `None` when it is not there (or, under
/// `entity_store::load_for_sync_walk`, not loaded yet).
pub type BodyResolver<'a> = &'a dyn Fn(&Hash) -> Option<Entity>;

/// A synchronous listing of the index under a prefix (qualified), in path
/// order: under a read-ahead, `entity_store::ReadAhead::list`, so a listing
/// that would wait marks the pass incomplete and one that fails refuses the
/// evaluation (`500`), never an empty one read as *bound nowhere*.
pub type ListingResolver<'a> = &'a dyn Fn(&str) -> Vec<LocationEntry>;

pub struct EvalContext<'a> {
    pub content_store: &'a dyn ContentStore,
    pub location_index: &'a dyn LocationIndex,
    pub included: &'a HashMap<Hash, Entity>,
    pub local_peer_id: &'a str,
    /// The eval authority — authorizes every impure operation in the expression.
    /// Sources per §6.1 of PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH:
    ///   - Explicit eval: caller's capability
    ///   - Reactive re-eval: installation grant
    ///   - Entity-native dispatch: handler grant
    pub capability: Option<&'a entity_capability::CapabilityToken>,
    /// The external caller's capability — separate from `capability` for entity-native
    /// dispatch where `capability` is the handler grant. Used for voluntary restriction
    /// (compute/apply `capability` field) and history attribution (emit pathway).
    /// Absent for explicit eval (caller cap == ctx.capability) and reactive (autonomous).
    pub caller_capability: Option<&'a entity_capability::CapabilityToken>,
    pub encountered: HashMap<Hash, Entity>,
    /// v3.19c α + N3 ruling (arch 6e73d3d): per-eval in-flight tracking for
    /// `compute/construct` results. Keyed by the materialized entity's
    /// `content_hash`; value is the original `name → ComputeValue` map of
    /// field values *before* materialization to bare V7 §1.4 form. This is
    /// what lets `field(field(construct(…),"inner"),"name")` compose during
    /// the constructing eval: when extract_field hits a `ComputeValue::Entity`
    /// whose hash is in this map, it returns the in-flight original value
    /// (typed). When the hash is NOT in this map (e.g. a re-read materialized
    /// entity from a prior eval), it returns the bare data per N3 — no
    /// shape-sniffing, caller follows refs explicitly via `compute/lookup/hash`.
    pub constructed_in_flight: HashMap<Hash, HashMap<String, ComputeValue>>,
    pub dependency_paths: Option<Vec<String>>,
    /// Sealed set of authorized non-compute data hashes (D5, v3.7).
    /// Populated from subgraph metadata during reactive re-evaluation.
    pub authorized_data_hashes: HashSet<Hash>,
    /// Subgraph root path for resolving relative paths (R1-R2, v3.8).
    pub subgraph_root: Option<String>,
    /// Handler dispatch callback for compute/apply handler mode.
    /// Called with (handler_path, operation, params_entity, dispatch_capability) -> ComputeValue.
    /// dispatch_capability is None to use ctx.capability, or Some(entity) to override
    /// (used by §3.2 voluntary restriction via the `capability` field).
    pub dispatch_execute: Option<DispatchExecuteFn<'a>>,
    /// Where the evaluator reads a body by hash, when the caller supplies it:
    /// a resolver over what an awaited caller loaded
    /// (`entity_store::load_for_sync_walk`), so a body this peer could not
    /// read refuses the evaluation there rather than reading as absent here.
    /// `None` reads no stored body ([`Self::read_body`]).
    pub bodies: Option<BodyResolver<'a>>,
    /// Whether this evaluation is a read-ahead pass that has already asked for
    /// a body it does not have (`entity_store::ReadAhead::incomplete`): it
    /// will run again, so it makes no effect ([`Self::may_effect`]). `None`
    /// for an evaluation that runs once.
    pub incomplete: Option<&'a (dyn Fn() -> bool + 'a)>,
    /// The tree the evaluation reads and `store` writes ([`TreeAccess`]).
    /// `None` reads the index directly and refuses every `store`: there is
    /// no write pipeline to bind through.
    pub tree: Option<&'a dyn TreeAccess>,
    /// ⛔ **Every `compute/scope` THIS evaluation captured** (`capture_scope`).
    /// N4 — a binding resolves straight from the store — holds for these
    /// only: such a closure is an entity the peer computed from values this
    /// evaluation admitted. Any other environment was reached by a hash the
    /// request names, and each of its bindings is admitted by *supplied* or
    /// *readable* (core `-L`; A-67 DRAFT 3 §12.3, Amendment 2 §14.1: *N4
    /// holds within one evaluation only*). Private so that nothing outside
    /// the evaluator can declare a scope its own.
    pub(crate) created_scopes: HashSet<Hash>,
    /// Where the evaluation lists the index to learn which paths bind a hash
    /// (A-67 §15.4's *bound at a path the principal may `get`*). `None`
    /// admits nothing by a binding: the lookup fails closed.
    pub listing: Option<ListingResolver<'a>>,
    /// ⛔ **This evaluation is the peer's own act** (§6.8 row 3: the owner's
    /// peer-root dispatch of `eval`), the one evaluation core `-L` does not
    /// judge: a held compute-typed entity resolves for it as before. Private
    /// to the crate, so nothing outside the evaluator can declare an
    /// evaluation unscoped; never set for an entity-native handler (its
    /// authority is its grant, G-22a-5) nor a reactive re-evaluation (the
    /// installation grant's).
    pub(crate) peer_own_act: bool,
    /// Every path binding each hash, listed once per pass through
    /// [`Self::listing`] when a held hash first needs one.
    bound_paths: std::cell::OnceCell<HashMap<Hash, Vec<String>>>,
}

impl<'a> EvalContext<'a> {
    pub fn new(
        content_store: &'a dyn ContentStore,
        location_index: &'a dyn LocationIndex,
        included: &'a HashMap<Hash, Entity>,
        local_peer_id: &'a str,
    ) -> Self {
        Self {
            content_store,
            location_index,
            included,
            local_peer_id,
            capability: None,
            caller_capability: None,
            encountered: HashMap::new(),
            constructed_in_flight: HashMap::new(),
            dependency_paths: None,
            authorized_data_hashes: HashSet::new(),
            subgraph_root: None,
            dispatch_execute: None,
            bodies: None,
            incomplete: None,
            tree: None,
            created_scopes: HashSet::new(),
            listing: None,
            peer_own_act: false,
            bound_paths: std::cell::OnceCell::new(),
        }
    }

    /// [`Self::new`] for a row: bodies read from `content_store` through
    /// `load`, polled once — a fixture store answers at once, and a read
    /// that would wait or fails is a fixture error. Rows only: a road that
    /// evaluates supplies its read-ahead resolver ([`Self::with_bodies`]).
    #[cfg(test)]
    pub(crate) fn for_rows(
        content_store: &'a dyn ContentStore,
        location_index: &'a dyn LocationIndex,
        included: &'a HashMap<Hash, Entity>,
        local_peer_id: &'a str,
    ) -> Self {
        let read = move |h: &Hash| {
            let mut f = content_store.load(h);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match f.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => r.expect("a fixture store's read failed"),
                std::task::Poll::Pending => panic!("a fixture store would wait"),
            }
        };
        let bodies: BodyResolver<'a> = Box::leak(Box::new(read));
        let tree: &'a dyn TreeAccess = Box::leak(Box::new(RowTree(location_index)));
        let list = move |prefix: &str| {
            let mut f = Box::pin(entity_store::scan_all(location_index, prefix));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match std::future::Future::poll(f.as_mut(), &mut cx) {
                std::task::Poll::Ready(r) => r.expect("a fixture index's listing failed"),
                std::task::Poll::Pending => panic!("a fixture index would wait"),
            }
        };
        let listing: ListingResolver<'a> = Box::leak(Box::new(list));
        // A row is the peer's own act — the meaning every row was written
        // under. A row about A-67 §15.4 says otherwise
        // ([`Self::with_peer_own_act`]).
        Self::new(content_store, location_index, included, local_peer_id)
            .with_bodies(Some(bodies))
            .with_tree(Some(tree))
            .with_listing(Some(listing))
            .with_peer_own_act(true)
    }

    pub fn with_capability(mut self, cap: Option<&'a entity_capability::CapabilityToken>) -> Self {
        self.capability = cap;
        self
    }

    pub fn with_caller_capability(
        mut self,
        cap: Option<&'a entity_capability::CapabilityToken>,
    ) -> Self {
        self.caller_capability = cap;
        self
    }

    pub fn with_authorized_hashes(mut self, hashes: HashSet<Hash>) -> Self {
        self.authorized_data_hashes = hashes;
        self
    }

    pub fn with_subgraph_root(mut self, root: Option<String>) -> Self {
        self.subgraph_root = root;
        self
    }

    pub fn with_dispatch_execute(mut self, f: Option<DispatchExecuteFn<'a>>) -> Self {
        self.dispatch_execute = f;
        self
    }

    /// Read every body through `bodies` (see [`Self::bodies`]).
    pub fn with_bodies(mut self, bodies: Option<BodyResolver<'a>>) -> Self {
        self.bodies = bodies;
        self
    }

    /// Mark this evaluation as a read-ahead pass (see [`Self::incomplete`]).
    pub fn with_incomplete(mut self, incomplete: Option<&'a (dyn Fn() -> bool + 'a)>) -> Self {
        self.incomplete = incomplete;
        self
    }

    /// List the index through `listing` (see [`Self::listing`]).
    pub fn with_listing(mut self, listing: Option<ListingResolver<'a>>) -> Self {
        self.listing = listing;
        self
    }

    /// Mark this evaluation the peer's own act (see [`Self::peer_own_act`]).
    pub(crate) fn with_peer_own_act(mut self, own: bool) -> Self {
        self.peer_own_act = own;
        self
    }

    /// Read and write the tree through `tree` (see [`Self::tree`]).
    pub fn with_tree(mut self, tree: Option<&'a dyn TreeAccess>) -> Self {
        self.tree = tree;
        self
    }

    /// ⛔ **Whether the evaluation may make an effect now** (a dispatch, a
    /// `store` bind). Under a read-ahead a pass that has missed a body runs
    /// again, and what it computed past the miss — a dispatch's params, a
    /// value to bind — is not what the last pass computes: such a pass makes
    /// no effect, and its answer is discarded with it.
    pub fn may_effect(&self) -> bool {
        !self.incomplete.is_some_and(|incomplete| incomplete())
            && !self.tree.is_some_and(|tree| tree.waiting())
    }

    /// ⛔ **The evaluator's one read of the index**: through [`Self::tree`],
    /// so a pass answers what the first pass answered.
    // The evaluator stays synchronous (a trampoline under `stacker`): without
    // a tree the read is the index's synchronous `get`.
    #[allow(clippy::disallowed_methods)]
    pub fn tree_get(&self, qualified: &str) -> Option<Hash> {
        match self.tree {
            Some(tree) => tree.get(qualified, self.may_effect()),
            None => self.location_index.get(qualified),
        }
    }

    /// ⛔ **The evaluator's one read of a body by hash**: through
    /// [`Self::bodies`]. An evaluation entered without a resolver reads no
    /// stored body (step 5 (d2) deleted the synchronous store read it fell
    /// back to, which read an unreadable body as absent): every road that
    /// evaluates supplies one, over what it read ahead.
    pub fn read_body(&self, hash: &Hash) -> Option<Entity> {
        self.bodies.and_then(|bodies| bodies(hash))
    }

    /// ⛔ **Whether the evaluation's authority may `get` `path` in the tree**
    /// — the one statement of the rule, read by `compute/lookup/tree` and by
    /// Tier 1's *bound at a path the principal may `get`* (A-67 §15.4). No
    /// capability may get nothing.
    pub fn may_get(&self, path: &str) -> bool {
        let Some(cap) = self.capability else {
            return false;
        };
        let resource = entity_capability::ResourceTarget {
            targets: vec![path.to_string()],
            exclude: vec![],
        };
        let tree_pattern = format!("/{}/system/tree", self.local_peer_id);
        entity_capability::check_permission(
            "get",
            &tree_pattern,
            self.local_peer_id,
            Some(&resource),
            cap,
            self.local_peer_id,
        )
    }

    /// ⛔ **A-67 Amendment 3 §15.4: whether a HELD hash is admitted** — the
    /// store's holding it admits it for no one. It is when this evaluation is
    /// the peer's own act, when this evaluation captured it, or when it is
    /// bound at a path the evaluation's authority may `get` ([`Self::may_get`];
    /// the caller's capability on `eval`, the handler's grant on entity-native
    /// dispatch, the installation grant on a reactive re-evaluation). What the
    /// request supplied and what this evaluation created or read are admitted
    /// before the store is reached ([`crate::resolve::resolve`]).
    pub(crate) fn held_admitted(&self, hash: &Hash) -> bool {
        self.peer_own_act || self.created_scopes.contains(hash) || self.bound_readable(hash)
    }

    fn bound_readable(&self, hash: &Hash) -> bool {
        if self.capability.is_none() {
            return false;
        }
        let Some(listing) = self.listing else {
            return false;
        };
        let bound = self.bound_paths.get_or_init(|| {
            let mut by_hash: HashMap<Hash, Vec<String>> = HashMap::new();
            for entry in listing("/") {
                by_hash.entry(entry.hash).or_default().push(entry.path);
            }
            by_hash
        });
        bound
            .get(hash)
            .is_some_and(|paths| paths.iter().any(|p| self.may_get(p)))
    }

    pub fn resolve(&self, hash: &Hash) -> Option<Entity> {
        resolve(
            hash,
            self.included,
            &self.encountered,
            &|h| self.read_body(h),
            &self.authorized_data_hashes,
            &|h| self.held_admitted(h),
        )
    }

    pub fn resolve_or_error(&self, hash: &Hash, label: &str) -> Result<Entity, ComputeValue> {
        resolve_or_error(
            hash,
            self.included,
            &self.encountered,
            &|h| self.read_body(h),
            &self.authorized_data_hashes,
            &|h| self.held_admitted(h),
            label,
        )
    }
}

/// A row's tree: the index read and bound directly — a fixture index never
/// waits, and a row runs once.
#[cfg(test)]
struct RowTree<'a>(&'a dyn LocationIndex);

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
impl TreeAccess for RowTree<'_> {
    fn get(&self, path: &str, _recordable: bool) -> Option<Hash> {
        self.0.get(path)
    }

    fn bind(&self, path: &str, hash: Hash) -> ComputeValue {
        self.0.set(path, hash);
        ComputeValue::Primitive(Value::Bool(true))
    }

    fn waiting(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// Evaluate (§4.1) — trampoline for tail call optimization (T1–T3, v3.8)
// ---------------------------------------------------------------------------

/// Internal result type: either a final value or a tail-call continuation.
///
/// Visible to submodules (they construct it from their own evaluators) but
/// not exported — external crates only see the final `ComputeValue`.
///
/// `strip_result` (v3.17 SA-AMD3-1 / rule 11): when an evaluator hands the
/// trampoline a `TailCall` whose surrounding form is a strip point for cast
/// intent — currently only `compute/if` branches — it sets `strip_result =
/// true`. The trampoline OR-accumulates these across the iteration chain and
/// calls `strip_cast_tag` on the eventual `Value`. This preserves TCO for
/// recursive function chains (we never call `evaluate()` recursively) while
/// honoring the spec's "indirection drops the unsigned intent" rule.
pub(crate) enum EvalResult {
    Value(ComputeValue),
    TailCall {
        entity: Entity,
        scope: Scope,
        strip_result: bool,
    },
}

/// Main evaluation entry point. Trampoline loop handles tail calls in O(1) depth.
///
/// Non-compute entities are returned as-is (ComputeValue::Entity).
/// Compute expressions are evaluated per §4.1.
/// Depth is checked and decremented once on entry; tail calls reuse the slot.
/// Budget is decremented every iteration (tail or not).
///
/// On native targets, `stacker::maybe_grow` ensures non-tail recursion doesn't
/// overflow the thread stack — each recursive `evaluate()` call from sub-expression
/// evaluation (arithmetic operands, apply args, condition checks) checks remaining
/// stack and grows if needed.
pub fn evaluate(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    #[cfg(not(target_arch = "wasm32"))]
    {
        stacker::maybe_grow(64 * 1024, 2 * 1024 * 1024, || {
            evaluate_trampoline(entity, scope, budget, ctx)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        evaluate_trampoline(entity, scope, budget, ctx)
    }
}

fn evaluate_trampoline(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    if !is_compute_expression(entity) {
        return ComputeValue::Entity(entity.clone());
    }

    if budget.depth == 0 {
        return ComputeError::DepthExceeded.to_value();
    }
    budget.depth -= 1;

    let mut current_entity = entity.clone();
    let mut current_scope = scope.clone();
    // v3.17 rule 11: monotonically OR-accumulated. Any `compute/if` branch
    // (or future strip-point form) along the tail-call chain sets it; the
    // final Value is stripped of its cast tag before returning. Idempotent
    // for non-Uint values, so over-stripping is harmless.
    let mut strip_pending = false;

    loop {
        budget.operations = budget.operations.saturating_sub(1);
        if budget.operations == 0 {
            budget.depth += 1;
            return ComputeError::BudgetExhausted.to_value();
        }

        match evaluate_inner(&current_entity, &current_scope, budget, ctx) {
            EvalResult::TailCall {
                entity: next,
                scope: next_scope,
                strip_result,
            } => {
                if strip_result {
                    strip_pending = true;
                }
                if !is_compute_expression(&next) {
                    budget.depth += 1;
                    let result = ComputeValue::Entity(next);
                    return if strip_pending {
                        strip_cast_tag(result)
                    } else {
                        result
                    };
                }
                current_entity = next;
                current_scope = next_scope;
            }
            EvalResult::Value(value) => {
                budget.depth += 1;
                return if strip_pending {
                    strip_cast_tag(value)
                } else {
                    value
                };
            }
        }
    }
}

fn evaluate_inner(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> EvalResult {
    let data = match decode_data(entity) {
        Some(d) => d,
        None => {
            return EvalResult::Value(
                ComputeError::InvalidExpression("cannot decode entity data".into()).to_value(),
            )
        }
    };

    match entity.entity_type.as_str() {
        TYPE_LITERAL => EvalResult::Value(eval_literal(&data)),
        TYPE_LOOKUP_SCOPE => EvalResult::Value(eval_lookup_scope(&data, scope)),
        TYPE_LOOKUP_TREE => eval_lookup_tree(&data, scope, budget, ctx),
        TYPE_LOOKUP_HASH => eval_lookup_hash(&data, scope, budget, ctx),
        TYPE_APPLY => eval_apply(&data, scope, budget, ctx),
        TYPE_IF => eval_if(&data, scope, budget, ctx),
        TYPE_LET => eval_let(&data, scope, budget, ctx),
        TYPE_LAMBDA => EvalResult::Value(eval_lambda(&data, scope, budget, ctx)),
        TYPE_ARITHMETIC => EvalResult::Value(eval_arithmetic(&data, scope, budget, ctx)),
        TYPE_COMPARE => EvalResult::Value(eval_compare(&data, scope, budget, ctx)),
        TYPE_LOGIC => EvalResult::Value(eval_logic(&data, scope, budget, ctx)),
        TYPE_FIELD => EvalResult::Value(eval_field(&data, scope, budget, ctx)),
        TYPE_CONSTRUCT => EvalResult::Value(eval_construct(&data, scope, budget, ctx)),
        TYPE_INDEX => EvalResult::Value(eval_index(&data, scope, budget, ctx)),
        TYPE_LENGTH => EvalResult::Value(eval_length(&data, scope, budget, ctx)),
        TYPE_NUMERIC_CAST => EvalResult::Value(ops::eval_numeric_cast(&data, scope, budget, ctx)),
        other => EvalResult::Value(
            ComputeError::UnknownType(format!("Unknown compute type: {}", other)).to_value(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Cross-cutting helpers (consumed by multiple submodules)
// ---------------------------------------------------------------------------

/// Evaluate a hash-referenced sub-expression from a data field.
///
/// Used by `ops` (arithmetic/compare/logic operands) and `construct` (field
/// targets) to resolve a `system/hash` field into a value before applying
/// the surrounding operator.
pub(crate) fn eval_hash_ref(
    data: &Value,
    key: &str,
    label: &str,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let hash = match data_hash(data, key) {
        Some(h) => h,
        None => {
            return ComputeError::InvalidExpression(format!(
                "Missing or invalid hash field '{}'",
                key
            ))
            .to_value()
        }
    };

    let target = match ctx.resolve_or_error(&hash, label) {
        Ok(e) => e,
        Err(err) => return err,
    };

    evaluate(&target, scope, budget, ctx)
}

/// Convert a ComputeValue to a CBOR value for embedding in entity data.
pub(crate) fn compute_value_to_cbor(value: &ComputeValue) -> Value {
    match value {
        ComputeValue::Primitive(v) => v.clone(),
        ComputeValue::Entity(e) => Value::Bytes(e.content_hash.to_bytes().to_vec()),
        ComputeValue::Closure(c) => Value::Bytes(c.to_entity().content_hash.to_bytes().to_vec()),
        ComputeValue::Error(err) => Value::Bytes(err.to_entity().content_hash.to_bytes().to_vec()),
        ComputeValue::Uint(u) => Value::Integer(ciborium::value::Integer::from(*u)),
    }
}

/// Sort (name, hash) pairs in ECF canonical map key order (§8.2).
///
/// ECF canonical: sort by encoded byte length of key, then lexicographically.
/// For string keys this is: shorter strings first, then alphabetical within same length.
pub(crate) fn canonical_sorted_pairs(pairs: &[(String, Hash)]) -> Vec<(String, Hash)> {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|(a, _), (b, _)| {
        let a_len = ecf_key_encoded_len(a);
        let b_len = ecf_key_encoded_len(b);
        a_len
            .cmp(&b_len)
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    sorted
}

/// Byte length of a CBOR text string encoding for sorting purposes.
fn ecf_key_encoded_len(s: &str) -> usize {
    let text_bytes = entity_ecf::to_ecf(&Value::Text(s.to_string()));
    text_bytes.len()
}

/// Resolve a relative path against a subgraph root (R1-R2, v3.8).
/// If no root is set, returns the path unchanged.
pub fn resolve_relative_path(root: Option<&str>, path: &str) -> String {
    match root {
        Some(r) => format!(
            "{}/{}",
            r.trim_end_matches('/'),
            path.trim_start_matches('/')
        ),
        None => path.to_string(),
    }
}

/// Qualify a bare path with the local peer ID if not already qualified.
pub fn qualify_path(path: &str, local_peer_id: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}/{}", local_peer_id, path)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests;

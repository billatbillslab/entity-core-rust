//! Handler trait, registry, context, and dispatch.
//!
//! Per spec §6.5–6.8: handlers are async functions that process operations.
//! `HandlerContext` carries 22 fields: the spec-defined inputs (§6.8) plus a
//! small set of dispatch/capability/bounds support fields. Each field is
//! documented at the struct definition with its rationale; the count is a
//! reviewed ceiling rather than a hard limit. See CLAUDE.md anti-pattern #1.
//! Dispatch resolves handlers by longest prefix match.

/// C's signature model — the read recipe and `system/signature:keep`. See
/// [`signature`]. (S-10's bind choke point, `signature_bind`, is deleted with
/// the three rules C removed.)
pub mod signature;
pub use signature::{
    any_signature_verifies, load_at_pointer, load_identity_for_peer_id,
    load_pointer_signed_by_peer_id, parse_keep_request, pointer_signature_verifies,
    signature_bytes, signature_verifies, signer_signed, verifiable_key_type, verifies_under,
    verify_keep_request, KeepRefusal, KeepRequest, Kept,
};
pub use signature::{
    keep_ahead_async, keep_chain_async, keep_signature_async, keep_with_identity_async,
    store_kept_async,
};
/// The `deferred` proposal's frame budget, one rule for every bulk responder.
pub mod response_budget;
pub use response_budget::{
    included_entry_cost, Placement, CODE_ENTITY_TOO_LARGE, DEFAULT_RESPONSE_FRAME_BUDGET,
    HASH_LIST_ENTRY_COST,
};
/// S-7's *"every operation that revokes writes a marker"* — see [`revoke_marker`].
pub mod revoke_marker;
pub use revoke_marker::{load_earliest_chain_expiry, write_revocation_marker_async};
pub mod issuance_record;
pub use issuance_record::{
    drop_issuance_record_async, holds_issuance_record_async, holds_issuance_record_via,
    record_issuance_async, refused_as_store_error, store_refusal, store_refusal_result,
    sweep_expired_issuance_records_async, write_refusal_result, IssuanceSweep,
    STATUS_INSUFFICIENT_STORAGE,
};
// ⛔ **`seam_mint` is DELETED — revision 11 withdrew the seam rule**
// (`entity-core-protocol` `42ee763`). What bounds a mint now is S-15: the
// **caller's presented capability**, not the handler name the grants mention.
// See `mint_bound::within_caller` for the replacement.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use entity_capability::{CapabilityToken, ServeBound};
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};
use entity_types::TYPE_ERROR;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Status codes (§3.3)
// ---------------------------------------------------------------------------

pub const STATUS_OK: u32 = 200;
/// Accepted — completion is asynchronous, observed elsewhere (inbox delivery).
/// EXTENSION-INBOX §7.1 owns the inbox-ack semantics. V7 v7.46 does not list
/// 202 in its core status table.
pub const STATUS_ACCEPTED: u32 = 202;
pub const STATUS_MULTI_STATUS: u32 = 207;
pub const STATUS_REDIRECT: u32 = 303;
pub const STATUS_BAD_REQUEST: u32 = 400;
pub const STATUS_AUTH_FAILED: u32 = 401;
pub const STATUS_FORBIDDEN: u32 = 403;
pub const STATUS_NOT_FOUND: u32 = 404;
pub const STATUS_CONFLICT: u32 = 409;
/// Inbound envelope exceeds the peer's configured maximum size — §4.10(a)'s
/// `payload_too_large`, and a §4.11 **pre-admission refusal**: the peer MUST
/// put this on the wire before any close, because the caller cannot otherwise
/// distinguish "shrink your payload" from a network fault (0.8.2.25).
pub const STATUS_PAYLOAD_TOO_LARGE: u32 = 413;
pub const STATUS_RATE_LIMITED: u32 = 429;
pub const STATUS_INTERNAL_ERROR: u32 = 500;
pub const STATUS_NOT_SUPPORTED: u32 = 501;
pub const STATUS_BAD_GATEWAY: u32 = 502;
pub const STATUS_UNAVAILABLE: u32 = 503;

// ---------------------------------------------------------------------------
// ExecuteFn — handler-to-handler dispatch (§6.8)
// ---------------------------------------------------------------------------

/// Options for handler-to-handler dispatch via ExecuteFn.
#[derive(Debug, Clone, Default)]
pub struct ExecuteOptions {
    /// Override resource target for the child dispatch.
    pub resource: Option<entity_capability::ResourceTarget>,
    /// Override capability entity for Level 1 check.
    pub capability: Option<Entity>,
    /// Delivery specification for continuation routing.
    pub deliver_to: Option<DeliverySpec>,
    /// Override request_id for the child context. Absent ⇒ a freshly
    /// generated `internal-{random}`.
    ///
    /// This defaulted to the literal `"internal"` until ruling 9 / F1: a
    /// CONSTANT SENTINEL IS NOT CONFORMANT as a `{step_index}` coordinate,
    /// and every handler-to-handler dispatch in the workspace shared that one
    /// name, so all their markers collided at `.../{chain}/internal/`. A
    /// caller that can name its dispatch better still should.
    pub request_id: Option<String>,
    /// Override bounds for the child dispatch. If absent, parent bounds are
    /// inherited and TTL is decremented (§5.9 bounds propagation).
    pub bounds: Option<Bounds>,
    /// Explicit authority-chain entities to carry in the outbound EXECUTE's
    /// envelope `included` set (the §6.13(b) seam). Use this when the chain
    /// rides **in-band** (e.g. GUIDE-CONFORMANCE §7a.2a, where the granter
    /// identity + capability signature arrive nested in params) rather than
    /// in the local store. The dispatcher resolves the §4.3 bundle against
    /// these entities *before* its own content store, so an in-band chain
    /// satisfies the bundle-completeness MUST it would otherwise fail
    /// (`chain_unreachable`). This is the Rust analog of Go's
    /// `WithIncludedChain`. Default empty: ordinary dispatch is unchanged.
    pub included: Vec<Entity>,
    /// Marks this dispatch as a **reactive delivery trigger**
    /// (PROPOSAL-CONTINUATION-STANDING-MODEL §3, standing-model O1). Set by a
    /// delivery mechanism — the inbox route, a subscription poke — when it
    /// advances a standing continuation as a consequence of a *delivered*
    /// event, so the classification is **declared in-band by the deliverer**
    /// rather than inferred from caller identity / cap shape (the inference Go
    /// pins as the seam that springs apart cross-peer). The Rust analog of Go's
    /// `ExecuteOpts.ReactiveTrigger`. Per-dispatch, **not inherited**: it tags
    /// only the one advance the deliverer initiated, never the continuation's
    /// onward chain. Default false: a bare `advance` EXECUTE (administrative
    /// invoke) never sets it. Rust already advances under the continuation's
    /// own `dispatch_capability` with no advance-time caller-cap check (caps are
    /// enforced at the dispatch seam), so this is the convergence signal, not a
    /// gate — see `docs/status/ROUTING-2026-07-18-*`.
    pub reactive_trigger: bool,
}

/// Delivery specification (target URI + operation for forwarding results).
#[derive(Debug, Clone)]
pub struct DeliverySpec {
    pub uri: String,
    pub operation: String,
}

/// Execution bounds for an operation (§3.11, §5.9).
///
/// Bounds travel with operations through the system. TTL decrements at each
/// dispatch hop. chain_id is inherited (correlates writes across a handler chain).
/// visited is appended on remote dispatch (cycle detection).
#[derive(Debug, Clone, Default)]
pub struct Bounds {
    pub ttl: Option<u64>,
    pub budget: Option<u64>,
    pub cascade_depth: Option<u64>,
    /// Causal continuation-advancement chain depth (§3.9 / §3.11,
    /// PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION). A non-negative counter that
    /// rides in `system/bounds` on the wire and is **inherited across the peer
    /// boundary** — exactly as `cascade_depth` is — so a cross-peer advancement
    /// chain (A→B→A→…) is globally bounded rather than reset each hop. The
    /// continuation advance dispatch inherits and `+1`s this on a causal
    /// advancement (§3.6 step 6) and roots it fresh on a standing continuation's
    /// external re-fire (§5). TTL/budget refill does **not** reset it (§6.2).
    /// Distinct from the capability authority-chain depth
    /// (`ProtocolError::ChainTooDeep`); that is a different axis.
    pub chain_depth: Option<u64>,
    pub chain_id: Option<String>,
    pub parent_chain_id: Option<String>,
    pub visited: Vec<String>,
}

impl Bounds {
    /// Decrement TTL by 1. Returns Err if TTL was already 0 (ttl_exhausted).
    /// All other fields are inherited unchanged.
    pub fn decrement(&self) -> Result<Self, HandlerError> {
        let mut child = self.clone();
        if let Some(ttl) = child.ttl {
            if ttl == 0 {
                return Err(HandlerError::Internal("ttl_exhausted".to_string()));
            }
            child.ttl = Some(ttl - 1);
        }
        Ok(child)
    }
}

/// Handler-to-handler dispatch function.
///
/// Signature: (handler_path, operation, params, options) -> result.
/// On native, futures are Send (tokio multi-threaded). On WASM, !Send (single-threaded).
#[cfg(not(target_arch = "wasm32"))]
pub type ExecuteFn = Arc<
    dyn Fn(
            String,
            String,
            Entity,
            ExecuteOptions,
        ) -> Pin<Box<dyn Future<Output = Result<HandlerResult, HandlerError>> + Send>>
        + Send
        + Sync,
>;

#[cfg(target_arch = "wasm32")]
pub type ExecuteFn = Arc<
    dyn Fn(
        String,
        String,
        Entity,
        ExecuteOptions,
    ) -> Pin<Box<dyn Future<Output = Result<HandlerResult, HandlerError>>>>,
>;

/// **Carried admission's dispatch** (`EXTENSION-INBOX` §3.2a step 5): run a
/// carried EXECUTE — `root` the request, `included` what its references
/// resolve in — as its author's request, verified as the core verifies a
/// carried request (`ENTITY-CORE-PROTOCOL` §4.2a, §5.2's whole order), its
/// response delivered by its own `deliver_to`, **a refusal included**. Returns
/// the status the dispatch answered, which nobody but a log reads: the
/// depositor is answered by steps 1–4 and never by this.
///
/// ⛔ **Set by the dispatcher, never by a handler, and never a second verify
/// path.** The closure IS the dispatcher's request verification reached from
/// inside a handler, which is why it rides the context rather than the
/// handler's constructor: a handler holding it could be built without one and
/// file a carried request it was asked to execute (`R-RELAY-TERM-1`).
#[cfg(not(target_arch = "wasm32"))]
pub type AdmitCarriedFn =
    Arc<dyn Fn(entity_entity::Envelope) -> Pin<Box<dyn Future<Output = u32> + Send>> + Send + Sync>;

#[cfg(target_arch = "wasm32")]
pub type AdmitCarriedFn =
    Arc<dyn Fn(entity_entity::Envelope) -> Pin<Box<dyn Future<Output = u32>>>>;

// ---------------------------------------------------------------------------
// Handler trait
// ---------------------------------------------------------------------------

/// A handler processes operations for a given pattern.
///
/// Handlers are async and receive a context with all spec-defined information.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait Handler: Send + Sync {
    /// Handle an operation, returning a result entity or error.
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError>;

    /// The handler's pattern (e.g., "system/tree").
    fn pattern(&self) -> &str;

    /// The handler's name.
    fn name(&self) -> &str;

    /// Operations this handler supports.
    fn operations(&self) -> &[&str];

    /// ⛔ **S-13 — the `constraints` keys this handler ENFORCES `[MUST]`**
    /// (post-`0.8.3.25`; §5.6, §6.13's `constraint_keys`).
    ///
    /// A `constraints` key the target handler does not declare makes that
    /// grant entry unreadable *for that handler*, so `check_permission` skips
    /// it and tries the next. **Absent means none**, which is the default
    /// here and correct for every handler that reads no constraints.
    ///
    /// ⚠ **This exists because the tree manifest is not always there, and the
    /// gap was measured.** S-13 says *"the dispatcher reads it from the stored
    /// `system/handler`"* — and a **compiled** built-in resolved from the
    /// registry has no tree manifest at all (`ResolvedHandler::manifest` is
    /// `None` for a registry-only resolution). So the declaration came back
    /// empty for `system/query`, whose `max_results` and `type_scope` it has
    /// always enforced, and four `entity-core-go` rows went red:
    /// `query.deleg_add_constraint_key` (*"adding constraint key should be
    /// valid"*, 403), `deleg_narrowed_ops_find`, `deleg_remove_allowance` and
    /// `deleg_max_results_enforced`.
    ///
    /// **A compiled declaration satisfies S-13's rule for the same reason the
    /// stored one does: neither is caller-supplied.** What the rule forbids is
    /// reading the declaration out of a manifest *in the request*, which would
    /// let a caller declare its own keys enforced. The dispatcher takes the
    /// **union** of this and the stored manifest's: both are the peer's own
    /// statement, they should agree, and a union fails toward availability
    /// rather than silently narrowing a grant a handler does honour.
    ///
    /// ⚠ **If you add a `constraints.get("…")` read, add the key here in the
    /// same edit** — a key enforced and not declared makes every grant
    /// carrying it unusable at this handler, and the symptom is a `403` on a
    /// capability that looks correct.
    fn constraint_keys(&self) -> &[&str] {
        &[]
    }

    /// ⛔ **S-13 rev 6 — a constraint value is FAIL-CLOSED ALL THE WAY DOWN
    /// `[MUST]`.**
    ///
    /// > *"A handler that declares a key whose value is **structured** declares
    /// > that it understands **every field** of that value. A field inside it
    /// > that the handler does not understand makes the entry unreadable for
    /// > that handler, exactly as an undeclared key does. **Only the handler
    /// > knows the value's shape, so the handler applies this rule.**"*
    ///
    /// Return `false` for a value carrying a field this handler cannot
    /// enforce; the dispatcher then **skips that grant entry** and tries the
    /// next, exactly as it does for an undeclared key — skip, not deny, because
    /// *"grant entries are a union"*.
    ///
    /// ⚠ **The default is `true`, and that is correct only because a handler
    /// that declares no keys is never asked.** The dispatcher calls this only
    /// for keys in [`Self::constraint_keys`], so a handler with a **scalar**
    /// value (`max_results`) needs no override and a handler with a structured
    /// one owes exactly one: `system/compute`'s value is a map and
    /// `type_scope`'s is an id-scope, and *"an unknown field inside either
    /// failed open at every seat that checked only the outer keys."*
    fn constraint_value_understood(&self, _key: &str, _value: &ciborium::Value) -> bool {
        true
    }

    /// ⛔ **What this handler's own grant reaches — and `None` now means
    /// NOTHING, not everything `[MUST]`** (revision 14's S-15: *"Every handler,
    /// the peer's built-ins included, receives exactly the scope it declares; a
    /// handler that declares none is the landed pure-functional handler, and its
    /// serve bound admits nothing."*).
    ///
    /// ⚠ **THE MEANING OF `None` INVERTED HERE and the signature did not
    /// change.** It used to mean *"the default wildcard scope"*
    /// (`unrestricted_handler_scope`: all handlers, all operations, `/*/*`). It
    /// now means an **empty** grant. A handler that relied on the default and
    /// still returns `None` compiles, dispatches, and is refused at its first
    /// impure operation — which is exactly the class `AGENTS.md` records as the
    /// expensive half, so the inversion is named here rather than left to the
    /// call sites.
    ///
    /// What this grant is read for, and it is only ever these two things:
    /// **the authority for a sub-dispatch this handler makes**, and — when
    /// [`Self::max_scope`] is absent — **its serve bound** (§6.3).
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        None
    }

    /// ⛔ **The compiled analogue of the manifest's `max_scope` — a handler's
    /// serve bound when it serves caller-directed paths** (§6.3; revision 14's
    /// S-15 and §5's §6.8 edit).
    ///
    /// ⚠ **A COMPILED BUILT-IN HAS NO STORED MANIFEST TO READ `max_scope`
    /// FROM, and that is why this exists.** This is the same gap S-13 had with
    /// `constraint_keys` — the item's text says *"the stored `system/handler`"*
    /// and a registry-resolved built-in has none, which reddened four
    /// `query.deleg_*` rows on grants that were entirely correct (our `GO-S3`
    /// to go and py). Revision 14 says it the right way for both: *"it ships
    /// with the handler's code — for `register`, the stored `system/handler`;
    /// for a built-in, the peer's own declaration."*
    ///
    /// ⭐ **Declare this, not a wide `internal_scope`, when a handler serves
    /// paths its CALLER names.** The two answer different questions, and
    /// conflating them is the trap keystone caught two of its five builders in:
    /// giving `system/tree` a `/*/*` **own grant** re-creates the whole-store
    /// grant under a declared name. *"The tree needs a serve bound, not
    /// authority."*
    ///
    /// `None` falls back to the own grant, which under revision 14 is the
    /// *empty* grant for a handler that declares neither — and an empty serve
    /// bound admits nothing (§6.8, ruled as our `RZ-J` at revision 6).
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        None
    }
}

// ---------------------------------------------------------------------------
// Dispatcher trait (SDK-EXTENSION-OPERATIONS §11 Amendment A)
// ---------------------------------------------------------------------------

/// The dispatch contract both `PeerContext` (outer-caller / cross-peer) and
/// handler-internal dispatch sites satisfy.
///
/// Per SDK-EXTENSION-OPERATIONS §11 Amendment A: `content::ensure_closure`
/// (and any future SDK-level sequencer over `system/content:get`) takes a
/// `&dyn Dispatcher` so the §7.2 closure-fetch algorithm lives once. Both
/// shapes ride the same cap-checked dispatch chain — handler-internal calls
/// go through the handler's `internal_scope` grant; outer calls go through
/// the caller's grant. No privilege amplification, per V7 §6.8 v7.49.
///
/// Built-in dispatcher impls in this crate:
///
/// - [`HandlerContextDispatcher`] — wraps a [`HandlerContext`] for
///   handler-internal sub-dispatch. URIs target the local peer.
/// - [`PeerAimedDispatcher`] — wraps a [`HandlerContext`] for
///   handler-to-cross-peer dispatch. Every URI is rewritten to
///   `entity://{source_peer_id}/{handler}` before forwarding.
///
/// Outer callers (`bindings/sdk::PeerContext`) implement `Dispatcher`
/// directly. See `bindings/sdk` for that impl.
#[cfg(not(target_arch = "wasm32"))]
#[async_trait]
pub trait Dispatcher: Send + Sync {
    /// Dispatch an EXECUTE against `handler` / `operation` with `params`.
    /// `opts` carries the resource (path-as-resource per V7 §3.2), an
    /// optional capability override, delivery spec, request_id, and bounds.
    async fn execute(
        &self,
        handler: &str,
        operation: &str,
        params: Entity,
        opts: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError>;
}

/// WASM variant — no `Send + Sync` bounds since the single-threaded
/// runtime doesn't require them and `ExecuteFn` itself is `!Send`.
#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
pub trait Dispatcher {
    async fn execute(
        &self,
        handler: &str,
        operation: &str,
        params: Entity,
        opts: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError>;
}

/// Adapter from [`HandlerContext`] to [`Dispatcher`] for handler-internal
/// sub-dispatch. The handler's `internal_scope` grant gates each sub-dispatch
/// per V7 §6.8 v7.49 (propagated caller capability is NOT a dispatch gate).
///
/// Constructed by [`HandlerContext::dispatcher`]; callers typically take
/// `&dyn Dispatcher` so impls can be swapped for testing.
pub struct HandlerContextDispatcher<'a> {
    execute_fn: &'a ExecuteFn,
}

impl<'a> HandlerContextDispatcher<'a> {
    /// Borrow the dispatch closure off a `HandlerContext`. Returns `None`
    /// when the context was assembled without an `execute_fn` (e.g., a
    /// unit-test stub for a non-dispatching handler).
    pub fn new(ctx: &'a HandlerContext) -> Option<Self> {
        ctx.execute_fn.as_ref().map(|f| Self { execute_fn: f })
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl<'a> Dispatcher for HandlerContextDispatcher<'a> {
    async fn execute(
        &self,
        handler: &str,
        operation: &str,
        params: Entity,
        opts: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError> {
        (self.execute_fn)(handler.to_string(), operation.to_string(), params, opts).await
    }
}

/// Adapter from [`HandlerContext`] to [`Dispatcher`] for handler-driven
/// cross-peer dispatch. Every EXECUTE the wrapped handler issues is
/// rewritten to target `entity://{source_peer_id}/{handler}` before
/// forwarding through the underlying `execute_fn`.
///
/// Returned by `content::at_peer` per SDK-EXTENSION-OPERATIONS §11.
/// The namespace argument to [`Dispatcher::execute`] callers (e.g.,
/// `content::ensure_closure`) stays a pure cap-scope concept; peer
/// authority is this Dispatcher's concern.
pub struct PeerAimedDispatcher<'a> {
    execute_fn: &'a ExecuteFn,
    source_peer_id: String,
}

impl<'a> PeerAimedDispatcher<'a> {
    /// Build a peer-aimed dispatcher from a `HandlerContext` + target peer.
    /// Returns `None` when the context lacks an `execute_fn`.
    pub fn new(ctx: &'a HandlerContext, source_peer_id: impl Into<String>) -> Option<Self> {
        ctx.execute_fn.as_ref().map(|f| Self {
            execute_fn: f,
            source_peer_id: source_peer_id.into(),
        })
    }

    fn qualify(&self, handler: &str) -> String {
        // Don't re-wrap a URI that already carries an authority.
        if handler.starts_with("entity://") {
            return handler.to_string();
        }
        let trimmed = handler.trim_start_matches('/');
        format!("entity://{}/{}", self.source_peer_id, trimmed)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl<'a> Dispatcher for PeerAimedDispatcher<'a> {
    async fn execute(
        &self,
        handler: &str,
        operation: &str,
        params: Entity,
        opts: ExecuteOptions,
    ) -> Result<HandlerResult, HandlerError> {
        let qualified = self.qualify(handler);
        (self.execute_fn)(qualified, operation.to_string(), params, opts).await
    }
}

// ---------------------------------------------------------------------------
// HandlerContext (§6.8 — the reviewed ceiling)
// ---------------------------------------------------------------------------

/// Execution context provided to handlers at dispatch time.
///
/// Contains the spec-defined inputs (§6.8) plus dispatch/capability/bounds
/// support fields. The field count is a reviewed ceiling per CLAUDE.md
/// anti-pattern #1 — every field below should trace to either (a) a spec
/// requirement, (b) a dispatch necessity, (c) capability/bounds plumbing, or
/// (d) an explicitly justified extension-support hook. Reject convenience
/// additions; if an extension needs more, find a side channel.
///
/// ⚠ **The ceiling is a NUMBER and it has drifted; say the real one.** This
/// doc read *"16 fields"* while the struct carried 19, and a stated ceiling
/// that is already exceeded authorizes the next addition by default. It is 23
/// now: `principal_capability` and `serve_bound` are §6.8 row 1's two
/// authorities (0.8.3.1 / 0.8.3.3 names `ctx.serve_bound` explicitly),
/// `peer_root` is §6.8's third dispatch row, which `is_external` cannot
/// express, and `admit_carried` is `EXTENSION-INBOX` §3.2a step 5's dispatch.
/// Each traces to (a). **Update this number when you add a field, or
/// delete the sentence** — a ceiling nobody maintains is not a ceiling.
pub struct HandlerContext {
    /// The handler's own capability grant.
    pub handler_grant: Option<CapabilityToken>,
    /// The caller's verified capability token.
    ///
    /// ⚠ **This field is ATTRIBUTION on every dispatch but the inbound wire
    /// one, and §6.8 row 1 does not read it** — use [`Self::principal_capability`].
    /// `make_execute_fn` propagates this value *unchanged* down a whole
    /// sub-dispatch chain so history transitions record the original external
    /// caller; measured in this tree as an inbox deliver token
    /// (`handlers:[system/inbox]`, `operations:[receive]`) arriving at
    /// `system/tree:put` four hops after the delivery that minted it. §6.8:
    /// *"the principal's capability … never a propagated one."*
    pub caller_capability: Option<CapabilityToken>,
    /// §6.8 **row 1's principal** — the authority an access *exercises* when it
    /// serves a principal's request (0.8.3.1).
    ///
    /// Either the live caller's **verified** capability (inbound wire dispatch)
    /// or a **standing** capability a principal armed for this handler — a
    /// continuation's `dispatch_capability`, an installation grant — threaded
    /// in through [`ExecuteOptions::capability`] on an in-process dispatch.
    ///
    /// ⛔ **Set per dispatch, never inherited.** That is the whole difference
    /// between this field and [`Self::caller_capability`], and it is what makes
    /// *"never a propagated one"* a property of the producer rather than a rule
    /// each consumer has to remember. `None` means this access serves no
    /// principal, which is §6.8 **row 2** — authorized by the executing
    /// handler's own grant, and only that.
    pub principal_capability: Option<CapabilityToken>,
    /// §6.8 **row 1's ceiling** — `ctx.serve_bound` (0.8.3.3): the manifest's
    /// `max_scope` when the handler declares one, else the handler's own grant
    /// (§6.3 `serve_bound`, 0.8.3.2).
    ///
    /// **Never absent in production**, because the own grant is mandatory at
    /// every dispatch (§6.8 dispatch-time grant validation; 0.8.3.13 is
    /// enforced in `connection.rs` at both seams) — so the default is always
    /// present and *"Both MUST pass"* always binds. `None` here means the
    /// context was assembled without a dispatcher, and row 1 **denies** on it:
    /// a missing ceiling is not an absent question.
    pub serve_bound: Option<ServeBound>,
    /// The EXECUTE entity (full request).
    pub execute: Entity,
    /// The params entity extracted from the EXECUTE (§3.4).
    /// Handlers decode `params.data` for their specific fields.
    pub params: Entity,
    /// The matched handler pattern prefix.
    pub pattern: String,
    /// URI portion after the pattern.
    pub suffix: String,
    /// Resource target from EXECUTE (may be None).
    pub resource_target: Option<entity_capability::ResourceTarget>,
    /// Author identity hash.
    pub author: Option<Hash>,
    /// Base58 peer-id of the **authenticated connection peer** that delivered
    /// this EXECUTE — distinct from `author` (who *signed* the inner request).
    /// Populated from the connection's verified `remote_peer_id` for inbound
    /// wire dispatch; `None` for in-process / internal sub-dispatches. RELAY
    /// §2.2 uses this for `put_by` placement-identity: on a cross-peer relay
    /// dispatch the placer is the connecting peer, not the wire-author.
    pub session_peer_id: Option<String>,
    /// Request ID for correlation.
    pub request_id: String,
    /// The operation name from the EXECUTE message.
    pub operation: String,
    /// Handler-to-handler dispatch function (set by connection dispatcher).
    pub execute_fn: Option<ExecuteFn>,
    /// Entities included in the envelope (hash → entity).
    pub included: HashMap<Hash, Entity>,
    /// The specific grant entry that authorized this request.
    /// Handlers needing grant-level constraints (e.g., query handler)
    /// inspect this to access `constraints` field.
    pub matching_grant: Option<entity_capability::GrantEntry>,
    /// Content hash of the caller's capability token entity.
    /// Used by extensions (e.g., history) to record authorization provenance.
    pub capability_hash: Option<Hash>,
    /// Content hash of the handler's own grant entity (from `system/capability/grants/{pattern}`).
    /// Available for per-write capability selection (§6.8 write authorization).
    pub handler_grant_hash: Option<Hash>,
    /// Execution bounds — TTL, budget, chain_id, visited (§5.9).
    /// chain_id correlates writes across a handler chain.
    pub bounds: Option<Bounds>,
    /// True when this dispatch originated from an inbound wire EXECUTE
    /// (cross-peer request); false for locally-initiated requests and
    /// internal sub-dispatches. Used by receiver-local ops to refuse
    /// cross-peer invocation per PROPOSAL-CONVERGENT-MIRRORING §2.3 D4
    /// (the receiver-local reconcile contract's MUST guard). The reads-
    /// local-state ops (e.g., `revision:fetch-diff`, future `tree:mirror`)
    /// reject with 400 `invalid_dispatch` when this is true, since they
    /// would otherwise read the executor's local state on behalf of a
    /// remote caller — the trap that sank the original
    /// PROPOSAL-REVISION-DIFF-SINCE-LOCAL-HEAD POC.
    pub is_external: bool,
    /// True when the peer itself originated this dispatch — §6.8's third row,
    /// *"a peer-root dispatch: the peer acting as tree owner → **no check.**"*
    ///
    /// ⛔ **This is the THIRD state, named rather than inferred.** `is_external`
    /// is one bit over three dispatch kinds — inbound wire, in-process
    /// sub-dispatch, peer-root — and every §6.8 row keys on a different split
    /// of them, so `!is_external` had to mean *"sub-dispatch"* in one place and
    /// *"tree owner, skip the check"* in another. Those are opposite answers
    /// from one predicate, which this repo has already paid for once
    /// (`DispatchCeiling::{PeerRoot, Handler}` exists for the same reason, at
    /// the same boundary). Set from that ceiling in `make_execute_fn`; `false`
    /// at the inbound wire seam.
    ///
    /// Checking a peer-root dispatch at Level 2 would make the handler-level
    /// check **stricter than the dispatch-level one for the same dispatch** —
    /// `check_permission`'s resource dimension already short-circuits on
    /// `DispatchCeiling::PeerRoot` — which is what §6.8 forbids by giving the
    /// row no check at all.
    pub peer_root: bool,
    /// True when this advance was reached as a **reactive delivery trigger**
    /// (PROPOSAL-CONTINUATION-STANDING-MODEL §3, standing-model O1) — a
    /// delivery mechanism (inbox route / subscription poke) advancing a
    /// standing continuation as a consequence of a delivered event, set via
    /// [`ExecuteOptions::reactive_trigger`] and threaded through the dispatch
    /// seam (mirrors `is_external`). A bare `advance` EXECUTE
    /// (administrative invoke) leaves it false. This is the **declared** O1
    /// signal — the delivery mechanism knows it is doing reactive routing and
    /// says so in-band, rather than an impl inferring it from the dispatch
    /// path. Per-dispatch, not inherited onto the continuation's onward chain.
    pub reactive_trigger: bool,
    /// Carried admission's dispatch ([`AdmitCarriedFn`]) — `EXTENSION-INBOX`
    /// §3.2a step 5, the one hook a handler has into the dispatcher's request
    /// verification. Set by the dispatcher at both of its context-building
    /// roads (the inbound wire and the in-process sub-dispatch), so a carried
    /// request deposited by either is executed by the same verification.
    /// `None` on a context assembled without a dispatcher, where `receive`
    /// refuses a carried request rather than filing it. Traces to (a):
    /// `EXTENSION-INBOX` §9.1 *MUST Implement*.
    pub admit_carried: Option<AdmitCarriedFn>,
    // ⛔ **`case_b_revoke` is DELETED — revision 12 withdrew S-7 case (b).**
    //
    // ⭐ **The argument FOR the field was right and is worth keeping as a
    // rule.** It carried a verdict `verify_request` had already established
    // across a layer boundary, rather than letting the handler re-derive it:
    // *"the handler could re-run the chain predicate — and then the rule would
    // have two implementations that agree by coincidence."* **When a lower
    // layer decides something an upper layer needs, carry the bit.** That
    // generalizes past case (b), and it is the same lesson the deleted gate at
    // `handler_authorized` in `core/peer` records from the other side.
}

/// The one body of [`HandlerContext::supplied`] and [`WriterSnapshot::supplied`].
fn supplied_in<'a>(included: &'a HashMap<Hash, Entity>, h: &Hash) -> Option<&'a Entity> {
    included
        .get(h)
        .filter(|e| e.content_hash == *h && e.validate().is_ok())
}

/// The one body of §6.8 row 1 for one access, for a live request
/// ([`HandlerContext::check_caller_path_under`]) and for a write judged later
/// ([`WriterSnapshot::check_caller_path_under`]). `granter` resolves the
/// principal's granter to a peer id.
#[allow(clippy::too_many_arguments)]
fn row1_check(
    operation: &str,
    path: &str,
    principal: Option<&CapabilityToken>,
    granter: impl FnOnce(&CapabilityToken) -> Option<String>,
    handler_pattern: &str,
    local_peer_id: &str,
    ceiling: Option<&ServeBound>,
) -> Result<(), Row1Refusal> {
    // §6.3: *"if authority is null or not decodable as a capability: return
    // DENY"* (0.8.3.17). An access classified as caller-serving that has no
    // principal is not an access with nothing to check — it is one whose
    // principal is absent, and an absent authority has no grants.
    let Some(principal) = principal else {
        return Err(Row1Refusal::NoPrincipal);
    };
    // The ceiling is *"never absent"* (§6.8, 0.8.3.2) because the own grant
    // is mandatory at dispatch. A context without one was not assembled by a
    // dispatcher, and guessing a permissive default here is how a ceiling
    // becomes decoration.
    let Some(ceiling) = ceiling else {
        return Err(Row1Refusal::NoCeiling);
    };
    // PR-8: the principal's `resources` patterns canonicalize against its
    // OWN granter, resolved from the envelope. Fail closed — a granter we
    // cannot resolve is a frame we cannot compute, and guessing `local` is
    // the V1' escalation.
    let Some(granter_peer_id) = granter(principal) else {
        return Err(Row1Refusal::UnresolvableGranter);
    };
    if entity_capability::check_caller_path(
        operation,
        path,
        principal,
        ceiling,
        handler_pattern,
        local_peer_id,
        &granter_peer_id,
    ) {
        Ok(())
    } else {
        Err(Row1Refusal::Denied)
    }
}

/// ⛔ **The writer of a tree binding, as a consumer that runs AFTER the
/// request judges them** (binding-admission Amendment 4 §16.1): the
/// reverse write admits a blob *"for the principal whose tree write placed
/// the binding"* — supplied in that write, or readable by that principal.
///
/// Taken by [`WriterSnapshot::of`] when the write is made, and carried on
/// [`entity_store::ExecutionContext::writer`]. **Everything it needs is
/// resolved then** — the principal's granter frame included — because a
/// carried capability and a carried supply are persisted nowhere, so a
/// consumer could not look either up later.
#[derive(Debug, Clone)]
pub struct WriterSnapshot {
    principal: Option<CapabilityToken>,
    granter_peer_id: Option<String>,
    peer_root: bool,
    included: HashMap<Hash, Entity>,
}

impl WriterSnapshot {
    /// The writer of the request `ctx` serves.
    pub fn of(ctx: &HandlerContext, local_peer_id: &str) -> Self {
        let granter_peer_id = ctx.principal_capability.as_ref().and_then(|p| {
            entity_capability::resolve_granter_peer_id(&p.granter, local_peer_id, |h| {
                ctx.included.get(h)
            })
        });
        Self {
            principal: ctx.principal_capability.clone(),
            granter_peer_id,
            peer_root: ctx.peer_root,
            included: ctx.included.clone(),
        }
    }

    /// §6.8 row 3: the peer itself wrote — no check.
    pub fn peer_root(&self) -> bool {
        self.peer_root
    }

    /// What [`HandlerContext::supplied`] answered for the write.
    pub fn supplied(&self, h: &Hash) -> Option<&Entity> {
        supplied_in(&self.included, h)
    }

    /// What [`HandlerContext::check_caller_path_under`] answered for the
    /// write. ⛔ A writer serving no principal is [`Row1Refusal::NoPrincipal`].
    pub fn check_caller_path_under(
        &self,
        operation: &str,
        path: &str,
        handler_pattern: &str,
        local_peer_id: &str,
        ceiling: Option<&ServeBound>,
    ) -> Result<(), Row1Refusal> {
        row1_check(
            operation,
            path,
            self.principal.as_ref(),
            |_| self.granter_peer_id.clone(),
            handler_pattern,
            local_peer_id,
            ceiling,
        )
    }
}

/// Why a §6.8 Level-2 path check refused.
///
/// All five are **403 `capability_denied`** on the wire — §6.8 gives the
/// principal half and the ceiling half the same refusal, because *"a bound
/// confers nothing"* and distinguishing them would tell a caller the handler's
/// declared reach. The variants exist for the log line and for the test that
/// has to show which half of row 1 it reddened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row1Refusal {
    /// The access serves a principal and there is none (0.8.3.17: an absent
    /// authority has no grants).
    NoPrincipal,
    /// `ctx.serve_bound` absent — the context was not assembled by a
    /// dispatcher. *"Never absent"* is a MUST, so its absence denies.
    NoCeiling,
    /// Row 2 with no `ctx.handler_grant` — 0.8.3.13 refuses dispatch before
    /// this is reachable in production.
    NoHandlerGrant,
    /// The principal's granter does not resolve to a peer id, so PR-8's frame
    /// cannot be computed.
    UnresolvableGranter,
    /// The authorities were evaluated and one of them said no.
    Denied,
}

impl Row1Refusal {
    /// The sentence that goes in the error entity's `message`. Deliberately
    /// does **not** say which half of row 1 refused.
    pub fn message(&self) -> &'static str {
        match self {
            Self::NoPrincipal => {
                "this access exercises a principal's authority and no principal \
                 capability is present — an absent authority has no grants \
                 (§6.3; 0.8.3.17)"
            }
            Self::NoCeiling => {
                "no serve bound on the handler execution context — §6.8 row 1's \
                 ceiling is never absent (0.8.3.2), so its absence denies"
            }
            Self::NoHandlerGrant => {
                "the executing handler holds no grant — an own-behalf access is \
                 authorized by that grant and only that (§6.8 row 2)"
            }
            Self::UnresolvableGranter => {
                "capability granter is unresolvable — cannot evaluate path scope"
            }
            Self::Denied => "insufficient capability for path",
        }
    }
}

impl HandlerContext {
    /// §6.8 **row 1** for ONE access — *"both MUST pass"* `[MUST]` (§6.3
    /// `check_caller_path`; 0.8.3.1, ceiling 0.8.3.2).
    ///
    /// ⛔ **The ROW is the caller's decision, not this function's.** §6.8
    /// selects the authority by *what the access is for* — whether it serves a
    /// live caller's request — and *"the dispatcher cannot derive the row"*
    /// (arch, `ROUTING-2026-10-01-f` §3). So this method does not classify: a
    /// site calls it **because the site has decided its access is
    /// caller-serving**, and a site whose access is on the handler's own behalf
    /// calls [`Self::check_own_behalf_path`] instead.
    ///
    /// ⚠ **Do not hoist this into a shared path-check helper.** `entity-core-go`
    /// did exactly that and its conformance gate caught it: a blanket ceiling
    /// inside a shared `CheckPathCapability` broke `registry:pin-bindings`,
    /// which is a caller-**entitlement** gate — the "operation" is a permission
    /// *name* the registry never performs — not a row-1 path access. Two more of
    /// the same shape exist in this tree and are left alone deliberately:
    /// `extensions/content`'s `ingest` namespace gate (the real write is the
    /// downstream `tree:put`) and `core/peer/src/http_live/scope.rs` (the
    /// published `serve_scope` cap **is** the authority — there is no
    /// caller/handler pair to intersect). **A shared helper cannot decide the
    /// row; the call site must.**
    ///
    /// `handler_pattern` is the handler that **owns** the operation, never the
    /// one running the check (§6.3's frame rule, 0.8.2.23) — a tree read
    /// authorized from the history surface passes `system/tree`.
    pub fn check_caller_path(
        &self,
        operation: &str,
        path: &str,
        handler_pattern: &str,
        local_peer_id: &str,
    ) -> Result<(), Row1Refusal> {
        self.check_caller_path_under(
            operation,
            path,
            handler_pattern,
            local_peer_id,
            self.serve_bound.as_ref(),
        )
    }

    /// [`Self::check_caller_path`] under the ceiling of **the handler that owns
    /// the read**, when that is not the handler running the check (§6.3's frame
    /// rule; core `-L` Amendment 5 item 3).
    ///
    /// ⛔ **For a read another handler owns, asked from this one.** A
    /// `local/files` content-mode `write` asks *"could this principal already
    /// `get` this content leaf?"*: a `system/content` read, so the ceiling is
    /// `system/content`'s serve bound. Under `local/files`' own bound (which
    /// names `system/content` exactly, never its leaves) no live caller could
    /// pass, and admission would collapse to *supplied* alone. `None` denies,
    /// as an absent `ctx.serve_bound` does.
    pub fn check_caller_path_under(
        &self,
        operation: &str,
        path: &str,
        handler_pattern: &str,
        local_peer_id: &str,
        ceiling: Option<&ServeBound>,
    ) -> Result<(), Row1Refusal> {
        row1_check(
            operation,
            path,
            self.principal_capability.as_ref(),
            |principal| {
                entity_capability::resolve_granter_peer_id(&principal.granter, local_peer_id, |h| {
                    self.included.get(h)
                })
            },
            handler_pattern,
            local_peer_id,
            ceiling,
        )
    }

    /// ⛔ **An entity this request SUPPLIED** (core `-L` §3 arm 1): carried in
    /// `included` under the hash the PEER computes. A mis-keyed or mis-stamped
    /// entry supplies nothing: the map key is only the caller's claim.
    pub fn supplied(&self, h: &Hash) -> Option<&Entity> {
        supplied_in(&self.included, h)
    }

    /// §6.8 **row 2** for ONE access — a path the handler touches **on its own
    /// behalf**, exercising no principal's authority: *"the executing handler's
    /// own grant, and only that"* `[MUST]`.
    ///
    /// One [`entity_capability::check_path_permission`] call, by definition —
    /// row 2 is the single-authority row, which is why that function stays
    /// single-authority (§6.3).
    pub fn check_own_behalf_path(
        &self,
        operation: &str,
        path: &str,
        handler_pattern: &str,
        local_peer_id: &str,
    ) -> Result<(), Row1Refusal> {
        let Some(grant) = self.handler_grant.as_ref() else {
            return Err(Row1Refusal::NoHandlerGrant);
        };
        // A handler grant is self-issued and verified `granter == local`
        // (§6.8 dispatch-time validation check 2), so its frame is local.
        if entity_capability::check_path_permission(
            operation,
            path,
            grant,
            handler_pattern,
            local_peer_id,
            local_peer_id,
        ) {
            Ok(())
        } else {
            Err(Row1Refusal::Denied)
        }
    }

    /// Start a builder with the two truly-required fields. Every dispatch
    /// site needs at minimum an EXECUTE entity and a params entity (§3.4
    /// — params is extracted from EXECUTE.data). Everything else is either
    /// optional or has a sensible default (empty string / empty map /
    /// None) — the builder applies those defaults so callers only set the
    /// fields they actually have data for.
    ///
    /// Replaces the bare struct-literal construction that previously forced
    /// every new field to churn N callsites — see CLAUDE.md anti-pattern #1.
    pub fn builder(execute: Entity, params: Entity) -> HandlerContextBuilder {
        HandlerContextBuilder {
            handler_grant: None,
            caller_capability: None,
            principal_capability: None,
            serve_bound: None,
            execute,
            params,
            pattern: String::new(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: String::new(),
            operation: String::new(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            peer_root: false,
            reactive_trigger: false,
            admit_carried: None,
        }
    }
}

/// Builder for [`HandlerContext`]. Construct with [`HandlerContext::builder`]
/// (passing the two required entities); chain setters for any optional
/// fields the dispatch site has; call `.build()` to materialize the context.
pub struct HandlerContextBuilder {
    handler_grant: Option<CapabilityToken>,
    caller_capability: Option<CapabilityToken>,
    principal_capability: Option<CapabilityToken>,
    serve_bound: Option<ServeBound>,
    execute: Entity,
    params: Entity,
    pattern: String,
    suffix: String,
    resource_target: Option<entity_capability::ResourceTarget>,
    author: Option<Hash>,
    session_peer_id: Option<String>,
    request_id: String,
    operation: String,
    execute_fn: Option<ExecuteFn>,
    included: HashMap<Hash, Entity>,
    matching_grant: Option<entity_capability::GrantEntry>,
    capability_hash: Option<Hash>,
    handler_grant_hash: Option<Hash>,
    bounds: Option<Bounds>,
    is_external: bool,
    peer_root: bool,
    reactive_trigger: bool,
    admit_carried: Option<AdmitCarriedFn>,
}

impl HandlerContextBuilder {
    pub fn handler_grant(mut self, v: CapabilityToken) -> Self {
        self.handler_grant = Some(v);
        self
    }
    /// Base58 peer-id of the authenticated connection peer (RELAY §2.2).
    pub fn session_peer_id(mut self, v: impl Into<String>) -> Self {
        self.session_peer_id = Some(v.into());
        self
    }
    pub fn caller_capability(mut self, v: CapabilityToken) -> Self {
        self.caller_capability = Some(v);
        self
    }
    /// §6.8 row 1's principal (0.8.3.1) — the verified caller capability on an
    /// inbound wire dispatch, or a standing capability a principal armed.
    /// **Never filled from a propagated `caller_capability`.**
    pub fn principal_capability(mut self, v: CapabilityToken) -> Self {
        self.principal_capability = Some(v);
        self
    }
    /// §6.8 row 1's ceiling — `ctx.serve_bound` (0.8.3.3). Built by the
    /// dispatcher with [`entity_capability::ServeBound::for_handler`].
    pub fn serve_bound(mut self, v: ServeBound) -> Self {
        self.serve_bound = Some(v);
        self
    }
    pub fn pattern(mut self, v: impl Into<String>) -> Self {
        self.pattern = v.into();
        self
    }
    pub fn suffix(mut self, v: impl Into<String>) -> Self {
        self.suffix = v.into();
        self
    }
    pub fn resource_target(mut self, v: entity_capability::ResourceTarget) -> Self {
        self.resource_target = Some(v);
        self
    }
    pub fn author(mut self, v: Hash) -> Self {
        self.author = Some(v);
        self
    }
    pub fn request_id(mut self, v: impl Into<String>) -> Self {
        self.request_id = v.into();
        self
    }
    pub fn operation(mut self, v: impl Into<String>) -> Self {
        self.operation = v.into();
        self
    }
    pub fn execute_fn(mut self, v: ExecuteFn) -> Self {
        self.execute_fn = Some(v);
        self
    }
    pub fn included(mut self, v: HashMap<Hash, Entity>) -> Self {
        self.included = v;
        self
    }
    pub fn matching_grant(mut self, v: entity_capability::GrantEntry) -> Self {
        self.matching_grant = Some(v);
        self
    }
    pub fn capability_hash(mut self, v: Hash) -> Self {
        self.capability_hash = Some(v);
        self
    }
    pub fn handler_grant_hash(mut self, v: Hash) -> Self {
        self.handler_grant_hash = Some(v);
        self
    }
    pub fn bounds(mut self, v: Bounds) -> Self {
        self.bounds = Some(v);
        self
    }
    /// Mark this context as originating from an inbound wire EXECUTE
    /// (cross-peer). Receiver-local ops use this to refuse cross-peer
    /// dispatch (PROPOSAL-CONVERGENT-MIRRORING §2.3 D4).
    pub fn is_external(mut self, v: bool) -> Self {
        self.is_external = v;
        self
    }
    /// Mark this dispatch as peer-root — the peer acting as tree owner (§6.8
    /// row 3, no Level-2 check). Set from `DispatchCeiling::PeerRoot`.
    pub fn peer_root(mut self, v: bool) -> Self {
        self.peer_root = v;
        self
    }
    /// Mark this advance as a reactive delivery trigger (standing-model §3 /
    /// O1). Set by the dispatch seam from [`ExecuteOptions::reactive_trigger`].
    pub fn reactive_trigger(mut self, v: bool) -> Self {
        self.reactive_trigger = v;
        self
    }
    /// Carried admission's dispatch (`EXTENSION-INBOX` §3.2a step 5). Set by
    /// the dispatcher only — see [`AdmitCarriedFn`].
    pub fn admit_carried(mut self, v: AdmitCarriedFn) -> Self {
        self.admit_carried = Some(v);
        self
    }

    pub fn build(self) -> HandlerContext {
        HandlerContext {
            handler_grant: self.handler_grant,
            caller_capability: self.caller_capability,
            principal_capability: self.principal_capability,
            serve_bound: self.serve_bound,
            execute: self.execute,
            params: self.params,
            pattern: self.pattern,
            suffix: self.suffix,
            resource_target: self.resource_target,
            author: self.author,
            session_peer_id: self.session_peer_id,
            request_id: self.request_id,
            operation: self.operation,
            execute_fn: self.execute_fn,
            included: self.included,
            matching_grant: self.matching_grant,
            capability_hash: self.capability_hash,
            handler_grant_hash: self.handler_grant_hash,
            bounds: self.bounds,
            is_external: self.is_external,
            peer_root: self.peer_root,
            reactive_trigger: self.reactive_trigger,
            admit_carried: self.admit_carried,
        }
    }
}

// ---------------------------------------------------------------------------
// AttestationStore — identity-binding lookup for the cap-verifier
// (EXTENSION-IDENTITY §10.1 / §12.3)
// ---------------------------------------------------------------------------

/// Result of an identity-cert lookup for a peer's identity hash.
///
/// Per EXTENSION-IDENTITY v3.2 §10.1 / §12.3, an inbound EXECUTE's author
/// is identified by a `system/peer` content hash. To make a trust
/// judgment ("is this peer an attested agent under some identity?"), the
/// verifier consults an `AttestationStore` that scans
/// `system/attestation` entities with `properties.kind = "identity-cert"`
/// and `properties.function = "agent"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationStatus {
    /// The peer is attested as an agent under an identity. `public_identity`
    /// is the issuer's hash (the controller in 3-key default; the
    /// identifier in 4-key advanced). `attestation_hash` is the
    /// `identity-cert` entity's content hash, for audit trails.
    Attested {
        public_identity: Hash,
        attestation_hash: Hash,
    },
    /// No live agent cert found in the local store.
    NotAttested,
}

/// Read-only lookup of identity attestations for cap verification
/// (EXTENSION-IDENTITY v3.2 §10.1 / §12.3).
///
/// The cap-chain verifier in `core/protocol` consults this trait via the
/// peer at dispatch time to determine whether an EXECUTE's author has a
/// live `identity-cert(function="agent")` backing it. Default impl
/// (`NoopAttestationStore`) returns `NotAttested` for every lookup —
/// installed when the identity extension isn't enabled.
///
/// **Integration status:** the trait is wired into PeerBuilder and exposed
/// via `Peer::lookup_attestation()`. Enforcement at `verify_request` is
/// NOT yet wired pending architect confirmation of the cache-miss policy
/// defaults; tracked in `docs/BACKLOG.md`.
pub trait AttestationStore: Send + Sync {
    /// Look up whether `peer_identity_hash` has a live
    /// `identity-cert(function="agent")` with `attested == peer_identity_hash`,
    /// through reads that wait and fail (step 5 (d2)): ⛔ **`Err` when a read
    /// failed**, never `NotAttested`.
    fn lookup<'a>(
        &'a self,
        peer_identity_hash: &'a Hash,
    ) -> entity_store::PipelineFuture<'a, Result<AttestationStatus, entity_store::StoreError>>;
}

/// No-op `AttestationStore` — every lookup returns `NotAttested`.
/// Installed when no identity extension provides an impl.
pub struct NoopAttestationStore;

impl AttestationStore for NoopAttestationStore {
    fn lookup<'a>(
        &'a self,
        _peer_identity_hash: &'a Hash,
    ) -> entity_store::PipelineFuture<'a, Result<AttestationStatus, entity_store::StoreError>> {
        Box::pin(std::future::ready(Ok(AttestationStatus::NotAttested)))
    }
}

// ---------------------------------------------------------------------------
// HandlerResult
// ---------------------------------------------------------------------------

/// Result returned by a handler.
pub struct HandlerResult {
    /// HTTP-like status code.
    pub status: u32,
    /// Result entity (for success) or error entity.
    pub result: Entity,
    /// Extra entities to include in the response envelope (hash → entity).
    /// Used when the result references entities by hash that clients need.
    pub included: HashMap<Hash, Entity>,
}

impl HandlerResult {
    pub fn ok(result: Entity) -> Self {
        Self {
            status: STATUS_OK,
            result,
            included: HashMap::new(),
        }
    }

    pub fn error(status: u32, result: Entity) -> Self {
        Self {
            status,
            result,
            included: HashMap::new(),
        }
    }

    /// Create a result with extra entities to include in the response envelope.
    pub fn ok_with_included(result: Entity, included: HashMap<Hash, Entity>) -> Self {
        Self {
            status: STATUS_OK,
            result,
            included,
        }
    }
}

// ---------------------------------------------------------------------------
// §3.3 resource selection — the ONE arity+selection site (0.8.2.20)
// ---------------------------------------------------------------------------

/// What a request's `resource` names, for the operations whose `resource` is
/// **optional** (§3.3, 0.8.2.24).
///
/// ⛔ **The two empties are different requests, and `Option<String>` cannot say
/// so.** Until 0.8.2.24 this derivation returned `Option<String>`, and its
/// `None` had to mean *"the caller named nothing — take this operation's own
/// absent-case behaviour"* for one reading and *"the caller named a target and
/// then excluded it"* for the other. Both are correct readings of "empty," and
/// the spec now rules they get **different answers**: the first takes the
/// absent-case behaviour, the second is refused `400 path_required` and **MUST
/// NOT** be served the absent case. On `system/tree:get` the collapsed form
/// answered a request for **one excluded path** with a **listing of the tree** —
/// §5.2's subject rule (*a handler MUST NOT widen the set*) reached through the
/// front door.
///
/// This is the same remedy as [`entity_capability`]'s `DispatchCeiling`, for the
/// same reason and one dimension over: **reach for the enum the moment you catch
/// yourself writing "`None` here means…" twice with different answers**, and let
/// the compiler enumerate the call sites.
///
/// **`SelfExcluded` is keyed on the RAW target list, not on `Option::is_some`.**
/// A `resource` present with `targets: []` named nothing, so it is
/// [`Absent`](ResourceSubject::Absent) — the same ratified rule that makes an
/// optional array's absent and empty one fact. The wire decoder
/// (`connection::extract_resource_target`) already collapses that shape to a
/// bare `None`, so on the inbound path the third state cannot arise; keying on
/// the list rather than on the `Option` is what makes the in-process seam agree
/// with it instead of depending on that decoder's choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceSubject {
    /// No `resource`, or one naming no targets. Take the operation's own
    /// absent-case behaviour — for `system/tree:get`, the root listing.
    Absent,
    /// A `resource` named at least one target and the caller's own `exclude`
    /// covers every one of them. **Not** the absent case: `400 path_required`.
    SelfExcluded,
    /// Exactly one effective target, canonicalized. May be a pattern — the
    /// `malformed_resource` arm belongs to the callers that require a concrete
    /// path, not here.
    One(String),
}

// `HandlerResult` is 176 bytes (a status plus an `Entity`) and these three
// return it as the `Err` arm, which is the point: a §3.3 refusal is a
// *response*, not a transport error. Boxing to satisfy
// `clippy::result_large_err` would put a `Box` in every handler's `?`/`match`
// and buy nothing on a cold refusal path — the same call `extensions/local-files`
// already makes at `resource_bare_path`.
/// Resolve the single concrete subject of a **resource-requiring** operation
/// from the effective target list (§3.3 + §5.2's subject rule, 0.8.2.20).
///
/// Returns `Ok(path)` with the canonicalized `effective[0]`, or `Err` carrying
/// the §3.3 refusal:
///
/// | effective list | answer |
/// |---|---|
/// | empty (absent resource, **or one target the caller excluded**) | `400 path_required` |
/// | more than one entry | `400 ambiguous_resource` |
/// | one entry, and it is a **pattern** | `400 malformed_resource` |
/// | one concrete entry | `Ok(that entry)` |
///
/// ⛔ **The count is the ambiguity rule and carries none of the authority; the
/// SELECTION does.** `targets:[P,Q] exclude:[P]` with `Q` in-grant has an
/// effective list of exactly one, so an arity check *passes* — and
/// `resource.targets[0]` is still `P`, a path nothing authorized. A handler
/// that counts the effective list and then indexes `targets[0]` has
/// implemented the arithmetic completely and shipped the bypass. This helper
/// exists so that the count and the index cannot come from different lists: it
/// returns the element, never a length.
///
/// **Why this lives here and not in each handler.** It is the enforcement
/// point for a rule that would otherwise be an obligation discharged
/// independently at ~20 sites with no gate — the shape our charter calls
/// theater. Before 0.8.2.20 seven sites open-coded
/// `targets.len() == 1 && exclude.is_empty()`, which *refused* every request
/// carrying an exclusion (too strict), and ~14 more took `targets.first()`
/// unguarded (the live bypass). Both classes are one call to this function.
///
/// A non-empty `exclude` is **not** an error. That reading — "§3.3 names two
/// inputs and an exclusion set is neither" — is exactly what 0.8.2.20
/// withdraws: the exclusion is applied, and then the *result* is counted.
#[allow(clippy::result_large_err)]
pub fn require_single_resource_path(
    resource_target: Option<&entity_capability::ResourceTarget>,
    local_peer_id: &str,
    what: &str,
) -> Result<String, HandlerResult> {
    match optional_single_resource_path(resource_target, local_peer_id, what)? {
        Some(path) => Ok(path),
        // Both empties, deliberately: §3.3's *"an empty effective list IS the
        // absent case ... for an operation that REQUIRES a resource"* is
        // untouched by 0.8.2.24, which splits them only for the operations that
        // do NOT require one. `optional_single_resource_path` has already
        // answered `SelfExcluded` above; this arm is the genuinely-absent one
        // and it answers the same code.
        None => Err(HandlerResult::error(
            STATUS_BAD_REQUEST,
            error_entity(
                "path_required",
                &format!("{what} requires a resource target"),
            ),
        )),
    }
}

/// [`require_single_resource_path`] for an operation whose `resource` is
/// **optional** — a genuinely absent resource is `Ok(None)` rather than
/// `path_required`.
///
/// ⛔ **Only the GENUINELY ABSENT empty is `Ok(None)` `[MUST]` (§3.3,
/// 0.8.2.24).** A `resource` that named targets and whose effective list is
/// empty — the caller's own `exclude` removed every one of them — is
/// [`ResourceSubject::SelfExcluded`] and is refused `400 path_required` here.
/// It is NOT the absent case and MUST NOT be served the absent-case behaviour;
/// see [`ResourceSubject`] for why the two are different requests.
///
/// The subject rule still binds for the present case, which is the whole point
/// of having this rather than `targets.first()`: an optional resource that IS
/// supplied must still be `effective[0]`, must still refuse more than one, and
/// must still refuse a lone pattern. `require_single_resource_path` is this plus
/// one arm, so there is exactly one derivation of the subject in the tree.
#[allow(clippy::result_large_err)]
pub fn optional_single_resource_path(
    resource_target: Option<&entity_capability::ResourceTarget>,
    local_peer_id: &str,
    what: &str,
) -> Result<Option<String>, HandlerResult> {
    match single_effective_target(resource_target, local_peer_id, what)? {
        ResourceSubject::Absent => Ok(None),
        ResourceSubject::SelfExcluded => Err(self_excluded_refusal(what)),
        ResourceSubject::One(path) => {
            // §3.3 (0.8.2.20): a resource-requiring operation takes a CONCRETE
            // path. A lone pattern target is `malformed_resource` — distinct
            // from `invalid_path` (structurally invalid anywhere) and from
            // `path_required` (there is no target).
            if path.contains('*') {
                return Err(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity(
                        "malformed_resource",
                        &format!(
                            "{what} requires a concrete resource path, not the pattern {path}"
                        ),
                    ),
                ));
            }
            Ok(Some(path))
        }
    }
}

/// The arity layer alone: `effective_targets(...)` reduced to at most one
/// element, with §3.3's `ambiguous_resource` on more than one.
///
/// **A pattern is permitted here** — this is for the operations whose
/// specification defines a pattern subject (`system/subscription:subscribe`),
/// where §3.3's *"a resource-requiring operation takes a CONCRETE path"* clause
/// does not bind. Everything else wants [`require_single_resource_path`] or
/// [`optional_single_resource_path`], which are this plus one arm each. Three
/// entry points, one derivation of the subject.
///
/// **Canonicalizes the survivor, and that is this function's job rather than
/// `effective_targets`' (§5.2, 0.8.2.21).** `effective_targets` returns the
/// target *as the caller wrote it* so that §6.13's install-pattern derivation
/// against the `system/handler/` prefix still fires on a peer-relative target;
/// every handler reached through the three entry points here wants an absolute
/// tree path, so the `canonicalize` the spec says the consumer must do is done
/// once, here, and not fourteen times at the call sites. The arity is decided
/// on the same set either way — the skip inside `effective_targets` is
/// canonical.
#[allow(clippy::result_large_err)]
pub fn single_effective_target(
    resource_target: Option<&entity_capability::ResourceTarget>,
    local_peer_id: &str,
    what: &str,
) -> Result<ResourceSubject, HandlerResult> {
    // §3.3 (0.8.2.24) — which empty this is, decided here and nowhere else.
    // `named_a_target` is read from the RAW target list, not from
    // `resource_target.is_some()`: a resource naming no targets is the absent
    // case (an optional array's absent and empty are the same fact, already
    // ratified in this tree), and a resource that named one is not.
    let named_a_target = resource_target.is_some_and(|rt| !rt.targets.is_empty());
    let mut effective = entity_capability::effective_targets(resource_target, local_peer_id);
    match effective.len() {
        0 if named_a_target => Ok(ResourceSubject::SelfExcluded),
        0 => Ok(ResourceSubject::Absent),
        1 => Ok(ResourceSubject::One(entity_capability::canonicalize(
            &effective.remove(0),
            local_peer_id,
        ))),
        n => Err(HandlerResult::error(
            STATUS_BAD_REQUEST,
            error_entity(
                "ambiguous_resource",
                &format!("{what} requires exactly one resource target, got {n}"),
            ),
        )),
    }
}

/// The §3.3 refusal for a [`ResourceSubject::SelfExcluded`] request, shared by
/// every consumer so the code and the reason cannot drift apart at four sites.
#[allow(clippy::result_large_err)]
pub fn self_excluded_refusal(what: &str) -> HandlerResult {
    HandlerResult::error(
        STATUS_BAD_REQUEST,
        error_entity(
            "path_required",
            &format!(
                "{what}: every resource target this request named is covered by \
                 its own exclude — the effective set is empty"
            ),
        ),
    )
}

/// Build a `system/protocol/error` entity carrying `code` and `message`.
///
/// Shared by every handler that returns error results — keeps the wire shape
/// in one place so extensions can't drift on field names or ECF encoding.
pub fn error_entity(code: &str, message: &str) -> Entity {
    let data = to_ecf(&Value::Map(vec![
        (text("code"), text(code)),
        (text("message"), text(message)),
    ]));
    Entity::new(TYPE_ERROR, data).expect("error entity")
}

/// Decode a `system/protocol/error` entity into `(code, message)`.
///
/// Returns `None` when `entity_type` is not `system/protocol/error`, so callers
/// can distinguish "structured error body" from "result with non-2xx status
/// but a different (e.g., domain-specific) entity type". On a malformed
/// payload, returns `Some((None, None))` rather than failing — the canonical
/// SDK error mapping then falls back to caller-supplied context.
pub fn decode_error_entity(entity: &Entity) -> Option<(Option<String>, Option<String>)> {
    if entity.entity_type != TYPE_ERROR {
        return None;
    }
    let v: Value = match ciborium::from_reader(entity.data.as_slice()) {
        Ok(v) => v,
        Err(_) => return Some((None, None)),
    };
    let map = match v {
        Value::Map(m) => m,
        _ => return Some((None, None)),
    };
    let mut code: Option<String> = None;
    let mut message: Option<String> = None;
    for (k, val) in map {
        if let Value::Text(key) = k {
            match (key.as_str(), val) {
                ("code", Value::Text(s)) => code = Some(s),
                ("message", Value::Text(s)) => message = Some(s),
                _ => {}
            }
        }
    }
    Some((code, message))
}

// ---------------------------------------------------------------------------
// Handler registry
// ---------------------------------------------------------------------------

/// Registry mapping patterns to handler instances.
///
/// Handlers are registered by pattern and looked up by longest prefix match.
pub struct HandlerRegistry {
    handlers: RwLock<BTreeMap<String, Arc<dyn Handler>>>,
}

impl HandlerRegistry {
    pub fn new() -> Self {
        Self {
            handlers: RwLock::new(BTreeMap::new()),
        }
    }

    /// Register a handler at its pattern.
    pub fn register(&self, handler: Arc<dyn Handler>) {
        let pattern = handler.pattern().to_string();
        self.register_at(pattern, handler);
    }

    /// Register a handler under `pattern`, which may differ from
    /// `handler.pattern()`.
    ///
    /// Resolution looks the registry up at the fully-qualified prefixes it
    /// walks the tree at (`/{peer_id}/…`), so a caller holding a handler whose
    /// `pattern()` is bare qualifies it here rather than registering a key
    /// nothing asks for (BR-26d-1; `PeerBuilder`'s custom-handler arm).
    pub fn register_at(&self, pattern: impl Into<String>, handler: Arc<dyn Handler>) {
        self.handlers
            .write()
            .unwrap()
            .insert(pattern.into(), handler);
    }

    /// Unregister a handler by pattern.
    pub fn unregister(&self, pattern: &str) -> bool {
        self.handlers.write().unwrap().remove(pattern).is_some()
    }

    /// Look up a handler by exact pattern.
    pub fn get(&self, pattern: &str) -> Option<Arc<dyn Handler>> {
        self.handlers.read().unwrap().get(pattern).cloned()
    }

    /// List all registered patterns.
    pub fn patterns(&self) -> Vec<String> {
        self.handlers.read().unwrap().keys().cloned().collect()
    }
}

impl Default for HandlerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Handler resolution (§6.6 — longest prefix match)
// ---------------------------------------------------------------------------

/// Result of resolving a handler from a path (V7 §6.6).
///
/// Per §6.6 the tree is the source of truth. A resolved handler may be:
///   - Compiled: registry has an in-memory `Handler` impl at `pattern`.
///     `handler` is `Some`, `manifest` is the tree entity if the manifest is
///     also stored (typically yes — bootstrap seeds it; can be `None` for
///     handlers added before their manifest lands in the tree).
///   - Tree-only: tree has a `system/handler` entity at `pattern` but no
///     compiled implementation in the registry. Caller (e.g., dispatcher)
///     inspects `manifest.data.expression_path` to route through the
///     entity-native pathway (V7 §6.6 / EXTENSION-COMPUTE).
pub struct ResolvedHandler {
    /// Compiled handler implementation, if one is registered for this pattern.
    /// `None` means the tree carries the manifest but no compiled code is
    /// available — entity-native dispatch is the expected path.
    pub handler: Option<Arc<dyn Handler>>,
    /// The `system/handler` manifest entity loaded from the tree, if present.
    /// Carries `expression_path` and other manifest fields used by entity-native
    /// dispatch. `None` for early-bootstrap registry-only resolutions.
    pub manifest: Option<Entity>,
    /// The matched pattern prefix (e.g., "system/tree").
    pub pattern: String,
    /// The URI suffix after the pattern (e.g., "/instances/backup").
    pub suffix: String,
}

/// Resolve a handler by walking backward through path segments (V7 §6.6).
///
/// At each prefix, longest-first:
///   1. Read the tree at the prefix. If it holds a `system/handler` entity,
///      record the manifest.
///   2. If the registry has a compiled handler at the same prefix, return
///      a compiled `ResolvedHandler` (compiled takes priority per §6.5 —
///      tree manifest is still recorded for handlers that need it).
///   3. Else if the tree manifest exists, return a tree-only `ResolvedHandler`
///      (entity-native or any handler whose code lives in the tree).
///   4. Else if the registry has a handler at the prefix (bootstrap state
///      before the manifest lands in the tree), return a registry-only
///      `ResolvedHandler`.
///
/// First successful prefix wins (longest-prefix match).
///
/// Through reads that may wait and fail: `Ok(None)` when
/// no prefix resolves, and ⛔ **`Err` when a manifest at any prefix could not
/// be READ** — never a prefix with no manifest. Skipping it would resolve a
/// SHORTER prefix (a different handler), or a compiled handler with no
/// manifest, whose declared scope then reads as empty. The caller answers
/// `500 storage_error`.
pub async fn load_resolved_handler(
    handler_path: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    registry: &HandlerRegistry,
) -> Result<Option<ResolvedHandler>, entity_store::StoreError> {
    tracing::trace!(handler_path = %handler_path, "resolving handler");
    for (prefix, suffix) in resolution_prefixes(handler_path) {
        let manifest = match location_index.lookup(&prefix).await? {
            Some(h) => content_store
                .load(&h)
                .await?
                .filter(|e| e.entity_type == entity_types::TYPE_HANDLER),
            None => None,
        };
        if let Some(resolved) = resolution_at(handler_path, prefix, suffix, registry, manifest) {
            return Ok(Some(resolved));
        }
    }
    tracing::trace!(handler_path = %handler_path, "no handler found");
    Ok(None)
}

/// The prefixes [`resolve_handler`] tries, longest first, each with the URI
/// suffix after it.
fn resolution_prefixes(handler_path: &str) -> Vec<(String, String)> {
    let segments: Vec<&str> = handler_path.split('/').collect();
    (1..=segments.len())
        .rev()
        .map(|i| {
            let prefix = segments[..i].join("/");
            let suffix = if prefix.len() < handler_path.len() {
                handler_path[prefix.len()..].to_string()
            } else {
                String::new()
            };
            (prefix, suffix)
        })
        .collect()
}

/// The resolution at ONE prefix, given what the tree holds there: the one
/// statement of §6.6's per-prefix rule, for both forms of the walk.
fn resolution_at(
    handler_path: &str,
    prefix: String,
    suffix: String,
    registry: &HandlerRegistry,
    manifest: Option<Entity>,
) -> Option<ResolvedHandler> {
    // 2. Registry at this prefix — compiled implementations.
    let registered = registry.get(&prefix);

    match (registered, manifest) {
        (Some(handler), manifest) => {
            tracing::trace!(
                handler_path = %handler_path,
                resolved_pattern = %prefix,
                suffix = %suffix,
                handler_name = %handler.name(),
                source = if manifest.is_some() { "tree+registry" } else { "registry" },
                "handler resolved"
            );
            Some(ResolvedHandler {
                handler: Some(handler),
                manifest,
                pattern: prefix,
                suffix,
            })
        }
        (None, Some(manifest)) => {
            // Tree-only: no compiled code, but the tree carries a system/handler
            // entity. Caller routes via manifest.data.expression_path (V7 §6.6).
            tracing::trace!(
                handler_path = %handler_path,
                resolved_pattern = %prefix,
                suffix = %suffix,
                source = "tree-only",
                "handler resolved (tree-only manifest)"
            );
            Some(ResolvedHandler {
                handler: None,
                manifest: Some(manifest),
                pattern: prefix,
                suffix,
            })
        }
        // Neither registered nor in tree — keep walking.
        (None, None) => None,
    }
}

#[derive(Debug, Error)]
pub enum HandlerError {
    #[error("handler error: {0}")]
    Internal(String),

    #[error("operation not supported: {0}")]
    NotSupported(String),

    #[error("invalid params: {0}")]
    InvalidParams(String),
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous `set`, a storage
    // primitive step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    struct TestHandler {
        pat: String,
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl Handler for TestHandler {
        async fn handle(&self, _ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
            let data = entity_ecf::to_ecf(&entity_ecf::text("ok"));
            let result = Entity::new("test/result", data).unwrap();
            Ok(HandlerResult::ok(result))
        }
        fn pattern(&self) -> &str {
            &self.pat
        }
        fn name(&self) -> &str {
            "test"
        }
        fn operations(&self) -> &[&str] {
            &["get"]
        }
    }

    fn test_handler(pattern: &str) -> Arc<dyn Handler> {
        Arc::new(TestHandler {
            pat: pattern.to_string(),
        })
    }

    // --- Registry tests ---

    #[test]
    fn test_registry_register_get() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        assert!(reg.get("system/tree").is_some());
        assert!(reg.get("system/handler").is_none());
    }

    #[test]
    fn test_registry_unregister() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        assert!(reg.unregister("system/tree"));
        assert!(reg.get("system/tree").is_none());
        assert!(!reg.unregister("system/tree"));
    }

    #[test]
    fn test_registry_patterns() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        reg.register(test_handler("system/handler"));
        let patterns = reg.patterns();
        assert_eq!(patterns.len(), 2);
    }

    // --- Resolve handler tests ---

    #[tokio::test]
    async fn test_resolve_exact_match_registry() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        let result = load_resolved_handler("system/tree", &store, &index, &reg)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.pattern, "system/tree");
        assert_eq!(result.suffix, "");
    }

    #[tokio::test]
    async fn test_resolve_prefix_match() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        let result = load_resolved_handler("system/tree/instances/backup", &store, &index, &reg)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.pattern, "system/tree");
        assert_eq!(result.suffix, "/instances/backup");
    }

    #[tokio::test]
    async fn test_resolve_longest_prefix() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("local"));
        reg.register(test_handler("local/files"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        let result = load_resolved_handler("local/files/readme.md", &store, &index, &reg)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.pattern, "local/files");
        assert_eq!(result.suffix, "/readme.md");
    }

    #[tokio::test]
    async fn test_resolve_no_match() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        assert!(
            load_resolved_handler("local/processes/shell", &store, &index, &reg)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_resolve_with_tree() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();

        // Put a handler entity in the tree (normalized: interface path reference only)
        let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "interface" => entity_ecf::text("system/handler/system/tree")
        });
        let handler_entity = Entity::new(entity_types::TYPE_HANDLER, handler_data).unwrap();
        let hash = store.put(handler_entity).unwrap();
        index.set("system/tree", hash);

        let result = load_resolved_handler("system/tree", &store, &index, &reg)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.pattern, "system/tree");
        assert!(
            result.handler.is_some(),
            "compiled handler must take priority"
        );
        assert!(result.manifest.is_some(), "tree manifest also recorded");
    }

    #[tokio::test]
    async fn test_resolve_tree_only_no_compiled_handler() {
        // V7 §6.6: tree is the source of truth. A handler entity in the tree
        // without a compiled implementation in the registry MUST resolve so
        // entity-native dispatch can take over. Regression for the issue
        // caught by the Go validator — resolver previously
        // logged "tree has handler entity but no registered handler" and
        // returned None, breaking entity-native dispatch entirely.
        let reg = HandlerRegistry::new();
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();

        let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "expression_path" => entity_ecf::text("system/validate/entity-native/expr"),
            "interface" => entity_ecf::text("system/handler/system/validate/entity-native/multi")
        });
        let handler_entity = Entity::new(entity_types::TYPE_HANDLER, handler_data).unwrap();
        let hash = store.put(handler_entity).unwrap();
        index.set("system/validate/entity-native/multi", hash);

        let result =
            load_resolved_handler("system/validate/entity-native/multi", &store, &index, &reg)
                .await
                .unwrap()
                .expect("tree-only handler must resolve per V7 §6.6");
        assert_eq!(result.pattern, "system/validate/entity-native/multi");
        assert!(result.handler.is_none(), "no compiled handler — tree-only");
        assert!(
            result.manifest.is_some(),
            "manifest must be carried for entity-native dispatch"
        );
    }

    /// ⛔ K-41: **a manifest that is held and unreadable is `Err`**, never a
    /// prefix with no manifest — read as absent, the walk went on to a SHORTER
    /// prefix and resolved a different handler (here the compiled `system`).
    #[tokio::test]
    async fn test_load_resolved_handler_an_unreadable_manifest_is_err_not_a_shorter_prefix() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system"));
        let store = entity_store::testing::ColdBodiesStore::new();
        let index = MemoryLocationIndex::new();
        let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "expression_path" => entity_ecf::text("system/native/expr"),
            "interface" => entity_ecf::text("system/handler/system/native")
        });
        let manifest = Entity::new(entity_types::TYPE_HANDLER, handler_data).unwrap();
        let hash = store.put(manifest).unwrap();
        index.set("system/native", hash);

        let control = load_resolved_handler("system/native/x", &store, &index, &reg)
            .await
            .expect("control: the manifest reads")
            .expect("control: it resolves");
        assert_eq!(
            control.pattern, "system/native",
            "control: the longer prefix wins"
        );

        store.make_unreadable(hash);
        match load_resolved_handler("system/native/x", &store, &index, &reg).await {
            Err(_) => {}
            Ok(r) => panic!(
                "an unreadable manifest resolved {:?} instead of failing",
                r.map(|r| r.pattern)
            ),
        }
    }

    #[tokio::test]
    async fn test_resolve_compiled_takes_priority_over_tree_at_same_prefix() {
        // V7 §6.5: compiled handlers in the registry take priority over
        // tree-walked entity-native handlers at the same prefix.
        let reg = HandlerRegistry::new();
        reg.register(test_handler("system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();

        let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "expression_path" => entity_ecf::text("some/expr/path")
        });
        let handler_entity = Entity::new(entity_types::TYPE_HANDLER, handler_data).unwrap();
        let hash = store.put(handler_entity).unwrap();
        index.set("system/tree", hash);

        let result = load_resolved_handler("system/tree", &store, &index, &reg)
            .await
            .unwrap()
            .unwrap();
        assert!(result.handler.is_some(), "compiled wins at same prefix");
        assert!(
            result.manifest.is_some(),
            "manifest still recorded for inspection"
        );
    }

    // --- Absolute path resolution tests ---

    #[tokio::test]
    async fn test_resolve_absolute_path() {
        // Absolute paths start with "/" — splitting produces ["", "peer", "system", "tree"]
        // The backward walk must handle the empty first segment correctly.
        let reg = HandlerRegistry::new();
        reg.register(test_handler("/peer123/system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        let result = load_resolved_handler("/peer123/system/tree", &store, &index, &reg)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.pattern, "/peer123/system/tree");
        assert_eq!(result.suffix, "");
    }

    #[tokio::test]
    async fn test_resolve_absolute_path_with_suffix() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("/peer123/system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        let result =
            load_resolved_handler("/peer123/system/tree/data/readme", &store, &index, &reg)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(result.pattern, "/peer123/system/tree");
        assert_eq!(result.suffix, "/data/readme");
    }

    #[tokio::test]
    async fn test_resolve_absolute_no_match() {
        let reg = HandlerRegistry::new();
        reg.register(test_handler("/peerA/system/tree"));
        let store = MemoryContentStore::new();
        let index = MemoryLocationIndex::new();
        // Different peer prefix — should not match
        assert!(
            load_resolved_handler("/peerB/system/tree", &store, &index, &reg)
                .await
                .unwrap()
                .is_none()
        );
    }

    // --- HandlerResult tests ---

    #[test]
    fn test_handler_result_ok() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("result"));
        let entity = Entity::new("test/result", data).unwrap();
        let result = HandlerResult::ok(entity);
        assert_eq!(result.status, STATUS_OK);
    }

    #[test]
    fn test_handler_result_error() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("error"));
        let entity = Entity::new("test/error", data).unwrap();
        let result = HandlerResult::error(STATUS_NOT_FOUND, entity);
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    #[test]
    fn decode_error_entity_round_trips_code_and_message() {
        let entity = error_entity("capability_denied", "the grant does not cover the resource");
        let (code, message) = decode_error_entity(&entity).expect("system/protocol/error decodes");
        assert_eq!(code.as_deref(), Some("capability_denied"));
        assert_eq!(
            message.as_deref(),
            Some("the grant does not cover the resource")
        );
    }

    #[test]
    fn decode_error_entity_returns_none_for_non_error_type() {
        let entity = Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        assert!(decode_error_entity(&entity).is_none());
    }

    #[test]
    fn decode_error_entity_some_none_on_malformed_body() {
        // Right type, wrong shape — decode returns Some((None, None))
        // so the SDK boundary falls back to caller context rather than
        // surfacing a panic or silently dropping the 4xx status.
        let entity = Entity::new(
            TYPE_ERROR,
            entity_ecf::to_ecf(&entity_ecf::text("not a map")),
        )
        .unwrap();
        let (code, message) = decode_error_entity(&entity).expect("type matches");
        assert!(code.is_none());
        assert!(message.is_none());
    }
}

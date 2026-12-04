//! ContentStore + LocationIndex traits and memory implementation.
//!
//! All entity storage flows through these traits — there is exactly
//! one storage pathway, including bootstrap.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use entity_entity::Entity;
use entity_hash::Hash;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Tree change events (§6.9 — event notifications)
// ---------------------------------------------------------------------------

/// Type of change in the location index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeType {
    Created,
    Modified,
    Deleted,
}

// ---------------------------------------------------------------------------
// ClockState — structured clock value (CLOCK v1.3, F6)
// ---------------------------------------------------------------------------

/// Structured clock state matching `system/clock/state` type.
///
/// Written by the clock sync consumer at position 2, read by downstream
/// consumers (history at position 4). Replaces the previous `Option<u64>`
/// counter-only representation.
#[derive(Debug, Clone)]
pub struct ClockState {
    pub mode: String,
    pub timestamp: Option<u64>,
    pub logical: Option<ClockLogical>,
    pub vector: Option<HashMap<String, u64>>,
    pub hlc: Option<ClockHlc>,
}

#[derive(Debug, Clone)]
pub struct ClockLogical {
    pub counter: u64,
}

#[derive(Debug, Clone)]
pub struct ClockHlc {
    pub physical: u64,
    pub logical: u64,
    pub peer: Hash,
}

/// Execution context for tree mutations (SYSTEM-COMPOSITION §1.4).
///
/// Carries both immutable cascade fields and per-write fields set by the
/// emit pathway dispatcher for each consumer. Populated by handlers
/// (e.g., TreeHandler) from HandlerContext at the point of write.
/// Engine-initiated writes may use Default (all None/0).
#[derive(Debug, Clone, Default)]
pub struct ExecutionContext {
    // --- Immutable fields (preserved through entire cascade) ---
    /// Causal correlation — all writes in one chain share this.
    pub chain_id: Option<String>,
    /// Identity that initiated the request chain.
    pub author: Option<Hash>,
    /// Original caller's capability from the EXECUTE envelope.
    /// History records this alongside per-write capability to distinguish
    /// "tree handler wrote under caller's authority" from "history handler
    /// wrote under its own grant" (W6 rule).
    pub caller_capability: Option<Hash>,
    /// Correlation ID from originating EXECUTE.
    pub request_id: Option<String>,

    // --- Managed by emit pathway ---
    /// Current depth in the recursive emit cascade. Incremented per nesting
    /// depth, decremented on return. Thresholds: 8 (subscription suppresses),
    /// 16 (compute freezes), 32 (system refuses write).
    pub cascade_depth: u32,

    // --- Per-write fields (set by dispatcher for each consumer) ---
    /// Authorization that produced THIS specific tree write (per V7 §6.8).
    pub capability: Option<Hash>,
    /// Grant of the handler/consumer producing this write.
    pub handler_grant: Option<Hash>,
    /// Pattern of the handler/consumer producing this write.
    pub handler_pattern: Option<String>,
    /// Operation that produced this write.
    pub operation: Option<String>,

    // --- Extension-contributed ---
    /// Parent chain ID — set when a continuation dispatches a sub-chain (G-7).
    /// Absent for root chains.
    pub parent_chain_id: Option<String>,

    /// Structured clock state (F6, CLOCK v1.3). Mutable in-place — advanced
    /// by clock consumer at position 2, visible to subsequent consumers.
    /// None when clock extension is absent.
    pub clock: Option<ClockState>,
}

/// Backward-compatible alias. New code should use `ExecutionContext`.
pub type EmitContext = ExecutionContext;

/// Event emitted when a location index entry changes.
#[derive(Debug, Clone)]
pub struct TreeChangeEvent {
    pub path: String,
    pub hash: Hash,
    pub previous_hash: Option<Hash>,
    pub new_hash: Option<Hash>,
    pub change_type: ChangeType,
    /// Execution context snapshot from the point of the tree write.
    /// None for bootstrap/engine writes that lack handler context.
    pub context: Option<ExecutionContext>,
}

// ---------------------------------------------------------------------------
// PreBindHook — a keeper that runs BEFORE a binding commits
// ---------------------------------------------------------------------------

/// The release a [`PreBindHook`] hands back: run once the binding has
/// committed, or has been refused. Dropping a keeper's local retention window
/// is the usual body.
pub type PreBindRelease = Box<dyn FnOnce() + Send>;

/// ⛔ **A keeper on the sync path: retain, keep, bind, release** (signature
/// companion DRAFT 12 item 34, restating item 22). A statement that arrives by
/// sync is reachable the moment it binds, so its entitled signers'
/// signatures must be kept FIRST — and every [`SyncTreeHook`] runs after the
/// commit, which is the reversed order. A pre-bind hook sees the write
/// (`path → hash`, the entity already in the content store) and the entities
/// the write CARRIES, keeps what its extension relies on under a local
/// retention window, and returns the release that ends the window once the
/// binding holds the statement.
///
/// Fires only for a write made through
/// [`LocationIndex::set_with_context_carrying`] with a non-empty carried set —
/// the sync's merge today. A keeper keeps; it judges nothing and refuses
/// nothing: a statement whose signatures were not carried still binds, and
/// is unverifiable at its readers exactly as before.
///
/// ⛔ **A keeper selects from what is bound and from `binds`, never from what
/// is only carried** (companion DRAFT 13 item 42: *binds, not carries*).
/// `binds` is every hash the same write will bind, so one write's bind order
/// changes nothing kept. Everything a merge carries is in the content store
/// before anything binds, so content-store presence is *carried*, and a
/// keeper that selected by it would let a caller choose whose signatures are
/// kept by carrying a quorum or a predecessor it never binds.
pub trait PreBindHook: Send + Sync {
    /// Diagnostic name.
    fn name(&self) -> &str;

    /// Keep what `hash`, about to bind at `path`, relies on from `carried`,
    /// selecting by bound state and by `binds` (the hashes this write binds).
    fn before_bind(
        &self,
        path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Option<PreBindRelease>;

    /// [`Self::before_bind`] as an awaited write runs it, so a keeper can read
    /// what it selects through a read that waits and fails. **The default is
    /// the synchronous form**; a keeper that reads stored bodies overrides it.
    fn before_bind_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, Option<PreBindRelease>> {
        // step 5 deletes: the synchronous form this default delegates to (K-63).
        #[allow(clippy::disallowed_methods)]
        Box::pin(std::future::ready(
            self.before_bind(path, hash, carried, binds),
        ))
    }
}

// ---------------------------------------------------------------------------
// PostMergeHook — an arrival pass that runs AFTER a whole merge commits
// ---------------------------------------------------------------------------

/// ⛔ **An arrival is judged over the whole merge, never binding by binding**
/// (`EXTENSION-IDENTITY` §6.3: *"`process_attestation` is the convergence
/// point for any identity-context attestation entering the local tree …
/// regardless of source (sync, …)"*; companion DRAFT 15 item 54, *"evaluated
/// when the publish arrives"*). A [`SyncTreeHook`] fires per binding, and a
/// merge binds in path order — `system/identity/…` before `system/quorum/…` —
/// so a statement judged as it bound would be judged before the quorum it
/// names, arriving in the same merge, was reachable: a fail-closed pass would
/// unbind every cert synced together with its quorum.
///
/// Fires once per committed `system/tree:merge`, after its last binding, with
/// every `(path, hash)` it bound (a dry run binds none and fires nothing) —
/// and once per committed `system/tree:put` that binds, with its one binding
/// (identity repair set §7.3: a `put` is an arrival too).
/// The hook may read and write the tree; its writes are ordinary writes
/// through the index, with their own cascades.
pub trait PostMergeHook: Send + Sync {
    /// Diagnostic name.
    fn name(&self) -> &str;

    /// Judge what the merge bound. `applied` is in the merge's bind order.
    fn after_merge(&self, applied: &[(String, Hash)]);

    /// [`Self::after_merge`] as an awaited merge runs it. **The default is the
    /// synchronous form**; a pass that reads stored bodies overrides it.
    fn after_merge_async<'a>(&'a self, applied: &'a [(String, Hash)]) -> PipelineFuture<'a, ()> {
        // step 5 deletes: the synchronous form this default delegates to (K-63).
        #[allow(clippy::disallowed_methods)]
        self.after_merge(applied);
        Box::pin(std::future::ready(()))
    }
}

// ---------------------------------------------------------------------------
// SyncTreeHook — synchronous emit pathway consumer (SYSTEM-COMPOSITION §1.2)
// ---------------------------------------------------------------------------

/// A synchronous consumer of tree change events.
///
/// Hooks fire inline during tree writes, in registration order (Phase 1),
/// before the async broadcast (Phase 2). Hooks may read and write the tree,
/// triggering nested hook invocations on the same call stack.
///
/// When writing to the tree during processing, hooks MUST use
/// `location_index.set_with_context(path, hash, ctx.clone())` to preserve
/// the cascade execution context (chain_id, author, cascade_depth).
/// Using plain `set()` loses the context and breaks cascade tracking.
pub trait SyncTreeHook: Send + Sync {
    /// Process a tree change event synchronously.
    ///
    /// The tree has already been mutated (inner.set completed).
    /// `ctx` is the live execution context — hooks may update extension-
    /// contributed fields (e.g., clock updates `ctx.clock`). The per-write
    /// fields (capability, handler_grant, handler_pattern, operation) are
    /// set by the dispatcher to this hook's values before invocation.
    fn on_tree_change(
        &self,
        event: &TreeChangeEvent,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt>;

    /// Stable consumer name for cascade-halt reporting (§4.4).
    /// SHOULD be prefixed with the owning extension's handler pattern
    /// (e.g., "revision/auto-version", "history/transition-recorder").
    fn name(&self) -> &str;

    /// Handler pattern for per-write context attribution (SYSTEM-COMPOSITION §1.4).
    /// The dispatcher sets `ctx.handler_pattern` to this value before calling `on_tree_change`.
    fn handler_pattern(&self) -> &str;

    /// [`Self::on_tree_change`] as an awaited write runs it
    /// ([`WritePipeline::set_async`] and its siblings), so a consumer can read
    /// through a read that waits and fails (`load`, `lookup`, `scan`).
    ///
    /// **The default is the synchronous form**, so a consumer that reads
    /// nothing stored needs nothing here. A consumer that reads overrides it,
    /// and writes through the pipeline's `*_async` writes, so its own
    /// cascade waits too.
    ///
    /// ⛔ **A read that fails is not an absence here either** (§6.7.6): a
    /// consumer that cannot establish what it acts on halts with
    /// `is_error: true` (`500 storage_error`), and the write still lands —
    /// a halt never reverses a binding.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        // step 5 deletes: the synchronous form this default delegates to (K-63).
        #[allow(clippy::disallowed_methods)]
        Box::pin(std::future::ready(self.on_tree_change(event, ctx)))
    }
}

/// What a pipeline write that may wait returns, and what an awaited Phase-1
/// consumer returns: `Send` on native, where dispatch futures are; not on
/// wasm. The same split as [`LoadFuture`].
#[cfg(not(target_arch = "wasm32"))]
pub type PipelineFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
/// What a pipeline write that may wait returns (wasm: not `Send`).
#[cfg(target_arch = "wasm32")]
pub type PipelineFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + 'a>>;

/// Maximum cascade depth before the system refuses the write (§3.2).
pub const CASCADE_DEPTH_LIMIT: u32 = 32;

/// The §3.2 depth-32 refusal's wire `code` — **`cascade_depth_exceeded`**, as
/// arch's `PROPOSAL-A-STALE-SIGNED-STATEMENT-FAILS-AUTHENTICATION-AND-A-CREATE-NEVER-DESTROYS`
/// §C-1 allocates it (`SYSTEM-COMPOSITION`'s threshold-32 paragraph).
///
/// ⛔ **A refusal with no code has no conformant spelling, and this one reached
/// the wire through a carrier the code-vocabulary gate cannot see.** The depth
/// halt is not an `error_entity(..)` call: it is a [`CascadeHalt`] whose
/// `error_message` becomes the `code` field of a `system/tree/partial-result`
/// in `core/tree`'s `build_partial_result`. `status_code_vocabulary.rs`
/// enumerated **three** carriers — the two refusal-builder calls and a status
/// constant followed by its literal — and the tree has **four**, so two
/// spellings (`cascade_depth_exceeded` and the now-deleted
/// `cross_peer_cascade_depth_exceeded`) shipped without the gate ever asking
/// whether a specification defined them. Naming it `CODE_*` and teaching the
/// gate the fourth carrier is the enforcement point.
pub const CODE_CASCADE_DEPTH_EXCEEDED: &str = "cascade_depth_exceeded";

/// The status that carries [`CODE_CASCADE_DEPTH_EXCEEDED`] — **409** (C-1).
///
/// It was `500`, which claimed *this peer malfunctioned*. The bound is a
/// declared refusal the caller can act on (write less deeply, or break the
/// cycle), which is 409's class, and the write did not commit.
pub const CASCADE_DEPTH_EXCEEDED_STATUS: u32 = 409;

/// Error returned by a SyncTreeHook to intentionally halt the cascade
/// (SYSTEM-COMPOSITION §2.7, PROPOSAL-CASCADE-SEMANTICS §4.2).
///
/// Non-200 from a Phase 1 consumer means intentional halt. Consumer-internal
/// errors that should not halt MUST NOT be returned as CascadeHalt; handle
/// them inside the consumer.
#[derive(Debug, Clone)]
pub struct CascadeHalt {
    pub consumer_name: String,
    /// The §3.3 **status** the halt answers with.
    pub error_code: u32,
    /// The §3.3 **wire `code`** — the string a peer branches on.
    ///
    /// ⛔ **This is a wire member, and for as long as this struct existed it
    /// did not exist: `error_message` was read as the code** by
    /// `core/tree`'s `build_partial_result`, which writes it into the `code`
    /// field of the `system/tree/partial-result` entity. So two halt sites put
    /// `format!("invalid path: {e}")` — a sentence with a colon and a space —
    /// into a field a peer compares for equality, and two more put a spelling
    /// (`cross_peer_cascade_depth_exceeded`) that no specification defined.
    /// Neither was visible to `status_code_vocabulary.rs`, whose carrier list
    /// did not include this one.
    ///
    /// **Splitting the field is the enforcement point**, not a tidy-up: a
    /// non-`Option` field makes every construction site name a code and makes
    /// the compiler find the ones that did not — the same reason
    /// `hello.timestamp` had to stop being an `Option`.
    pub wire_code: String,
    /// The human diagnostic. Never the wire `code`.
    pub error_message: String,
    /// True = internal failure (unexpected error), false = intentional halt
    /// (consumer chose to stop the cascade). Used for routing into
    /// `consumers_halted` vs `consumers_errored` in `CascadeResult`.
    pub is_error: bool,
}

/// Result of a tree write's Phase 1 emit cascade
/// (PROPOSAL-CASCADE-SEMANTICS §4.4 `system/tree/partial-result`).
///
/// Returned by `set_with_context` and similar methods on `LocationIndex`.
/// When `is_complete()` is false, the TreeHandler translates this into
/// a 207 Multi-Status response.
#[derive(Debug, Clone)]
pub struct CascadeResult {
    /// Whether the binding update committed. False only for pre-write
    /// rejections (cascade-depth exceeded, invalid path).
    pub binding_committed: bool,
    /// Names of consumers that completed successfully, in execution order.
    pub consumers_completed: Vec<String>,
    /// Consumer(s) that returned non-200 with intentional halt (`is_error: false`).
    pub consumers_halted: Vec<CascadeHalt>,
    /// Consumer(s) that returned non-200 due to internal failure (`is_error: true`).
    pub consumers_errored: Vec<CascadeHalt>,
    /// Names of consumers that were skipped due to the halt.
    pub consumers_skipped: Vec<String>,
    /// Current cascade depth at the time of the write.
    pub cascade_depth: u32,
}

impl CascadeResult {
    /// True when no consumer halted or errored — the cascade completed fully.
    pub fn is_complete(&self) -> bool {
        self.consumers_halted.is_empty()
            && self.consumers_errored.is_empty()
            && self.binding_committed
    }

    /// Convenience: a fully-successful cascade with no consumers (non-notifying impls).
    pub fn empty_success() -> Self {
        Self {
            binding_committed: true,
            consumers_completed: Vec::new(),
            consumers_halted: Vec::new(),
            consumers_errored: Vec::new(),
            consumers_skipped: Vec::new(),
            cascade_depth: 0,
        }
    }

    /// A fully-successful cascade with the given consumer names.
    pub fn success(consumers: Vec<String>, depth: u32) -> Self {
        Self {
            binding_committed: true,
            consumers_completed: consumers,
            consumers_halted: Vec::new(),
            consumers_errored: Vec::new(),
            consumers_skipped: Vec::new(),
            cascade_depth: depth,
        }
    }

    /// A pre-write rejection (binding did NOT commit).
    pub fn rejected(halt: CascadeHalt, depth: u32) -> Self {
        Self {
            binding_committed: false,
            consumers_completed: Vec::new(),
            consumers_halted: vec![halt],
            consumers_errored: Vec::new(),
            consumers_skipped: Vec::new(),
            cascade_depth: depth,
        }
    }
}

/// ⭐ **What a write that landed reports** (store DRAFT 2 §5.1, §5.3: *an L0
/// write reports what the commit and the chain did*). A write that did not
/// land is not an outcome but a refusal, the caller's error type
/// (`500 storage_error` / `507 storage_full`, or a pre-write refusal's pair).
///
/// ⛔ **A halt is never indistinguishable from a full commit.** The synchronous
/// L0 put discarded its [`CascadeResult`], so a write whose chain stopped
/// reported *saved*; this is the type that carries it out.
#[derive(Debug, Clone)]
pub enum WriteOutcome {
    /// The commit happened and every Phase-1 consumer completed (`200`).
    Committed,
    /// The commit happened and the chain stopped (`207`). The cascade names
    /// who completed, who halted and who was skipped: the content of the
    /// `system/tree/partial-result`. The binding stays.
    Halted(CascadeResult),
}

impl WriteOutcome {
    /// The outcome of a write whose binding committed, or the cascade back
    /// when the write was refused before it bound (`binding_committed: false`).
    pub fn of(cascade: CascadeResult) -> Result<Self, CascadeResult> {
        if !cascade.binding_committed {
            return Err(cascade);
        }
        Ok(if cascade.is_complete() {
            Self::Committed
        } else {
            Self::Halted(cascade)
        })
    }

    /// True for a full commit; false for a halt.
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed)
    }
}

// ---------------------------------------------------------------------------
// NotifyingLocationIndex — emit pathway dispatcher (SYSTEM-COMPOSITION §1.3)
// ---------------------------------------------------------------------------

/// Emit pathway dispatcher: synchronous hooks (Phase 1) + async broadcast (Phase 2).
///
/// On every tree mutation:
/// 1. Write to inner index (tree mutation)
/// 2. No-op suppression (skip if hash unchanged)
/// 3. Fire sync hooks in registration order (cascade-recursive)
/// 4. Fire async broadcast (settled state)
///
/// Hooks are registered after construction via `register_hook()` to solve
/// the chicken-and-egg: engines need the LocationIndex Arc, and the
/// dispatcher needs engine Arcs as hooks.
pub struct NotifyingLocationIndex {
    inner: Arc<dyn LocationIndex>,
    sync_hooks: RwLock<Vec<Arc<dyn SyncTreeHook>>>,
    on_change_broadcast: Arc<dyn Fn(TreeChangeEvent) + Send + Sync>,
    /// Per-chain cascade depth accumulator (P1). Tracks the accumulated
    /// cascade depth for each chain_id across peers, preventing a chain
    /// crossing N peers from allowing N×CASCADE_DEPTH_LIMIT total depth.
    chain_cascade_depths: Mutex<HashMap<String, u32>>,
    /// Registry of extension-contributed context fields (F4).
    context_field_registry: RwLock<Vec<ContextFieldRegistration>>,
    /// Keepers run before a carrying write commits (companion DRAFT 12 item 34).
    pre_bind_hooks: RwLock<Vec<Arc<dyn PreBindHook>>>,
    /// Arrival passes run once a whole merge has committed ([`PostMergeHook`]).
    post_merge_hooks: RwLock<Vec<Arc<dyn PostMergeHook>>>,
}

/// Formal registration of a context field contributed by an extension (F4).
///
/// Registered at peer init via `NotifyingLocationIndex::register_context_field()`.
/// Provides visibility into which extensions write which `ExecutionContext` fields.
#[derive(Debug, Clone)]
pub struct ContextFieldRegistration {
    /// The field name on `ExecutionContext` (e.g., "clock").
    pub field_name: String,
    /// Extension name that writes this field (e.g., "clock/advance").
    pub owner: String,
    /// Human-readable description.
    pub description: String,
}

impl NotifyingLocationIndex {
    pub fn new(
        inner: Arc<dyn LocationIndex>,
        on_change_broadcast: Arc<dyn Fn(TreeChangeEvent) + Send + Sync>,
    ) -> Self {
        Self {
            inner,
            sync_hooks: RwLock::new(Vec::new()),
            on_change_broadcast,
            chain_cascade_depths: Mutex::new(HashMap::new()),
            context_field_registry: RwLock::new(Vec::new()),
            pre_bind_hooks: RwLock::new(Vec::new()),
            post_merge_hooks: RwLock::new(Vec::new()),
        }
    }

    /// Register a keeper that runs before a carrying write commits
    /// ([`PreBindHook`]). Keepers run in registration order.
    pub fn register_pre_bind_hook(&self, hook: Arc<dyn PreBindHook>) {
        self.pre_bind_hooks.write().unwrap().push(hook);
    }

    /// Register an arrival pass run after each committed merge
    /// ([`PostMergeHook`]). Passes run in registration order.
    pub fn register_post_merge_hook(&self, hook: Arc<dyn PostMergeHook>) {
        self.post_merge_hooks.write().unwrap().push(hook);
    }

    /// Register a synchronous hook. Hooks fire in registration order.
    /// Call during peer initialization, after engine construction.
    pub fn register_hook(&self, hook: Arc<dyn SyncTreeHook>) {
        self.sync_hooks.write().unwrap().push(hook);
    }

    /// Register an extension-contributed context field (F4).
    pub fn register_context_field(&self, reg: ContextFieldRegistration) {
        self.context_field_registry.write().unwrap().push(reg);
    }

    /// Return all registered context field descriptions.
    pub fn context_fields(&self) -> Vec<ContextFieldRegistration> {
        self.context_field_registry.read().unwrap().clone()
    }
}

/// The per-write fields a Phase-1 consumer runs under (SYSTEM-COMPOSITION
/// §1.4): the dispatcher sets the consumer's own, then puts the writer's back.
struct Attribution {
    handler_pattern: Option<String>,
    operation: Option<String>,
    capability: Option<Hash>,
    handler_grant: Option<Hash>,
}

impl Attribution {
    fn to_consumer(ctx: &mut ExecutionContext, hook: &dyn SyncTreeHook) -> Self {
        let saved = Self {
            handler_pattern: ctx.handler_pattern.take(),
            operation: ctx.operation.take(),
            capability: ctx.capability.take(),
            handler_grant: ctx.handler_grant.take(),
        };
        ctx.handler_pattern = Some(hook.handler_pattern().to_string());
        ctx.operation = Some(hook.name().to_string());
        saved
    }

    fn restore(self, ctx: &mut ExecutionContext) {
        ctx.handler_pattern = self.handler_pattern;
        ctx.operation = self.operation;
        ctx.capability = self.capability;
        ctx.handler_grant = self.handler_grant;
    }
}

/// One Phase-1 run, prepared: the context at its depth, the event, the hooks.
struct PreparedEvent {
    ctx: ExecutionContext,
    event: TreeChangeEvent,
    hooks: Vec<Arc<dyn SyncTreeHook>>,
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl NotifyingLocationIndex {
    /// This dispatcher's key for its cascade depth ([`cascade_depth`]).
    fn id(&self) -> usize {
        self as *const Self as usize
    }

    /// The depth a write starting now would run its consumers at.
    fn depth_here(&self) -> u32 {
        cascade_depth::current(self.id())
    }

    /// Everything a Phase-1 run does before its first consumer, shared by the
    /// synchronous and the awaited run.
    fn prepare_event(
        &self,
        path: &str,
        hash: Hash,
        previous_hash: Option<Hash>,
        new_hash: Option<Hash>,
        change_type: ChangeType,
        context: Option<ExecutionContext>,
    ) -> PreparedEvent {
        let mut ctx = context.unwrap_or_default();
        ctx.cascade_depth = self.depth_here() + 1;

        // Cross-peer cascade depth tracking (P1): when a chain_id is present,
        // check accumulated depth across peers. This prevents a chain crossing
        // N peers from allowing N×CASCADE_DEPTH_LIMIT total depth.
        //
        // ⛔ **The REFUSAL is pre-write** (`cross_peer_depth_refusal`, called by
        // every write path before it touches `inner`). It sat HERE, after the
        // inner write had committed, and returned `rejected` before Phase 1:
        // a binding that was in the index reported `binding_committed: false`
        // and ran no hook at all — no retention end (so a replaced authority's
        // hold leaked, E-14), no root tracker, no history. Only the
        // accumulation stays here, on the write that happened.
        if let Some(ref chain_id) = ctx.chain_id {
            let mut chain_depths = self.chain_cascade_depths.lock().unwrap();
            let accumulated = chain_depths.entry(chain_id.clone()).or_insert(0);
            *accumulated += ctx.cascade_depth;
        }

        let event = TreeChangeEvent {
            path: path.to_string(),
            hash,
            previous_hash,
            new_hash,
            change_type,
            context: Some(ctx.clone()),
        };

        // Phase 1: synchronous hooks (in registration order).
        // Clone the hook list to avoid holding RwLock during dispatch
        // (hooks may write to tree, triggering nested dispatch calls).
        let hooks: Vec<Arc<dyn SyncTreeHook>> = self.sync_hooks.read().unwrap().clone();
        tracing::Span::current().record("hooks", hooks.len());
        PreparedEvent { ctx, event, hooks }
    }

    /// The consumer at `at` halted: later consumers are skipped and Phase 2
    /// does not fire (§4.2).
    fn halted(
        path: &str,
        halt: CascadeHalt,
        completed: Vec<String>,
        hooks: &[Arc<dyn SyncTreeHook>],
        at: usize,
        depth: u32,
    ) -> CascadeResult {
        let skipped: Vec<String> = hooks[at + 1..]
            .iter()
            .map(|h| h.name().to_string())
            .collect();
        tracing::warn!(
            path = %path,
            consumer = %halt.consumer_name,
            error_code = halt.error_code,
            error = %halt.error_message,
            "cascade halted by Phase 1 consumer"
        );
        let (halted, errored) = if halt.is_error {
            (Vec::new(), vec![halt])
        } else {
            (vec![halt], Vec::new())
        };
        CascadeResult {
            binding_committed: true,
            consumers_completed: completed,
            consumers_halted: halted,
            consumers_errored: errored,
            consumers_skipped: skipped,
            cascade_depth: depth,
        }
    }

    /// Every consumer completed: Phase 2 with the settled context.
    fn settled(
        &self,
        event: TreeChangeEvent,
        ctx: ExecutionContext,
        completed: Vec<String>,
    ) -> CascadeResult {
        // Rebuild the event with post-hook context so Phase 2 consumers
        // (revision, UI, FFI) see the settled execution state.
        let depth = ctx.cascade_depth;
        let settled_event = TreeChangeEvent {
            context: Some(ctx),
            ..event
        };
        // ⛔ Phase 2 is output: announced once the write is kept (`scope::after_commit`).
        let broadcast = self.on_change_broadcast.clone();
        scope::after_commit(Box::new(move || broadcast(settled_event)));
        CascadeResult::success(completed, depth)
    }

    /// Shared dispatch logic: fire sync hooks then broadcast.
    /// Called after the tree mutation and no-op check have passed.
    ///
    /// Returns a `CascadeResult` describing which consumers ran, halted, or
    /// were skipped. On halt, subsequent Phase 1 consumers are skipped and the
    /// Phase 2 broadcast does NOT fire (PROPOSAL-CASCADE-SEMANTICS §4.2).
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            path = %path,
            change = ?change_type,
            hooks = tracing::field::Empty,
        ),
    )]
    fn dispatch_event(
        &self,
        path: &str,
        hash: Hash,
        previous_hash: Option<Hash>,
        new_hash: Option<Hash>,
        change_type: ChangeType,
        context: Option<ExecutionContext>,
    ) -> CascadeResult {
        let PreparedEvent {
            mut ctx,
            event,
            hooks,
        } = self.prepare_event(path, hash, previous_hash, new_hash, change_type, context);
        // The consumers' own writes nest one level below this one.
        let _entered = cascade_depth::enter(self.id(), ctx.cascade_depth);
        let mut completed: Vec<String> = Vec::new();
        for (i, hook) in hooks.iter().enumerate() {
            let saved = Attribution::to_consumer(&mut ctx, hook.as_ref());
            let hook_span = tracing::trace_span!(
                "sync_hook",
                consumer = %hook.name(),
                pattern = %hook.handler_pattern(),
            );
            let result = hook_span.in_scope(|| hook.on_tree_change(&event, &mut ctx));
            saved.restore(&mut ctx);
            if let Err(halt) = result {
                return Self::halted(path, halt, completed, &hooks, i, ctx.cascade_depth);
            }
            completed.push(hook.name().to_string());
        }
        self.settled(event, ctx, completed)
    }

    /// [`Self::dispatch_event`] for an awaited write: each consumer runs its
    /// [`SyncTreeHook::on_tree_change_async`], in the same order, with the
    /// same halting, at a depth carried by this run rather than by the thread.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(
            path = %path,
            change = ?change_type,
            hooks = tracing::field::Empty,
        ),
    )]
    async fn dispatch_event_async(
        &self,
        path: &str,
        hash: Hash,
        previous_hash: Option<Hash>,
        new_hash: Option<Hash>,
        change_type: ChangeType,
        context: Option<ExecutionContext>,
    ) -> CascadeResult {
        use tracing::Instrument;
        let PreparedEvent {
            mut ctx,
            event,
            hooks,
        } = self.prepare_event(path, hash, previous_hash, new_hash, change_type, context);
        let depth = ctx.cascade_depth;
        let run = async {
            let mut completed: Vec<String> = Vec::new();
            for (i, hook) in hooks.iter().enumerate() {
                let saved = Attribution::to_consumer(&mut ctx, hook.as_ref());
                let hook_span = tracing::trace_span!(
                    "sync_hook",
                    consumer = %hook.name(),
                    pattern = %hook.handler_pattern(),
                );
                let result = hook
                    .on_tree_change_async(&event, &mut ctx)
                    .instrument(hook_span)
                    .await;
                saved.restore(&mut ctx);
                if let Err(halt) = result {
                    return Err(Self::halted(path, halt, completed, &hooks, i, depth));
                }
                completed.push(hook.name().to_string());
            }
            Ok(completed)
        };
        match cascade_depth::at_depth(self.id(), depth, run).await {
            Ok(completed) => self.settled(event, ctx, completed),
            Err(halted) => halted,
        }
    }

    /// The cross-peer cascade bound (P1; §3.2's depth-32 across peers), refused
    /// BEFORE the write exactly as the local bound is: the depth the write's
    /// dispatch would record, plus what this chain has accumulated here.
    /// `409 cascade_depth_exceeded` — one bound, one code (C-1).
    fn cross_peer_depth_refusal(
        &self,
        path: &str,
        context: Option<&ExecutionContext>,
    ) -> Option<CascadeResult> {
        let chain_id = context?.chain_id.as_ref()?;
        let depth = self.depth_here() + 1;
        let accumulated = self
            .chain_cascade_depths
            .lock()
            .unwrap()
            .get(chain_id)
            .copied()
            .unwrap_or(0);
        let total = accumulated + depth;
        if total <= CASCADE_DEPTH_LIMIT {
            return None;
        }
        tracing::error!(
            path = %path,
            chain_id = %chain_id,
            local_depth = depth,
            accumulated,
            total,
            "cross-peer cascade depth limit exceeded — refusing write"
        );
        Some(CascadeResult::rejected(
            CascadeHalt {
                consumer_name: "system".to_string(),
                error_code: CASCADE_DEPTH_EXCEEDED_STATUS,
                wire_code: CODE_CASCADE_DEPTH_EXCEEDED.to_string(),
                error_message: format!("cascade depth limit {CASCADE_DEPTH_LIMIT} reached"),
                is_error: false,
            },
            depth,
        ))
    }

    /// ⛔ **Every write's pre-write refusals, in one place, for every write
    /// form** — synchronous and awaited, bind, unbind and the three CAS forms.
    /// A refusal here lands nothing (`binding_committed: false`). The CAS forms
    /// answer it as a mismatch, which is what they answered before.
    fn refused_before_write(
        &self,
        path: &str,
        context: Option<&ExecutionContext>,
    ) -> Option<CascadeResult> {
        // ⛔ **S-7's grow-only reservation is DELETED — revision 12 withdrew
        // it.** Revision 14's S-7 is explicit: *"raw `tree:put` there is
        // allowed as everywhere, and unbinding a marker restores what it
        // revoked."* The hazard is named in prose only (A-52), so a caller
        // whose capability covers `system/capability/revocations/*` can now
        // unbind a marker through this path. Conformant, and a real loss of an
        // enforcement point — named in our report, not hidden here.
        if let Err(e) = entity_entity::EntityUri::validate_absolute_path(path) {
            tracing::error!(
                path = %path,
                error = %e,
                "invalid path — refusing write (§5.4 validate_absolute_path)"
            );
            return Some(CascadeResult::rejected(
                CascadeHalt {
                    consumer_name: "system".to_string(),
                    error_code: 400,
                    wire_code: "invalid_path".to_string(),
                    error_message: format!("invalid path: {}", e),
                    is_error: false,
                },
                0,
            ));
        }

        // Cascade depth check — refuse write at threshold (§4.7 pre-write rejection).
        let depth = self.depth_here();
        if depth >= CASCADE_DEPTH_LIMIT {
            tracing::error!(
                path = %path,
                depth,
                "cascade depth limit reached, refusing write"
            );
            return Some(CascadeResult::rejected(
                CascadeHalt {
                    consumer_name: "system".to_string(),
                    error_code: CASCADE_DEPTH_EXCEEDED_STATUS,
                    wire_code: CODE_CASCADE_DEPTH_EXCEEDED.to_string(),
                    error_message: format!("cascade depth limit {CASCADE_DEPTH_LIMIT} reached"),
                    is_error: false,
                },
                depth,
            ));
        }

        self.cross_peer_depth_refusal(path, context)
    }

    fn set_impl(&self, path: &str, hash: Hash, context: Option<ExecutionContext>) -> CascadeResult {
        if let Some(refused) = self.refused_before_write(path, context.as_ref()) {
            return refused;
        }
        let previous = self.inner.get(path);
        self.inner.set(path, hash);

        // No-op suppression: same hash → no event, no hooks, no broadcast
        let (change_type, previous_hash) = match previous {
            Some(prev) if prev == hash => return CascadeResult::empty_success(),
            Some(prev) => (ChangeType::Modified, Some(prev)),
            None => (ChangeType::Created, None),
        };

        self.dispatch_event(path, hash, previous_hash, Some(hash), change_type, context)
    }

    fn cas_swap_impl(
        &self,
        path: &str,
        expected: Hash,
        new_hash: Hash,
        context: Option<ExecutionContext>,
    ) -> Result<CascadeResult, CasError> {
        if self.refused_before_write(path, context.as_ref()).is_some() {
            return Err(CasError::Mismatch(expected));
        }
        self.inner.compare_and_swap(path, expected, new_hash)?;

        if expected == new_hash {
            return Ok(CascadeResult::empty_success());
        }

        Ok(self.dispatch_event(
            path,
            new_hash,
            Some(expected),
            Some(new_hash),
            ChangeType::Modified,
            context,
        ))
    }

    fn cas_remove_impl(
        &self,
        path: &str,
        expected: Hash,
        context: Option<ExecutionContext>,
    ) -> Result<(Hash, CascadeResult), CasError> {
        if self.refused_before_write(path, context.as_ref()).is_some() {
            return Err(CasError::Mismatch(expected));
        }
        let removed = self.inner.compare_and_remove(path, expected)?;
        let cascade = self.dispatch_event(
            path,
            removed,
            Some(removed),
            None,
            ChangeType::Deleted,
            context,
        );
        Ok((removed, cascade))
    }

    fn cas_create_impl(
        &self,
        path: &str,
        new_hash: Hash,
        context: Option<ExecutionContext>,
    ) -> Result<CascadeResult, CasError> {
        if self.refused_before_write(path, context.as_ref()).is_some() {
            return Err(CasError::Mismatch(Hash::zero()));
        }
        self.inner.compare_and_create(path, new_hash)?;

        Ok(self.dispatch_event(
            path,
            new_hash,
            None,
            Some(new_hash),
            ChangeType::Created,
            context,
        ))
    }

    fn remove_impl(
        &self,
        path: &str,
        context: Option<ExecutionContext>,
    ) -> (Option<Hash>, CascadeResult) {
        if let Some(refused) = self.refused_before_write(path, context.as_ref()) {
            return (None, refused);
        }
        let removed = self.inner.remove(path);
        if let Some(prev) = removed {
            let cascade =
                self.dispatch_event(path, prev, Some(prev), None, ChangeType::Deleted, context);
            (Some(prev), cascade)
        } else {
            (None, CascadeResult::empty_success())
        }
    }

    // -- The awaited writes: the same steps, each consumer awaited ----------

    async fn set_async_impl(
        &self,
        path: &str,
        hash: Hash,
        context: ExecutionContext,
    ) -> CascadeResult {
        if let Some(refused) = self.refused_before_write(path, Some(&context)) {
            return refused;
        }
        // ⛔ A previous binding the index cannot read is refused before the
        // write (§6.7.6 item 3): binding over it would report `Created` for a
        // replacement, and the consumers would end nothing they hold for it.
        let previous = match self.inner.lookup(path).await {
            Ok(previous) => previous,
            Err(e) => return storage_refusal(path, &e, self.depth_here()),
        };
        self.inner.set(path, hash);
        let (change_type, previous_hash) = match previous {
            Some(prev) if prev == hash => return CascadeResult::empty_success(),
            Some(prev) => (ChangeType::Modified, Some(prev)),
            None => (ChangeType::Created, None),
        };
        self.dispatch_event_async(
            path,
            hash,
            previous_hash,
            Some(hash),
            change_type,
            Some(context),
        )
        .await
    }

    async fn remove_async_impl(
        &self,
        path: &str,
        context: ExecutionContext,
    ) -> (Option<Hash>, CascadeResult) {
        if let Some(refused) = self.refused_before_write(path, Some(&context)) {
            return (None, refused);
        }
        match self.inner.remove(path) {
            Some(prev) => {
                let cascade = self
                    .dispatch_event_async(
                        path,
                        prev,
                        Some(prev),
                        None,
                        ChangeType::Deleted,
                        Some(context),
                    )
                    .await;
                (Some(prev), cascade)
            }
            None => (None, CascadeResult::empty_success()),
        }
    }

    async fn cas_swap_async_impl(
        &self,
        path: &str,
        expected: Hash,
        new_hash: Hash,
        context: ExecutionContext,
    ) -> Result<CascadeResult, CasError> {
        if self.refused_before_write(path, Some(&context)).is_some() {
            return Err(CasError::Mismatch(expected));
        }
        self.inner.compare_and_swap(path, expected, new_hash)?;
        if expected == new_hash {
            return Ok(CascadeResult::empty_success());
        }
        Ok(self
            .dispatch_event_async(
                path,
                new_hash,
                Some(expected),
                Some(new_hash),
                ChangeType::Modified,
                Some(context),
            )
            .await)
    }

    async fn cas_remove_async_impl(
        &self,
        path: &str,
        expected: Hash,
        context: ExecutionContext,
    ) -> Result<(Hash, CascadeResult), CasError> {
        if self.refused_before_write(path, Some(&context)).is_some() {
            return Err(CasError::Mismatch(expected));
        }
        let removed = self.inner.compare_and_remove(path, expected)?;
        let cascade = self
            .dispatch_event_async(
                path,
                removed,
                Some(removed),
                None,
                ChangeType::Deleted,
                Some(context),
            )
            .await;
        Ok((removed, cascade))
    }

    async fn cas_create_async_impl(
        &self,
        path: &str,
        new_hash: Hash,
        context: ExecutionContext,
    ) -> Result<CascadeResult, CasError> {
        if self.refused_before_write(path, Some(&context)).is_some() {
            return Err(CasError::Mismatch(Hash::zero()));
        }
        self.inner.compare_and_create(path, new_hash)?;
        Ok(self
            .dispatch_event_async(
                path,
                new_hash,
                None,
                Some(new_hash),
                ChangeType::Created,
                Some(context),
            )
            .await)
    }

    async fn keep_before_bind_async_impl(
        &self,
        path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Vec<PreBindRelease> {
        if carried.is_empty() {
            return Vec::new();
        }
        let hooks: Vec<Arc<dyn PreBindHook>> = self.pre_bind_hooks.read().unwrap().clone();
        let mut releases = Vec::new();
        for hook in &hooks {
            if let Some(release) = hook.before_bind_async(path, hash, carried, binds).await {
                releases.push(release);
            }
        }
        releases
    }
}

/// A write refused before it touched the index because a read it rests on
/// failed: `500 storage_error`, nothing landed.
fn storage_refusal(path: &str, error: &StoreError, depth: u32) -> CascadeResult {
    tracing::error!(path = %path, error = %error, "index read failed — refusing write");
    CascadeResult::rejected(
        CascadeHalt {
            consumer_name: "system".to_string(),
            error_code: 500,
            wire_code: "storage_error".to_string(),
            error_message: format!("the index could not be read at {path}: {error}"),
            is_error: true,
        },
        depth,
    )
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl LocationIndex for NotifyingLocationIndex {
    fn set(&self, path: &str, hash: Hash) {
        let _ = self.set_impl(path, hash, None);
    }

    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }

    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        self.remove_impl(path, None).0
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.inner.list(prefix)
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        self.cas_swap_impl(path, expected, new_hash, None)
            .map(|_| ())
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        self.cas_remove_impl(path, expected, None).map(|(h, _)| h)
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        self.cas_create_impl(path, new_hash, None).map(|_| ())
    }

    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        self.inner.lookup(path)
    }

    fn probe<'a>(&'a self, path: &'a str) -> IndexFuture<'a, bool> {
        self.inner.probe(path)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> IndexFuture<'a, ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

/// The pipeline half: what a write runs above the store (K-54 (b)).
// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl WritePipeline for NotifyingLocationIndex {
    fn set_with_context(&self, path: &str, hash: Hash, ctx: ExecutionContext) -> CascadeResult {
        self.set_impl(path, hash, Some(ctx))
    }

    fn merge_committed(&self, applied: &[(String, Hash)]) {
        // Cloned so no lock is held while a pass writes through this index.
        let hooks: Vec<Arc<dyn PostMergeHook>> = self.post_merge_hooks.read().unwrap().clone();
        for hook in hooks {
            hook.after_merge(applied);
        }
    }

    fn set_with_context_carrying(
        &self,
        path: &str,
        hash: Hash,
        ctx: ExecutionContext,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> CascadeResult {
        // Retain, keep — then bind, then release.
        let releases = self.keep_before_bind(path, hash, carried, binds);
        let result = self.set_impl(path, hash, Some(ctx));
        for release in releases {
            release();
        }
        result
    }

    fn keep_before_bind(
        &self,
        path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Vec<PreBindRelease> {
        if carried.is_empty() {
            return Vec::new();
        }
        // The hook list is cloned so no lock is held while a keeper writes its
        // signature pointers (a nested, non-carrying write through this index).
        let hooks: Vec<Arc<dyn PreBindHook>> = self.pre_bind_hooks.read().unwrap().clone();
        hooks
            .iter()
            .filter_map(|h| h.before_bind(path, hash, carried, binds))
            .collect()
    }

    fn remove_with_context(
        &self,
        path: &str,
        ctx: ExecutionContext,
    ) -> (Option<Hash>, CascadeResult) {
        self.remove_impl(path, Some(ctx))
    }

    fn compare_and_swap_with_context(
        &self,
        path: &str,
        expected: Hash,
        new_hash: Hash,
        ctx: ExecutionContext,
    ) -> Result<CascadeResult, CasError> {
        self.cas_swap_impl(path, expected, new_hash, Some(ctx))
    }

    fn compare_and_remove_with_context(
        &self,
        path: &str,
        expected: Hash,
        ctx: ExecutionContext,
    ) -> Result<(Hash, CascadeResult), CasError> {
        self.cas_remove_impl(path, expected, Some(ctx))
    }

    fn compare_and_create_with_context(
        &self,
        path: &str,
        new_hash: Hash,
        ctx: ExecutionContext,
    ) -> Result<CascadeResult, CasError> {
        self.cas_create_impl(path, new_hash, Some(ctx))
    }

    fn set_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, CascadeResult> {
        Box::pin(self.set_async_impl(path, hash, ctx))
    }

    fn set_carrying_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        ctx: EmitContext,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, CascadeResult> {
        Box::pin(async move {
            // Retain, keep — then bind, then release.
            let releases = self
                .keep_before_bind_async_impl(path, hash, carried, binds)
                .await;
            let result = self.set_async_impl(path, hash, ctx).await;
            for release in releases {
                release();
            }
            result
        })
    }

    fn keep_before_bind_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, Vec<PreBindRelease>> {
        Box::pin(self.keep_before_bind_async_impl(path, hash, carried, binds))
    }

    fn merge_committed_async<'a>(
        &'a self,
        applied: &'a [(String, Hash)],
    ) -> PipelineFuture<'a, ()> {
        Box::pin(async move {
            let hooks: Vec<Arc<dyn PostMergeHook>> = self.post_merge_hooks.read().unwrap().clone();
            for hook in hooks {
                hook.after_merge_async(applied).await;
            }
        })
    }

    fn remove_async<'a>(
        &'a self,
        path: &'a str,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, (Option<Hash>, CascadeResult)> {
        Box::pin(self.remove_async_impl(path, ctx))
    }

    fn compare_and_swap_async<'a>(
        &'a self,
        path: &'a str,
        expected: Hash,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<CascadeResult, CasError>> {
        Box::pin(self.cas_swap_async_impl(path, expected, new_hash, ctx))
    }

    fn compare_and_remove_async<'a>(
        &'a self,
        path: &'a str,
        expected: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<(Hash, CascadeResult), CasError>> {
        Box::pin(self.cas_remove_async_impl(path, expected, ctx))
    }

    fn compare_and_create_async<'a>(
        &'a self,
        path: &'a str,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<CascadeResult, CasError>> {
        Box::pin(self.cas_create_async_impl(path, new_hash, ctx))
    }
}

// ---------------------------------------------------------------------------
// Content store events — parallel to tree change events (§6.9)
// ---------------------------------------------------------------------------

/// Event emitted when a new entity is stored in the content store.
///
/// Per GUIDE-INSPECTABILITY v1.2 §2.1 #1: `is_new` surfaces the
/// "fires only on genuinely new entity" invariant as a typed field so
/// cross-impl observers can decode uniformly. Always `true` at the fire
/// site today (duplicate puts are short-circuited in
/// `NotifyingContentStore::put`); reserved for future use if the dedup
/// posture changes.
#[derive(Debug, Clone)]
pub struct ContentStoreEvent {
    pub hash: Hash,
    pub entity: Entity,
    pub is_new: bool,
}

/// A synchronous consumer of content store events.
///
/// Hooks fire inline during `put()`, in registration order, before the async
/// broadcast. Parallel to `SyncTreeHook` for the location index pathway.
pub trait SyncContentHook: Send + Sync {
    /// Process a content store event synchronously.
    ///
    /// Called only for genuinely new entities (not duplicate puts).
    fn on_content_stored(&self, event: &ContentStoreEvent) -> Result<(), CascadeHalt>;

    /// Stable consumer name for diagnostics.
    fn name(&self) -> &str;
}

// ---------------------------------------------------------------------------
// NotifyingContentStore — content store emit pathway
// ---------------------------------------------------------------------------

/// Emit pathway dispatcher for content store: sync hooks + async broadcast.
///
/// On every `put()` that stores a genuinely new entity:
/// 1. Delegate to inner store
/// 2. Fire sync hooks in registration order
/// 3. Fire async broadcast
///
/// Duplicate puts (entity already in store) are no-ops — no hooks or
/// broadcast fire, matching content-addressed idempotency semantics.
pub struct NotifyingContentStore {
    inner: Arc<dyn ContentStore>,
    sync_hooks: RwLock<Vec<Arc<dyn SyncContentHook>>>,
    on_store_broadcast: Arc<dyn Fn(ContentStoreEvent) + Send + Sync>,
    /// Whether the broadcast has anyone to tell ([`Self::with_listeners`]).
    listening: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl NotifyingContentStore {
    pub fn new(
        inner: Arc<dyn ContentStore>,
        on_store_broadcast: Arc<dyn Fn(ContentStoreEvent) + Send + Sync>,
    ) -> Self {
        Self {
            inner,
            sync_hooks: RwLock::new(Vec::new()),
            on_store_broadcast,
            listening: Arc::new(|| true),
        }
    }

    /// Say whether the broadcast has any receiver. With no hook and no
    /// receiver a put builds no event: the event owns a clone of the entity,
    /// so without this every body stored was copied once more for nobody
    /// (`B-153` P3, measured on the browser's upload path). ⚠ A receiver that
    /// subscribes and does not keep up holds every event it has not read, up
    /// to the channel's capacity: whole bodies, not headers.
    pub fn with_listeners(mut self, listening: Arc<dyn Fn() -> bool + Send + Sync>) -> Self {
        self.listening = listening;
        self
    }

    /// Register a synchronous hook. Hooks fire in registration order.
    /// Call during peer initialization, after engine construction.
    pub fn register_hook(&self, hook: Arc<dyn SyncContentHook>) {
        self.sync_hooks.write().unwrap().push(hook);
    }
}

impl ContentStore for NotifyingContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash = entity.content_hash;

        // Check if entity already exists — skip hooks/broadcast AND the
        // backend write for duplicates. The inner store is content-addressed
        // (put is idempotent on the same hash) so returning the existing hash
        // is semantically equivalent; on SQLite-backed inner stores this
        // avoids an INSERT OR REPLACE roundtrip on every dedup. H-G3 Layer 1.
        if self.inner.has(&hash) {
            return Ok(hash);
        }

        let hooks: Vec<Arc<dyn SyncContentHook>> = self.sync_hooks.read().unwrap().clone();
        if hooks.is_empty() && !(self.listening)() {
            return self.inner.put(entity);
        }

        // Store the entity in the inner store.
        let result = self.inner.put(entity.clone())?;

        let event = ContentStoreEvent {
            hash,
            entity,
            is_new: true,
        };

        // Phase 1: synchronous hooks in registration order.
        for hook in &hooks {
            if let Err(halt) = hook.on_content_stored(&event) {
                tracing::warn!(
                    hash = %hash,
                    consumer = %halt.consumer_name,
                    error_code = halt.error_code,
                    error = %halt.error_message,
                    "content store cascade halted by sync hook"
                );
                // Content store hooks halting is logged but the entity is
                // already stored (content-addressed stores are append-only).
                // Return success — the entity IS stored.
                return Ok(result);
            }
        }

        // Phase 2: async broadcast.
        let broadcast = self.on_store_broadcast.clone();
        scope::after_commit(Box::new(move || broadcast(event)));

        Ok(result)
    }

    // step 5 deletes: the wrapper's own `get` forwards to the inner store's
    // until `ContentStore::get` goes; `load` forwards below.
    #[allow(clippy::disallowed_methods)]
    fn get(&self, hash: &Hash) -> Option<Entity> {
        self.inner.get(hash)
    }

    fn has(&self, hash: &Hash) -> bool {
        self.inner.has(hash)
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        self.inner.header(hash)
    }

    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.inner.load(hash)
    }

    fn remove(&self, hash: &Hash) -> bool {
        self.inner.remove(hash)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }
}

/// What an entity is, without its body: its type and how many bytes its body is.
///
/// For a caller that needs only to classify or count an entity — a type filter, a
/// size total — so it never reads, or clones, a body (`DESIGN-2026-11-15-b` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub entity_type: String,
    /// `entity.data.len()`.
    pub size: u64,
}

impl Header {
    pub fn of(entity: &Entity) -> Self {
        Self {
            entity_type: entity.entity_type.clone(),
            size: entity.data.len() as u64,
        }
    }
}

/// What [`ContentStore::load`] answers: the entity, `Ok(None)` when it is not
/// held, and **`Err` when it is held and cannot be produced** — a read that
/// failed, or bytes that do not re-hash to their key. `EIO` is not `ENOENT`
/// (`entity-browser-rust` `DESIGN-2026-11-16-b` §1): an error is never absence.
pub type LoadResult = Result<Option<Entity>, StoreError>;

/// `entity` re-hashes to its key (`DESIGN-2026-11-16-b` §1: content addressing
/// is the checksum). Every store that reads bodies off a medium asks it before
/// answering one: bytes that do not re-hash are `Err`, never the entity.
#[cfg(any(
    test,
    feature = "sqlite",
    all(target_arch = "wasm32", feature = "wasm-idb-persist")
))]
pub(crate) fn rehashes(entity: &Entity) -> bool {
    Hash::compute_format(
        &entity.entity_type,
        &entity.data,
        entity.content_hash.format_code(),
    )
    .is_ok_and(|h| h == entity.content_hash)
}

/// ⚠ **Collapses a store error to absence** — what every `load` caller did
/// before [`LoadResult`] could tell them apart. Logged, never silent. A caller
/// whose answer can carry `500 storage_error` matches the `Err` instead. K-41
/// decided every site: the one use left is `content:get`, whose `missing`
/// EXTENSION-CONTENT §6.2 defines as *retry later*; a new use owes the same
/// reading, at the call site.
pub fn error_as_absent(result: LoadResult, hash: &Hash) -> Option<Entity> {
    match result {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(%hash, error = %e, "a held entity could not be read — answered as not held");
            None
        }
    }
}

/// What [`ContentStore::load`] returns: `Send` on native, where handlers are
/// `Send`; not on wasm, where a store's futures (IndexedDB) cannot be. The same
/// split as `entity_handler::Handler`.
#[cfg(not(target_arch = "wasm32"))]
pub type LoadFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = LoadResult> + Send + 'a>>;
/// What [`ContentStore::load`] returns (wasm: not `Send`).
#[cfg(target_arch = "wasm32")]
pub type LoadFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = LoadResult> + 'a>>;

/// What an index read that may wait answers (A-17f-3): the value, or **`Err`
/// when the index cannot say** — a read that failed or a record that does not
/// decode. As with [`LoadResult`], an error is never absence.
pub type IndexResult<T> = Result<T, StoreError>;
/// What [`LocationIndex::lookup`], [`LocationIndex::probe`] and
/// [`LocationIndex::scan`] return.
#[cfg(not(target_arch = "wasm32"))]
pub type IndexFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = IndexResult<T>> + Send + 'a>>;
/// What an index read that may wait returns (wasm: not `Send`).
#[cfg(target_arch = "wasm32")]
pub type IndexFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = IndexResult<T>> + 'a>>;

/// An index answer that is already known, as an [`IndexFuture`]. The form an
/// index whose map is in memory writes its waiting reads in.
pub fn index_ready<'a, T: Send + 'a>(answer: IndexResult<T>) -> IndexFuture<'a, T> {
    Box::pin(std::future::ready(answer))
}

/// One page of [`LocationIndex::scan`]: entries in path order, and the cursor
/// for the next page — the last path returned, passed back as `after` — or
/// `None` when the prefix is exhausted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScanPage {
    pub entries: Vec<LocationEntry>,
    pub next: Option<String>,
}

/// The page size [`scan_all`] asks for.
pub const SCAN_PAGE: usize = 1024;

/// One page of `entries` (already in path order, all under the prefix) after
/// `after`, at most `limit`. The paging rule every in-memory index shares, so
/// a cursor means the same thing on each.
pub fn page_of(
    entries: impl IntoIterator<Item = LocationEntry>,
    after: Option<&str>,
    limit: usize,
) -> ScanPage {
    let mut it = entries
        .into_iter()
        .filter(|e| after.is_none_or(|a| e.path.as_str() > a))
        .peekable();
    let mut out = Vec::with_capacity(limit.min(SCAN_PAGE));
    while out.len() < limit {
        match it.next() {
            Some(e) => out.push(e),
            None => break,
        }
    }
    let next = match (it.peek(), out.last()) {
        (Some(_), Some(last)) => Some(last.path.clone()),
        _ => None,
    };
    ScanPage { entries: out, next }
}

/// Every entry under `prefix`, read page by page through
/// [`LocationIndex::scan`]: the waiting, failing form of [`LocationIndex::list`]
/// for a caller that does need the whole set.
pub async fn scan_all(index: &dyn LocationIndex, prefix: &str) -> IndexResult<Vec<LocationEntry>> {
    let mut out = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = index.scan(prefix, after.as_deref(), SCAN_PAGE).await?;
        out.extend(page.entries);
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(out),
        }
    }
}

/// A content-addressed entity store.
///
/// Entities are stored by their content hash. Implementations must be
/// safe for concurrent access (interior mutability via locks).
pub trait ContentStore: Send + Sync {
    /// Store an entity, keyed by its content hash. Returns the hash.
    fn put(&self, entity: Entity) -> Result<Hash, StoreError>;

    /// Retrieve an entity by its content hash.
    fn get(&self, hash: &Hash) -> Option<Entity>;

    /// Check whether an entity exists.
    fn has(&self, hash: &Hash) -> bool;

    /// The entity's type and size, without its body. Ask this, never
    /// `get(..).map(|e| e.entity_type)`, when the body is not needed: a store
    /// that keeps large bodies on disk answers a header from memory and a
    /// synchronous `get` of a large body with `None`.
    ///
    /// The default reads the body; a store that can answer without it does.
    // step 5: a synchronous trait method's default; every store that keeps a
    // body off memory overrides it.
    #[allow(clippy::disallowed_methods)]
    fn header(&self, hash: &Hash) -> Option<Header> {
        self.get(hash).map(|e| Header::of(&e))
    }

    /// Any held body, in memory or not. **The read for a caller that can
    /// await**: a store that keeps large bodies on disk reads one here, where
    /// a synchronous `get` of it is `None` (`DESIGN-2026-11-15-b` §2).
    ///
    /// The body comes back by value and the caller holds it as long as it
    /// needs it; nothing is pinned. **`Err` is not absence** ([`LoadResult`]).
    /// The default is `get`, which is the whole answer for a store that keeps
    /// every body in memory.
    // step 5: the default `load` IS the in-memory `get`, until `get` is
    // deleted and every store states its own `load`.
    #[allow(clippy::disallowed_methods)]
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        Box::pin(std::future::ready(Ok(self.get(hash))))
    }

    /// Remove an entity. Returns true if it was present.
    fn remove(&self, hash: &Hash) -> bool;

    /// Return the number of stored entities.
    fn len(&self) -> usize;

    /// Check if the store is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Failure modes for compare-and-swap operations on a `LocationIndex`.
///
/// Returned when the caller's `expected` hash does not match the path's
/// current binding (ENTITY-CORE-PROTOCOL §3.9 — 409 `hash_mismatch`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasError {
    /// A binding exists at the path but its hash differs from `expected`.
    Mismatch(Hash),
    /// No binding exists at the path.
    NotFound,
}

/// A path → hash index for the entity tree.
///
/// Maps string paths to content hashes. Implementations must be
/// safe for concurrent access.
/// Whether `path` may be used as a **storage key** (§5.4 — 0.8.2.21).
///
/// > *"Path validation is a property of the BOUNDARY, not of the channel. Every
/// > path that reaches the location index, the content store, or the tree is
/// > validated at that boundary — whatever carried it… A path that
/// > canonicalizes to `NEVER_MATCH` MUST NOT be stored, used as a storage key,
/// > or resolved against the tree."*
///
/// **This is the second of two independent layers and neither substitutes for
/// the other** (EXTENSION-TREE v4.9 states it in those words). The handler's
/// `400 invalid_path` is what the *caller* is told; this is what makes the
/// operation safe if some future call site forgets to tell them — which is not
/// hypothetical, because the channel that produced the sibling's remote DoS
/// (`params`) had no admission step at all and the one before it (`resource`)
/// did.
///
/// ⚠ **Structural rules only, and the omission is deliberate and scoped.** This
/// rejects the shapes §1.4 forbids at *every* layer: control characters, empty
/// segments, the reserved dot tokens as whole segments, and the `NEVER_MATCH`
/// sentinel itself. It does **not** apply `validate_absolute_path`'s
/// first-segment-is-a-peer-id clause, because that clause's own doc comment
/// scopes it to *"the protocol boundary on tree paths"* — this index is also the
/// toolkit-deployment substrate (`ARCHITECTURE.md`'s data-toolkit role), where
/// keys are legitimately not peer-qualified. Enforcing the peer-id rule here
/// would refuse writes no protocol surface can produce and no spec sentence
/// forbids. Stated rather than left as a silent narrowing.
///
/// **Two call sites, not four.** `OpfsLocationIndex` and `IdbLocationIndex`
/// both delegate their `set` to an inner `MemoryLocationIndex`, so guarding
/// `Memory` covers three backends; `Sqlite` holds its own map and is the
/// second. A new backend that does not delegate owes this call — the
/// enumeration is `grep -rn 'impl LocationIndex for'`, and
/// `every_backend_refuses_a_malformed_storage_key` is where it is checked —
/// **`tests/reserved_subtrees.rs`**, which is where S-7's grow-only sweep lives
/// too, because the two rules have the same shape (a property of the index
/// boundary each backend enforces for itself).
///
/// ⚠ **That test did not exist until 2026-10-07, and this sentence named it
/// anyway.** A doc comment that cites a gate by name reads exactly like a
/// gate, and the citation is what stops the next reader looking. When you name
/// an enforcement point, write it in the same edit.
pub fn path_is_storable(path: &str) -> bool {
    if path.is_empty() || path == entity_entity::NEVER_MATCH {
        return false;
    }
    // ⛔ **§1.4's rules through their ONE predicate** (post-`0.8.3.29` D-16 /
    // F163) — control characters are **C0 and DEL**, not `char::is_control`'s
    // Unicode `Cc`, which drags in C1 (U+0080–U+009F) and so refused
    // `a\u{85}b` — a path D-16 rules admitted and the rest of the cohort
    // stores. A key one peer binds has to be bindable on every peer sharing
    // the tree; over-refusing breaks that at the seam just as under-refusing
    // does.
    if !entity_entity::path_rules_hold(path) {
        return false;
    }
    !path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
}

// ⛔ **THE GROW-ONLY RESERVATION IS DELETED — revision 12 withdrew it.**
//
// Out with it: the `GROW_ONLY_PREFIXES` re-export, `reserved_grow_only_prefix`,
// `grow_only_violation`, and the guard at all six call sites (layer 1 in
// `set_impl`/`remove_impl`, layer 2 in the memory and sqlite backends).
//
// Revision 14's S-7 says what replaced it, and it is not another mechanism:
// *"A marker is written by `revoke` under the capability handler's own grant;
// **raw `tree:put` there is allowed as everywhere**, and unbinding a marker
// restores what it revoked."* Plus A-52's §6.2 sentence: *"Write authority over
// `system/capability/revocations/` is authority to restore anything revoked.
// Grant it as you would grant administration."* **No content check is added to
// `tree:put`.**
//
// ⚠ **This is the one revision-12 deletion that gives up a guard rather than a
// burden, and both go and this seat routed the hole before arch ruled.** go's
// `-10-11-a` §4 item 2 named un-revocation by write authority and by revision
// checkout; arch answered with prose in revision 14. So: a capability covering
// `system/capability/revocations/*` can now unbind a marker and restore a
// revoked chain, and a capability covering `system/` can check out a revision
// from before a revocation. Both are conformant to revision 14. Named in our
// report; **do not reinstate a reservation here without a ruling**, because a
// peer that refuses what the cohort admits is the other kind of defect.
//
// ⚠ **`path_is_storable`'s §5.4 malformed-path guard is a DIFFERENT check and
// it stays**, at both layers. It was described in the same doc comment as the
// reservation and shares its two-layer shape; only the reservation went.

/// The code the reservation refuses with. §3.3's 403 family splits by **whose**
/// authority failed, and this is neither: it is a reservation that binds every
/// caller including the peer's own operator, so it is `permission_denied` —
/// *the write itself is not available here* — which is what arch confirmed
/// (rev 4 §10.2, go `-06-f` §4: *"S-10 refusals on `tree:put` → `403
/// permission_denied`, confirmed: the reservation's code"*).
pub const CODE_PERMISSION_DENIED: &str = "permission_denied";

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
pub trait LocationIndex: Send + Sync {
    /// Set a path to point to a hash.
    ///
    /// **A write at a path [`path_is_storable`] refuses is dropped, not
    /// panicked on** (§5.4 — 0.8.2.21). `set` has no error channel, so the
    /// refusal is a no-op plus a `warn`: the caller-facing diagnostic is the
    /// handler's `400 invalid_path`, and this layer exists so that a call site
    /// which never produced one cannot corrupt the key space.
    fn set(&self, path: &str, hash: Hash);

    /// Get the hash at a path.
    fn get(&self, path: &str) -> Option<Hash>;

    /// Check whether a path exists.
    fn has(&self, path: &str) -> bool;

    /// Remove a path. Returns the previous hash if it existed.
    fn remove(&self, path: &str) -> Option<Hash>;

    /// List all entries matching a prefix, sorted by path.
    fn list(&self, prefix: &str) -> Vec<LocationEntry>;

    /// Count entries matching `prefix` without materializing them.
    ///
    /// Empty prefix MUST be O(1); non-empty SHOULD be O(log N + matches).
    /// Implementations MUST NOT allocate per-entry intermediate state — the
    /// whole point of this method is to skip `list().len()`'s
    /// Vec<LocationEntry> allocation on render-tick callers like
    /// `PeerContext::path_count`.
    ///
    /// Cross-impl convention: mirrors `LenPrefix(prefix)` in the Go
    /// reference.
    fn len_prefix(&self, prefix: &str) -> usize;

    /// ⛔ **The index reads that may wait and fail (A-17f-3).** `get`, `has`
    /// and `list` answer from memory and stop the process on a bad read; these
    /// are the forms a medium that holds its index off-heap can answer, and the
    /// ones a call site reaches for when it is made async (PLAN-2026-11-18-a
    /// step 3 onward). A failure is `Err`, never absence.
    ///
    /// ⚠ **Each implementation states all three** (gate
    /// `every_location_index_states_its_waiting_reads`), and a wrapper does
    /// not forward blindly: an index with an overlay answers what its own
    /// `get` answers. The defaults are the in-memory answer.
    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        index_ready(Ok(self.get(path)))
    }

    /// Whether a path is bound, as a read that may wait and fail.
    fn probe<'a>(&'a self, path: &'a str) -> IndexFuture<'a, bool> {
        index_ready(Ok(self.has(path)))
    }

    /// At most `limit` entries under `prefix` with a path after `after`, in
    /// path order — a fallible cursor over [`list`](Self::list), so no read
    /// materializes an unbounded set. [`scan_all`] walks every page.
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> IndexFuture<'a, ScanPage> {
        index_ready(Ok(page_of(self.list(prefix), after, limit)))
    }

    /// Atomically set the binding at `path` to `new_hash`, only if the
    /// current binding equals `expected` (ENTITY-CORE-PROTOCOL §3.9).
    ///
    /// The default implementation is a non-atomic `get`+`set` and is
    /// acceptable only for single-threaded or deprecated backends. Real
    /// backends MUST override this with an atomic implementation.
    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        match self.get(path) {
            Some(current) if current == expected => {
                self.set(path, new_hash);
                Ok(())
            }
            Some(other) => Err(CasError::Mismatch(other)),
            None => Err(CasError::NotFound),
        }
    }

    /// Atomically remove the binding at `path`, only if the current
    /// binding equals `expected`. Returns the removed hash on success.
    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        match self.get(path) {
            Some(current) if current == expected => {
                Ok(self.remove(path).expect("binding existed under our read"))
            }
            Some(other) => Err(CasError::Mismatch(other)),
            None => Err(CasError::NotFound),
        }
    }

    /// Atomically bind `path` to `new_hash`, only if the path is currently
    /// unbound. V7 §3.9 (v7.50) CAS-create: callers signal "expect absent"
    /// with `expected_hash = zero` in `tree:put`. Returns `CasError::Mismatch`
    /// carrying the existing binding when the path is already bound.
    ///
    /// The default impl is a non-atomic `get` + `set`. Concrete backends MUST
    /// override with an atomic implementation for correctness under
    /// concurrency.
    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        match self.get(path) {
            Some(current) => Err(CasError::Mismatch(current)),
            None => {
                self.set(path, new_hash);
                Ok(())
            }
        }
    }
}

/// ⛔ **The write pipeline (K-54 (b)): what a write runs ABOVE the store** —
/// the Phase-1 consumers ([`SyncTreeHook`]), cascade depth, the keepers
/// ([`PreBindHook`]) and the arrival passes ([`PostMergeHook`]). **Not a
/// storage method:** a backend implements [`LocationIndex`] and never this, so
/// no backend and no wrapper index has a pipeline method to forget to delegate
/// (the defect `carrying_write_delegation.rs` existed for).
///
/// [`NotifyingLocationIndex`] is the pipeline. [`Unhooked`] is the named
/// absence of one, for a deployment with no dispatcher.
///
/// ⚠ **A plain [`LocationIndex::set`] on the pipeline runs its hooks too**,
/// with no context: about 400 writers bind that way. They move to the
/// pipeline's awaitable writes in step 4 (`PLAN-2026-11-18-a`), not here.
// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
pub trait WritePipeline: LocationIndex {
    /// Bind `path → hash` with the context the hooks attribute it to.
    fn set_with_context(&self, path: &str, hash: Hash, ctx: EmitContext) -> CascadeResult;

    /// Bind `path → hash` for a write that CARRIES entities — a sync's
    /// envelope — so the [`PreBindHook`] keepers keep what the statement relies
    /// on before it is reachable (companion DRAFT 12 item 34). `binds` is every
    /// hash the same write binds — what a keeper may select from besides bound
    /// state.
    fn set_with_context_carrying(
        &self,
        path: &str,
        hash: Hash,
        ctx: EmitContext,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> CascadeResult;

    /// Run the [`PreBindHook`] keepers for `path → hash`, about to bind
    /// CARRYING `carried`, and return their releases — to be called once the
    /// binding has committed or been refused. The keep half of
    /// [`WritePipeline::set_with_context_carrying`], for a write that binds by
    /// another road: a `tree:put`, whose compare-and-swap forms have no
    /// carrying variant (the put keeper, ruled *keep*: arch
    /// `ROUTING-2026-11-06-a` §3, A-R38-3).
    fn keep_before_bind(
        &self,
        path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &HashSet<Hash>,
    ) -> Vec<PreBindRelease>;

    /// A `system/tree:merge` (or a binding `system/tree:put`) has committed
    /// every binding in `applied`, in its bind order: run the [`PostMergeHook`]
    /// arrival passes.
    fn merge_committed(&self, applied: &[(String, Hash)]);

    /// Remove a path with the context the hooks attribute it to.
    fn remove_with_context(&self, path: &str, ctx: EmitContext) -> (Option<Hash>, CascadeResult);

    /// [`LocationIndex::compare_and_swap`], with context.
    fn compare_and_swap_with_context(
        &self,
        path: &str,
        expected: Hash,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> Result<CascadeResult, CasError>;

    /// [`LocationIndex::compare_and_remove`], with context.
    fn compare_and_remove_with_context(
        &self,
        path: &str,
        expected: Hash,
        ctx: EmitContext,
    ) -> Result<(Hash, CascadeResult), CasError>;

    /// [`LocationIndex::compare_and_create`], with context.
    fn compare_and_create_with_context(
        &self,
        path: &str,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> Result<CascadeResult, CasError>;

    // -- The awaited writes (PLAN-2026-11-18-a step 4; store DRAFT 2 §5.1) --
    //
    // ⭐ **The write path can wait.** Each is the synchronous write above with
    // every Phase-1 consumer run through its awaited form
    // ([`SyncTreeHook::on_tree_change_async`]), so a consumer reads through a
    // read that waits and fails. Order, halting and the pre-write refusals are
    // the synchronous write's, by construction: one implementation of each.
    //
    // The defaults run the synchronous write, which is exact for a pipeline
    // with no consumer that waits ([`Unhooked`]). The dispatcher overrides
    // every one.
    //
    // ⚠ **A consumer that writes from its awaited form writes through these**,
    // or its own cascade runs the synchronous consumers.

    /// [`Self::set_with_context`], awaited.
    fn set_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, CascadeResult> {
        Box::pin(std::future::ready(self.set_with_context(path, hash, ctx)))
    }

    /// [`Self::set_with_context_carrying`], awaited: retain, keep, bind,
    /// release, with each keeper's [`PreBindHook::before_bind_async`].
    fn set_carrying_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        ctx: EmitContext,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, CascadeResult> {
        Box::pin(std::future::ready(
            self.set_with_context_carrying(path, hash, ctx, carried, binds),
        ))
    }

    /// [`Self::keep_before_bind`], awaited.
    fn keep_before_bind_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, Vec<PreBindRelease>> {
        Box::pin(std::future::ready(
            self.keep_before_bind(path, hash, carried, binds),
        ))
    }

    /// [`Self::merge_committed`], awaited: each pass's
    /// [`PostMergeHook::after_merge_async`].
    fn merge_committed_async<'a>(
        &'a self,
        applied: &'a [(String, Hash)],
    ) -> PipelineFuture<'a, ()> {
        self.merge_committed(applied);
        Box::pin(std::future::ready(()))
    }

    /// [`Self::remove_with_context`], awaited.
    fn remove_async<'a>(
        &'a self,
        path: &'a str,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, (Option<Hash>, CascadeResult)> {
        Box::pin(std::future::ready(self.remove_with_context(path, ctx)))
    }

    /// [`Self::compare_and_swap_with_context`], awaited.
    fn compare_and_swap_async<'a>(
        &'a self,
        path: &'a str,
        expected: Hash,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<CascadeResult, CasError>> {
        Box::pin(std::future::ready(
            self.compare_and_swap_with_context(path, expected, new_hash, ctx),
        ))
    }

    /// [`Self::compare_and_remove_with_context`], awaited.
    fn compare_and_remove_async<'a>(
        &'a self,
        path: &'a str,
        expected: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<(Hash, CascadeResult), CasError>> {
        Box::pin(std::future::ready(
            self.compare_and_remove_with_context(path, expected, ctx),
        ))
    }

    /// [`Self::compare_and_create_with_context`], awaited.
    fn compare_and_create_async<'a>(
        &'a self,
        path: &'a str,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<CascadeResult, CasError>> {
        Box::pin(std::future::ready(
            self.compare_and_create_with_context(path, new_hash, ctx),
        ))
    }
}

/// ⚠ **No pipeline: an index whose writes run no hook, keeper or arrival pass**,
/// the context dropped. For a deployment with no dispatcher (the data toolkit)
/// and for rows over a bare index. **A peer never builds one:** its index is the
/// [`NotifyingLocationIndex`], and a peer's write through this would bind with
/// every Phase-1 consumer skipped.
pub struct Unhooked(pub Arc<dyn LocationIndex>);

impl Unhooked {
    pub fn new(inner: Arc<dyn LocationIndex>) -> Self {
        Self(inner)
    }

    /// [`Unhooked::new`], shared: what a row passes where a pipeline is owed.
    pub fn over(inner: Arc<dyn LocationIndex>) -> Arc<Self> {
        Arc::new(Self(inner))
    }
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl LocationIndex for Unhooked {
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
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.0.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.0.len_prefix(prefix)
    }
    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        self.0.compare_and_swap(path, expected, new_hash)
    }
    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        self.0.compare_and_remove(path, expected)
    }
    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        self.0.compare_and_create(path, new_hash)
    }

    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        self.0.lookup(path)
    }

    fn probe<'a>(&'a self, path: &'a str) -> IndexFuture<'a, bool> {
        self.0.probe(path)
    }

    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> IndexFuture<'a, ScanPage> {
        self.0.scan(prefix, after, limit)
    }
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl WritePipeline for Unhooked {
    fn set_with_context(&self, path: &str, hash: Hash, _ctx: EmitContext) -> CascadeResult {
        self.0.set(path, hash);
        CascadeResult::empty_success()
    }
    fn set_with_context_carrying(
        &self,
        path: &str,
        hash: Hash,
        ctx: EmitContext,
        _carried: &HashMap<Hash, Entity>,
        _binds: &HashSet<Hash>,
    ) -> CascadeResult {
        self.set_with_context(path, hash, ctx)
    }
    fn keep_before_bind(
        &self,
        _path: &str,
        _hash: Hash,
        _carried: &HashMap<Hash, Entity>,
        _binds: &HashSet<Hash>,
    ) -> Vec<PreBindRelease> {
        Vec::new()
    }
    fn merge_committed(&self, _applied: &[(String, Hash)]) {}
    fn remove_with_context(&self, path: &str, _ctx: EmitContext) -> (Option<Hash>, CascadeResult) {
        (self.0.remove(path), CascadeResult::empty_success())
    }
    fn compare_and_swap_with_context(
        &self,
        path: &str,
        expected: Hash,
        new_hash: Hash,
        _ctx: EmitContext,
    ) -> Result<CascadeResult, CasError> {
        self.0.compare_and_swap(path, expected, new_hash)?;
        Ok(CascadeResult::empty_success())
    }
    fn compare_and_remove_with_context(
        &self,
        path: &str,
        expected: Hash,
        _ctx: EmitContext,
    ) -> Result<(Hash, CascadeResult), CasError> {
        let removed = self.0.compare_and_remove(path, expected)?;
        Ok((removed, CascadeResult::empty_success()))
    }
    fn compare_and_create_with_context(
        &self,
        path: &str,
        new_hash: Hash,
        _ctx: EmitContext,
    ) -> Result<CascadeResult, CasError> {
        self.0.compare_and_create(path, new_hash)?;
        Ok(CascadeResult::empty_success())
    }
}

/// An entry in a location index listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocationEntry {
    pub path: String,
    pub hash: Hash,
}

/// In-memory content store backed by a `BTreeMap`.
pub struct MemoryContentStore {
    entities: RwLock<BTreeMap<Hash, Entity>>,
}

impl MemoryContentStore {
    pub fn new() -> Self {
        Self {
            entities: RwLock::new(BTreeMap::new()),
        }
    }
}

impl Default for MemoryContentStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryContentStore {
    /// The stored size of one entity (`2 + type + data`, the IndexedDB value
    /// layout) without cloning its body: a removal accounts for the bytes it
    /// frees, and a clone to measure would copy a 2 MiB chunk to learn its size.
    pub fn body_len(&self, hash: &Hash) -> Option<usize> {
        self.entities
            .read()
            .unwrap()
            .get(hash)
            .map(|e| 2 + e.entity_type.len() + e.data.len())
    }

    /// Return all stored entities as (hash, entity) pairs.
    pub fn entries(&self) -> Vec<(Hash, Entity)> {
        self.entities
            .read()
            .unwrap()
            .iter()
            .map(|(h, e)| (*h, e.clone()))
            .collect()
    }
}

impl ContentStore for MemoryContentStore {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        let hash = entity.content_hash;
        self.entities.write().unwrap().insert(hash, entity);
        Ok(hash)
    }

    fn get(&self, hash: &Hash) -> Option<Entity> {
        self.entities.read().unwrap().get(hash).cloned()
    }

    fn has(&self, hash: &Hash) -> bool {
        self.entities.read().unwrap().contains_key(hash)
    }

    fn header(&self, hash: &Hash) -> Option<Header> {
        self.entities.read().unwrap().get(hash).map(Header::of)
    }

    fn remove(&self, hash: &Hash) -> bool {
        self.entities.write().unwrap().remove(hash).is_some()
    }

    fn len(&self) -> usize {
        self.entities.read().unwrap().len()
    }
}

/// In-memory location index backed by a `BTreeMap`.
pub struct MemoryLocationIndex {
    paths: RwLock<BTreeMap<String, Hash>>,
}

impl MemoryLocationIndex {
    pub fn new() -> Self {
        Self {
            paths: RwLock::new(BTreeMap::new()),
        }
    }
}

impl Default for MemoryLocationIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryLocationIndex {
    /// Return all stored entries as (path, hash) pairs.
    pub fn entries(&self) -> Vec<(String, Hash)> {
        self.paths
            .read()
            .unwrap()
            .iter()
            .map(|(p, h)| (p.clone(), *h))
            .collect()
    }
}

// the storage layer: implements and forwards the synchronous index (step 4's lock is for its consumers)
#[allow(clippy::disallowed_methods)]
impl LocationIndex for MemoryLocationIndex {
    fn set(&self, path: &str, hash: Hash) {
        // §5.4 (0.8.2.21) — the boundary guard. Covers Opfs and Idb too: both
        // delegate here. See `path_is_storable`.
        if !path_is_storable(path) {
            tracing::warn!(
                path = %path.escape_debug(),
                "location index: refused a write at a malformed path (§5.4)"
            );
            return;
        }
        self.paths.write().unwrap().insert(path.to_string(), hash);
    }

    fn get(&self, path: &str) -> Option<Hash> {
        self.paths.read().unwrap().get(path).copied()
    }

    fn has(&self, path: &str) -> bool {
        self.paths.read().unwrap().contains_key(path)
    }

    fn remove(&self, path: &str) -> Option<Hash> {
        self.paths.write().unwrap().remove(path)
    }

    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        let paths = self.paths.read().unwrap();
        // BTreeMap iteration is already sorted by key
        paths
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| LocationEntry {
                path: k.clone(),
                hash: *v,
            })
            .collect()
    }

    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        index_ready(Ok(self.get(path)))
    }

    fn probe<'a>(&'a self, path: &'a str) -> IndexFuture<'a, bool> {
        index_ready(Ok(self.has(path)))
    }

    /// A range read from the cursor: `limit + 1` entries visited, not the
    /// prefix.
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> IndexFuture<'a, ScanPage> {
        use std::ops::Bound;
        let paths = self.paths.read().unwrap();
        let start = match after {
            Some(a) if a >= prefix => Bound::Excluded(a.to_string()),
            _ => Bound::Included(prefix.to_string()),
        };
        let page = page_of(
            paths
                .range((start, Bound::Unbounded))
                .take_while(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| LocationEntry {
                    path: k.clone(),
                    hash: *v,
                }),
            after,
            limit,
        );
        index_ready(Ok(page))
    }

    fn len_prefix(&self, prefix: &str) -> usize {
        let paths = self.paths.read().unwrap();
        if prefix.is_empty() {
            return paths.len();
        }
        paths
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .count()
    }

    fn compare_and_swap(&self, path: &str, expected: Hash, new_hash: Hash) -> Result<(), CasError> {
        let mut paths = self.paths.write().unwrap();
        match paths.get(path) {
            Some(current) if *current == expected => {
                paths.insert(path.to_string(), new_hash);
                Ok(())
            }
            Some(other) => Err(CasError::Mismatch(*other)),
            None => Err(CasError::NotFound),
        }
    }

    fn compare_and_remove(&self, path: &str, expected: Hash) -> Result<Hash, CasError> {
        let mut paths = self.paths.write().unwrap();
        match paths.get(path) {
            Some(current) if *current == expected => Ok(paths.remove(path).unwrap()),
            Some(other) => Err(CasError::Mismatch(*other)),
            None => Err(CasError::NotFound),
        }
    }

    fn compare_and_create(&self, path: &str, new_hash: Hash) -> Result<(), CasError> {
        let mut paths = self.paths.write().unwrap();
        match paths.get(path) {
            Some(current) => Err(CasError::Mismatch(*current)),
            None => {
                paths.insert(path.to_string(), new_hash);
                Ok(())
            }
        }
    }
}

/// A body over this many bytes is *large*: what a cold-body store keeps on disk
/// rather than in memory (`DESIGN-2026-11-15-b` §1). Everything else — headers,
/// small bodies, locations — stays resident, so a synchronous `get` of it is
/// always answered.
pub const LARGE_BODY_BYTES: usize = 64 * 1024;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

mod cascade_depth;
pub mod retention;
/// The write scope: a write is kept before it is seen (`scope::run`).
pub mod scope;
pub use retention::{
    bound_effect, effect_at, is_bound_anywhere, is_bound_anywhere_async, is_held, is_held_async,
    AuthorityReader, BoundRetention, RetentionEndHook, Retentions,
};

pub mod flush_policy;

/// A synchronous walk over a store that may wait: one statement of the rule.
pub mod sync_walk;
pub use sync_walk::load_for_sync_walk;

#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(feature = "persist")]
pub mod persist;

#[cfg(any(test, all(target_arch = "wasm32", feature = "wasm-persist")))]
mod journal;

#[cfg(all(
    target_arch = "wasm32",
    any(feature = "wasm-persist", feature = "wasm-idb-persist")
))]
mod js_error;

#[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
pub mod opfs;

#[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
pub mod idb;

#[cfg(any(all(target_arch = "wasm32", feature = "wasm-idb-persist"), test))]
mod write_behind;

#[cfg(test)]
pub(crate) mod test_suite;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("store error: {0}")]
    Internal(String),
    /// The store refused the write rather than hold more of it in memory: a
    /// bound on bytes not yet on disk is set, and they are at it (core §4.9(c):
    /// *signal, never silently drop*). The write did not happen.
    #[error("{0}")]
    Full(String),
}

#[cfg(test)]
mod tests {
    // Test code keeps `ContentStore::get` until step 5 deletes it (PLAN-2026-11-18-a step 3).
    #![allow(clippy::disallowed_methods)]
    use super::*;

    // --- ContentStore tests (via shared suite) ---

    #[test]
    fn test_content_store_put_get() {
        test_suite::test_content_store_put_get(&MemoryContentStore::new());
    }
    #[test]
    fn test_content_store_load_answers_what_was_put() {
        test_suite::test_content_store_load_answers_what_was_put(
            &MemoryContentStore::new(),
            &test_suite::ready_now,
        );
    }
    #[test]
    fn test_content_store_header_answers_for_every_held_body() {
        test_suite::test_content_store_header_answers_for_every_held_body(
            &MemoryContentStore::new(),
        );
    }
    #[test]
    fn test_content_store_has() {
        test_suite::test_content_store_has(&MemoryContentStore::new());
    }
    #[test]
    fn test_content_store_remove() {
        test_suite::test_content_store_remove(&MemoryContentStore::new());
    }
    #[test]
    fn test_content_store_len() {
        test_suite::test_content_store_len(&MemoryContentStore::new());
    }
    #[test]
    fn test_content_store_get_missing() {
        test_suite::test_content_store_get_missing(&MemoryContentStore::new());
    }
    #[test]
    fn test_content_store_put_overwrite() {
        test_suite::test_content_store_put_overwrite(&MemoryContentStore::new());
    }
    #[test]
    fn test_content_store_multiple_entities() {
        test_suite::test_content_store_multiple_entities(&MemoryContentStore::new());
    }

    // --- LocationIndex tests (via shared suite) ---

    #[test]
    fn test_location_index_set_get() {
        test_suite::test_location_index_set_get(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_location_index_has() {
        test_suite::test_location_index_has(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_location_index_remove() {
        test_suite::test_location_index_remove(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_location_index_get_missing() {
        test_suite::test_location_index_get_missing(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_location_index_overwrite() {
        test_suite::test_location_index_overwrite(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_location_index_list_prefix() {
        test_suite::test_location_index_list_prefix(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_location_index_list_all() {
        test_suite::test_location_index_list_all(&MemoryLocationIndex::new());
    }

    #[test]
    fn test_location_index_list_empty() {
        let index = MemoryLocationIndex::new();
        let entries = index.list("system/");
        assert!(entries.is_empty());
    }

    #[test]
    fn test_location_index_list_no_match() {
        let index = MemoryLocationIndex::new();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("x")));
        index.set("other/path", hash);
        let entries = index.list("system/");
        assert!(entries.is_empty());
    }

    #[test]
    fn test_location_index_len_prefix() {
        test_suite::test_location_index_len_prefix(&MemoryLocationIndex::new());
    }

    #[test]
    fn the_waiting_index_reads_agree_with_the_sync_reads() {
        test_suite::test_location_index_waiting_reads_agree_with_the_sync_reads(
            &MemoryLocationIndex::new(),
        );
    }

    #[test]
    fn a_prefix_ending_in_a_continuation_byte_lists_and_counts_without_panicking() {
        test_suite::test_location_index_prefix_at_character_boundaries(&MemoryLocationIndex::new());
    }

    // --- CAS tests (memory) ---

    #[test]
    fn test_cas_swap_match_succeeds() {
        test_suite::test_cas_swap_match_succeeds(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_cas_swap_mismatch_returns_actual() {
        test_suite::test_cas_swap_mismatch_returns_actual(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_cas_swap_missing_returns_not_found() {
        test_suite::test_cas_swap_missing_returns_not_found(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_cas_remove_match_succeeds() {
        test_suite::test_cas_remove_match_succeeds(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_cas_remove_mismatch_returns_actual() {
        test_suite::test_cas_remove_mismatch_returns_actual(&MemoryLocationIndex::new());
    }
    #[test]
    fn test_cas_remove_missing_returns_not_found() {
        test_suite::test_cas_remove_missing_returns_not_found(&MemoryLocationIndex::new());
    }

    // --- NotifyingLocationIndex tests ---

    use std::sync::Mutex;

    /// 46-char Base58 fixture. Real peer IDs are `Base58(key_type || hash_type
    /// || SHA-256(pubkey))` = 46 chars for Ed25519 + SHA-256 (§1.5). The
    /// validator in NotifyingLocationIndex (§5.4) only checks length + alphabet,
    /// so a constant suffices here without pulling in entity-crypto.
    const TEST_PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// Poll an awaited write once: over a memory index with consumers that
    /// read nothing stored, it never waits.
    fn now<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("an awaited write over a memory index pended"),
        }
    }

    fn notifying_index() -> (NotifyingLocationIndex, Arc<Mutex<Vec<TreeChangeEvent>>>) {
        let inner = Arc::new(MemoryLocationIndex::new());
        let events: Arc<Mutex<Vec<TreeChangeEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();
        let on_change = Arc::new(move |evt: TreeChangeEvent| {
            events_clone.lock().unwrap().push(evt);
        });
        (NotifyingLocationIndex::new(inner, on_change), events)
    }

    /// ⛔ **Retain, keep, BIND, release** (companion DRAFT 12 item 34): a
    /// keeper runs while the path is still UNBOUND — so what it keeps is
    /// findable before the statement is — and its release runs only after the
    /// commit. A write that carries nothing runs no keeper. The order is the
    /// rule, and no wire row can see it (*reachable after it verifies* is
    /// in-process by its own terms).
    #[test]
    fn a_pre_bind_keeper_runs_before_the_commit_and_releases_after_it() {
        struct Probe {
            index: Arc<dyn LocationIndex>,
            log: Arc<Mutex<Vec<String>>>,
        }
        impl PreBindHook for Probe {
            fn name(&self) -> &str {
                "probe"
            }
            fn before_bind(
                &self,
                path: &str,
                hash: Hash,
                carried: &HashMap<Hash, Entity>,
                _binds: &HashSet<Hash>,
            ) -> Option<PreBindRelease> {
                self.log.lock().unwrap().push(format!(
                    "before bound={} carried={}",
                    self.index.get(path) == Some(hash),
                    carried.len()
                ));
                let (index, log, path) = (self.index.clone(), self.log.clone(), path.to_string());
                Some(Box::new(move || {
                    log.lock()
                        .unwrap()
                        .push(format!("release bound={}", index.get(&path) == Some(hash)));
                }))
            }
        }
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let index = NotifyingLocationIndex::new(inner.clone(), Arc::new(|_| {}));
        let log = Arc::new(Mutex::new(Vec::new()));
        index.register_pre_bind_hook(Arc::new(Probe {
            index: inner,
            log: log.clone(),
        }));
        let e = Entity::new("t", entity_ecf::to_ecf(&entity_ecf::text("sig"))).unwrap();
        let carried: HashMap<Hash, Entity> = [(e.content_hash, e)].into_iter().collect();
        let h = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("stmt")));
        let path = format!("/{}/synced/a", TEST_PEER);
        now(index.set_carrying_async(
            &path,
            h,
            ExecutionContext::default(),
            &carried,
            &HashSet::from([h]),
        ));
        assert_eq!(
            *log.lock().unwrap(),
            ["before bound=false carried=1", "release bound=true"]
        );
        let other = format!("/{}/synced/b", TEST_PEER);
        now(index.set_carrying_async(
            &other,
            h,
            ExecutionContext::default(),
            &HashMap::new(),
            &HashSet::from([h]),
        ));
        assert_eq!(
            log.lock().unwrap().len(),
            2,
            "nothing carried → no keeper runs"
        );
        assert_eq!(index.get(&other), Some(h));
    }

    #[test]
    fn test_notifying_set_created() {
        let (index, events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("a")));
        let path = format!("/{}/path/a", TEST_PEER);
        index.set(&path, hash);

        let evts = events.lock().unwrap();
        assert_eq!(evts.len(), 1);
        assert_eq!(evts[0].change_type, ChangeType::Created);
        assert_eq!(evts[0].path, path);
        assert!(evts[0].previous_hash.is_none());
        assert_eq!(evts[0].new_hash, Some(hash));
    }

    #[test]
    fn test_notifying_set_modified() {
        let (index, events) = notifying_index();
        let h1 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("1")));
        let h2 = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("2")));
        let path = format!("/{}/path/a", TEST_PEER);
        index.set(&path, h1);
        index.set(&path, h2);

        let evts = events.lock().unwrap();
        assert_eq!(evts.len(), 2);
        assert_eq!(evts[1].change_type, ChangeType::Modified);
        assert_eq!(evts[1].previous_hash, Some(h1));
        assert_eq!(evts[1].new_hash, Some(h2));
    }

    #[test]
    fn test_notifying_set_same_no_event() {
        let (index, events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("x")));
        let path = format!("/{}/p", TEST_PEER);
        index.set(&path, hash);
        index.set(&path, hash); // same hash — should not fire

        let evts = events.lock().unwrap();
        assert_eq!(evts.len(), 1); // only the initial Created
    }

    #[test]
    fn test_notifying_remove_fires_deleted() {
        let (index, events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("x")));
        let path = format!("/{}/p", TEST_PEER);
        index.set(&path, hash);
        let removed = index.remove(&path);
        assert_eq!(removed, Some(hash));

        let evts = events.lock().unwrap();
        assert_eq!(evts.len(), 2);
        assert_eq!(evts[1].change_type, ChangeType::Deleted);
        assert_eq!(evts[1].previous_hash, Some(hash));
        assert!(evts[1].new_hash.is_none());
    }

    #[test]
    fn test_notifying_remove_missing_no_event() {
        let (index, events) = notifying_index();
        let path = format!("/{}/nonexistent", TEST_PEER);
        let removed = index.remove(&path);
        assert!(removed.is_none());
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn test_notifying_delegates_reads() {
        let (index, _events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("r")));
        let path = format!("/{}/a/b", TEST_PEER);
        index.set(&path, hash);
        assert_eq!(index.get(&path), Some(hash));
        assert!(index.has(&path));
        assert!(!index.has(&format!("/{}/x/y", TEST_PEER)));
        let entries = index.list(&format!("/{}/a/", TEST_PEER));
        assert_eq!(entries.len(), 1);
    }

    /// A bare (non-peer-qualified) write must be refused by the validator
    /// guard per ENTITY-CORE-PROTOCOL-V7 §5.4.
    #[test]
    fn test_notifying_refuses_unqualified_path() {
        let (index, events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("r")));
        index.set("bare/path", hash);
        assert!(index.get("bare/path").is_none(), "write must be refused");
        assert!(events.lock().unwrap().is_empty());
    }

    // --- Cascade halt tests (PROPOSAL-CASCADE-SEMANTICS §4.2) ---

    struct HaltingHook {
        hook_name: String,
    }

    impl SyncTreeHook for HaltingHook {
        fn on_tree_change(
            &self,
            _event: &TreeChangeEvent,
            _ctx: &mut ExecutionContext,
        ) -> Result<(), CascadeHalt> {
            Err(CascadeHalt {
                consumer_name: self.hook_name.clone(),
                error_code: 500,
                wire_code: "internal_error".to_string(),
                error_message: "test halt".to_string(),
                is_error: false,
            })
        }
        fn name(&self) -> &str {
            &self.hook_name
        }
        fn handler_pattern(&self) -> &str {
            "test"
        }
    }

    struct PassingHook {
        hook_name: String,
    }

    impl SyncTreeHook for PassingHook {
        fn on_tree_change(
            &self,
            _event: &TreeChangeEvent,
            _ctx: &mut ExecutionContext,
        ) -> Result<(), CascadeHalt> {
            Ok(())
        }
        fn name(&self) -> &str {
            &self.hook_name
        }
        fn handler_pattern(&self) -> &str {
            "test"
        }
    }

    #[test]
    fn test_cascade_halt_short_circuits_subsequent_hooks() {
        let (index, events) = notifying_index();
        index.register_hook(Arc::new(PassingHook {
            hook_name: "hook-a".into(),
        }));
        index.register_hook(Arc::new(HaltingHook {
            hook_name: "hook-b".into(),
        }));
        index.register_hook(Arc::new(PassingHook {
            hook_name: "hook-c".into(),
        }));

        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v")));
        let path = format!("/{}/test/path", TEST_PEER);
        let cr = now(index.set_async(&path, hash, ExecutionContext::default()));

        assert!(cr.binding_committed);
        assert!(!cr.is_complete());
        assert_eq!(cr.consumers_completed, vec!["hook-a"]);
        assert_eq!(cr.consumers_halted.len(), 1);
        assert_eq!(cr.consumers_halted[0].consumer_name, "hook-b");
        assert_eq!(cr.consumers_skipped, vec!["hook-c"]);

        // Phase 2 broadcast should NOT fire on halt
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn test_cascade_success_fires_broadcast() {
        let (index, events) = notifying_index();
        index.register_hook(Arc::new(PassingHook {
            hook_name: "hook-a".into(),
        }));
        index.register_hook(Arc::new(PassingHook {
            hook_name: "hook-b".into(),
        }));

        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v")));
        let path = format!("/{}/test/path", TEST_PEER);
        let cr = now(index.set_async(&path, hash, ExecutionContext::default()));

        assert!(cr.is_complete());
        assert_eq!(cr.consumers_completed, vec!["hook-a", "hook-b"]);
        assert!(cr.consumers_halted.is_empty());
        assert!(cr.consumers_skipped.is_empty());

        // Phase 2 broadcast fires on success
        assert_eq!(events.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_cascade_depth_exceeded_rejects_write() {
        let (index, _events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v")));
        let path = format!("/{}/test/path", TEST_PEER);

        // A write made from a consumer running at the limit.
        let _at_limit = cascade_depth::enter(index.id(), CASCADE_DEPTH_LIMIT);
        let cr = now(index.set_async(&path, hash, ExecutionContext::default()));

        assert!(!cr.binding_committed);
        assert!(!cr.is_complete());
        // The §3.2 refusal's wire contract, both halves (C-1). This assertion
        // used to read `error_message == "cascade_depth_exceeded"` — the test
        // itself recorded that the message field *was* the code, and asserted
        // the string while the status beside it was `500`.
        assert_eq!(
            cr.consumers_halted[0].wire_code, CODE_CASCADE_DEPTH_EXCEEDED,
            "C-1: the refusal's `code`"
        );
        assert_eq!(
            cr.consumers_halted[0].error_code, CASCADE_DEPTH_EXCEEDED_STATUS,
            "C-1: 409, not 500 — a declared bound the caller can act on, not a malfunction"
        );
        assert!(
            index.get(&path).is_none(),
            "write should not have committed"
        );
    }

    /// ⛔ **The cross-peer bound refuses BEFORE the write, as the local one
    /// does.** It refused inside `dispatch_event`, after `inner.set` had
    /// committed: the binding was in the index, the result said
    /// `binding_committed: false`, and no hook ran — no retention end (a
    /// replaced authority's hold leaked, E-14), no root tracker, no history.
    /// Now the write does not happen. Every write path takes the check: set
    /// and removal here.
    #[test]
    fn the_cross_peer_cascade_bound_refuses_before_the_write() {
        let (index, _events) = notifying_index();
        let hash = Hash::compute("t", &entity_ecf::to_ecf(&entity_ecf::text("v")));
        let path = format!("/{}/test/cross-peer", TEST_PEER);
        let ctx = || ExecutionContext {
            chain_id: Some("chain-near-limit".into()),
            ..ExecutionContext::default()
        };
        index
            .chain_cascade_depths
            .lock()
            .unwrap()
            .insert("chain-near-limit".into(), CASCADE_DEPTH_LIMIT);

        let cr = now(index.set_async(&path, hash, ctx()));
        assert!(!cr.binding_committed);
        assert_eq!(
            cr.consumers_halted[0].wire_code,
            CODE_CASCADE_DEPTH_EXCEEDED
        );
        assert!(
            index.get(&path).is_none(),
            "a refused write is not in the index"
        );

        index.inner.set(&path, hash);
        let (removed, cr) = now(index.remove_async(&path, ctx()));
        assert!(removed.is_none() && !cr.binding_committed);
        assert!(
            index.get(&path).is_some(),
            "a refused removal removes nothing"
        );

        // Control: the same chain under the bound writes.
        index
            .chain_cascade_depths
            .lock()
            .unwrap()
            .insert("chain-near-limit".into(), 0);
        let cr = now(index.set_async(&format!("{path}-2"), hash, ctx()));
        assert!(cr.binding_committed);
    }

    // --- NotifyingContentStore tests ---

    fn notifying_store() -> (NotifyingContentStore, Arc<Mutex<Vec<ContentStoreEvent>>>) {
        let inner = Arc::new(MemoryContentStore::new());
        let events: Arc<Mutex<Vec<ContentStoreEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_clone = events.clone();
        let on_store = Arc::new(move |evt: ContentStoreEvent| {
            events_clone.lock().unwrap().push(evt);
        });
        (NotifyingContentStore::new(inner, on_store), events)
    }

    fn test_entity(label: &str) -> Entity {
        Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(label))).unwrap()
    }

    /// Nobody listening: the put is stored and no event is built. A listener
    /// arriving later is told about the next one.
    #[test]
    fn a_put_with_nobody_listening_builds_no_event() {
        let inner = Arc::new(MemoryContentStore::new());
        let events: Arc<Mutex<Vec<ContentStoreEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let listening = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = listening.clone();
        let store =
            NotifyingContentStore::new(inner, Arc::new(move |e| sink.lock().unwrap().push(e)))
                .with_listeners(Arc::new(move || {
                    flag.load(std::sync::atomic::Ordering::Relaxed)
                }));
        let a = test_entity("a");
        store.put(a.clone()).unwrap();
        assert!(store.has(&a.content_hash), "stored");
        assert!(events.lock().unwrap().is_empty(), "no event for nobody");
        listening.store(true, std::sync::atomic::Ordering::Relaxed);
        store.put(test_entity("b")).unwrap();
        assert_eq!(events.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_notifying_content_store_put_fires_event() {
        let (store, events) = notifying_store();
        let entity = test_entity("hello");
        let hash = store.put(entity.clone()).unwrap();

        let evts = events.lock().unwrap();
        assert_eq!(evts.len(), 1);
        assert_eq!(evts[0].hash, hash);
        assert_eq!(evts[0].entity.entity_type, "test/type");
    }

    #[test]
    fn test_notifying_content_store_duplicate_put_no_event() {
        let (store, events) = notifying_store();
        let entity = test_entity("dup");
        store.put(entity.clone()).unwrap();
        store.put(entity.clone()).unwrap(); // duplicate — should not fire

        let evts = events.lock().unwrap();
        assert_eq!(
            evts.len(),
            1,
            "duplicate put should not fire a second event"
        );
    }

    #[test]
    fn test_notifying_content_store_different_entities_fire_events() {
        let (store, events) = notifying_store();
        store.put(test_entity("a")).unwrap();
        store.put(test_entity("b")).unwrap();
        store.put(test_entity("c")).unwrap();

        let evts = events.lock().unwrap();
        assert_eq!(evts.len(), 3);
    }

    #[test]
    fn test_notifying_content_store_delegates_get() {
        let (store, _events) = notifying_store();
        let entity = test_entity("get-me");
        let hash = store.put(entity.clone()).unwrap();

        let retrieved = store.get(&hash);
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().entity_type, "test/type");
    }

    #[test]
    fn test_notifying_content_store_delegates_has() {
        let (store, _events) = notifying_store();
        let entity = test_entity("has-me");
        let hash = store.put(entity).unwrap();

        assert!(store.has(&hash));
        assert!(!store.has(&Hash::compute("other", &[0u8])));
    }

    #[test]
    fn test_notifying_content_store_delegates_remove() {
        let (store, _events) = notifying_store();
        let entity = test_entity("remove-me");
        let hash = store.put(entity).unwrap();

        assert!(store.remove(&hash));
        assert!(!store.has(&hash));
        assert!(!store.remove(&hash)); // already removed
    }

    #[test]
    fn test_notifying_content_store_delegates_len() {
        let (store, _events) = notifying_store();
        assert_eq!(store.len(), 0);
        assert!(store.is_empty());

        store.put(test_entity("a")).unwrap();
        assert_eq!(store.len(), 1);
        assert!(!store.is_empty());

        store.put(test_entity("b")).unwrap();
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn test_notifying_content_store_sync_hook_fires() {
        struct CountingHook {
            count: Mutex<u32>,
        }
        impl SyncContentHook for CountingHook {
            fn on_content_stored(&self, _event: &ContentStoreEvent) -> Result<(), CascadeHalt> {
                *self.count.lock().unwrap() += 1;
                Ok(())
            }
            fn name(&self) -> &str {
                "counting-hook"
            }
        }

        let (store, _events) = notifying_store();
        let hook = Arc::new(CountingHook {
            count: Mutex::new(0),
        });
        store.register_hook(hook.clone());

        store.put(test_entity("x")).unwrap();
        store.put(test_entity("y")).unwrap();
        store.put(test_entity("x")).unwrap(); // duplicate — hook should not fire

        assert_eq!(*hook.count.lock().unwrap(), 2);
    }

    #[test]
    fn test_notifying_content_store_hook_halt_suppresses_broadcast() {
        struct HaltHook;
        impl SyncContentHook for HaltHook {
            fn on_content_stored(&self, _event: &ContentStoreEvent) -> Result<(), CascadeHalt> {
                Err(CascadeHalt {
                    consumer_name: "halt-hook".to_string(),
                    error_code: 500,
                    wire_code: "internal_error".to_string(),
                    error_message: "test halt".to_string(),
                    is_error: false,
                })
            }
            fn name(&self) -> &str {
                "halt-hook"
            }
        }

        let (store, events) = notifying_store();
        store.register_hook(Arc::new(HaltHook));

        // Entity should still be stored (content store is append-only)
        let hash = store.put(test_entity("halted")).unwrap();
        assert!(store.has(&hash));

        // Broadcast should NOT fire due to hook halt
        assert!(events.lock().unwrap().is_empty());
    }

    /// ⛔ **The boundary half of `CORE-PARAMS-PATH-TOTAL-1` (§5.4 — 0.8.2.21),
    /// and the half the conformance vector cannot see.**
    ///
    /// The vector drives a handler and reads a status; this is the layer under
    /// it. EXTENSION-TREE v4.9 states the two as independent in as many words:
    /// *"The 400 is what the caller is told; the total boundary is what makes
    /// the operation safe if some future call site forgets to tell them.
    /// Neither substitutes for the other."*
    ///
    /// **Total is the load-bearing word and it is asserted twice here.** A
    /// malformed key must not be STORED — and the store must not PANIC deciding
    /// that, which is the shape that was a remote DoS in a sibling: any
    /// authenticated peer holding an ordinary grant could crash the connection
    /// task. Every row below would be an unwind rather than a failure if the
    /// boundary asserted.
    #[test]
    fn a_malformed_storage_key_is_refused_and_never_panics() {
        let li = MemoryLocationIndex::new();
        let h = Hash::compute("test", b"x");
        let pid = "z6MkTestPeer1111111111111111111111111111111111";

        let malformed = [
            format!("/{pid}/\u{1}evil"), // the vector's own probe value
            format!("/{pid}/a//b"),      // empty segment
            format!("/{pid}/a/../etc"),  // reserved dot token as a segment
            format!("/{pid}/a/./b"),
            entity_entity::NEVER_MATCH.to_string(),
            String::new(),
        ];
        for path in &malformed {
            li.set(path, h);
            assert!(
                li.get(path).is_none(),
                "a malformed key is never stored: {:?}",
                path
            );
            assert!(!li.has(path));
            // A read at an invalid path is ABSENT, and remove/list are total too
            // — these are the calls that unwound in the sibling's DoS.
            assert!(li.remove(path).is_none());
            assert!(li.list(path).is_empty());
        }

        // CONTROL — a well-formed key round-trips. Without it every assertion
        // above is satisfied by an index that stores nothing, which is exactly
        // what a too-strict guard looks like from outside.
        let good = format!("/{pid}/app/data");
        li.set(&good, h);
        assert_eq!(li.get(&good), Some(h));

        // CONTROL 2 — a dot-PREFIXED segment is not a dot TOKEN. `.hidden` and
        // `..config` are ordinary names and must still store; the rule is about
        // whole segments.
        for ok in [format!("/{pid}/.hidden/x"), format!("/{pid}/..config")] {
            li.set(&ok, h);
            assert_eq!(li.get(&ok), Some(h), "{ok} is a name, not a dot token");
        }

        // CONTROL 3 — the deliberate NON-application of the peer-id clause. A
        // bare toolkit key stores; see `path_is_storable`'s doc comment for why
        // that is scoped rather than overlooked.
        li.set("docs/readme", h);
        assert_eq!(li.get("docs/readme"), Some(h));
    }
}

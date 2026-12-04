//! Dynamic handler registration — SDK §11.5 primitive.
//!
//! `PeerContext::register_handler(spec, body)` couples the protocol-side
//! declaration (manifest / interface / grant tree entities) with the
//! implementation-side binding (callable in the handler dispatch index).
//!
//! Write order (§11.5.1, post-normalization):
//! 1. Interface entity at `/{pid}/system/handler/{bare}` — public contract.
//! 2. Handler entity at `/{pid}/{bare}` — dispatch target with `interface` path ref.
//! 3. Grant at `/{pid}/system/capability/grants/{bare}` — **always** (§6.8;
//!    0.8.3.13). An absent `internal_scope` is an EMPTY `grants` array, never an
//!    absent grant: the second means *not dispatched*.
//! 4. Dispatch index entry.
//!
//! `RegisteredHandler::close` (also `impl Drop`) reverses the order:
//! dispatch index first, then grant, handler, interface. Close is idempotent.
//! Type definitions installed via `types` are NOT removed on close — they
//! have independent lifecycle (§11.5.2).

// SDK module — see note in src/sdk.rs about intentional public API
// items that the current binary doesn't consume.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry};
use entity_crypto::Keypair;
use entity_ecf::{text, Value};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerError, HandlerRegistry, HandlerResult};
use entity_store::{ContentStore, LocationIndex};

use crate::sdk::{PeerContext, SdkError};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Input describing one operation accepted by a dynamic handler.
#[derive(Debug, Clone)]
pub struct OperationSpec {
    pub name: String,
    pub input_type: Option<String>,
    pub output_type: Option<String>,
}

impl OperationSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            input_type: None,
            output_type: None,
        }
    }

    pub fn with_input(mut self, ty: impl Into<String>) -> Self {
        self.input_type = Some(ty.into());
        self
    }

    pub fn with_output(mut self, ty: impl Into<String>) -> Self {
        self.output_type = Some(ty.into());
        self
    }
}

/// Registration input for [`PeerContext::register_handler`] (§11.5).
///
/// `pattern` is a **bare** pattern (no leading slash) — the SDK qualifies
/// it to `/{peer_id}/{pattern}` internally.
#[derive(Debug, Clone)]
pub struct HandlerSpec {
    pub pattern: String,
    pub name: String,
    pub description: Option<String>,
    pub operations: Vec<OperationSpec>,
    pub internal_scope: Option<Vec<GrantEntry>>,
}

impl HandlerSpec {
    pub fn new(
        pattern: impl Into<String>,
        name: impl Into<String>,
        operations: Vec<OperationSpec>,
    ) -> Self {
        Self {
            pattern: pattern.into(),
            name: name.into(),
            description: None,
            operations,
            internal_scope: None,
        }
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }

    pub fn with_internal_scope(mut self, scope: Vec<GrantEntry>) -> Self {
        self.internal_scope = Some(scope);
        self
    }
}

/// Language-native handler body — a closure returning a future.
///
/// The SDK wraps this in an internal adapter that implements the core
/// [`Handler`] trait. `'static` lifetime and `Send + Sync` are required
/// for dispatch from arbitrary runtime contexts.
pub type HandlerBody = Arc<dyn Fn(&HandlerContext) -> HandlerBodyFuture + Send + Sync + 'static>;

/// What a [`HandlerBody`] returns: `Send` on native, **not on wasm** — the
/// split [`Handler`] itself makes (`async_trait(?Send)` there), and the one
/// `entity_store::LoadFuture` / `IndexFuture` make. Without it, a body that
/// awaits a store read (`ContentStore::load`, `LocationIndex::lookup`) cannot
/// be written for wasm at all, because those futures are not `Send` there.
#[cfg(not(target_arch = "wasm32"))]
pub type HandlerBodyFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<HandlerResult, HandlerError>> + Send>,
>;
/// What a [`HandlerBody`] returns (wasm: not `Send`).
#[cfg(target_arch = "wasm32")]
pub type HandlerBodyFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<HandlerResult, HandlerError>>>>;

/// Handle returned by [`PeerContext::register_handler`].
///
/// Dropping this handle unregisters both sides — dispatch index first
/// (stops accepting dispatch immediately), then the tree entries
/// (interface, handler, grant). Close is idempotent.
///
/// Type definitions installed via the spec are NOT removed on close —
/// they have independent lifecycle (§11.5.2).
#[must_use = "dropping this handle unregisters the handler immediately"]
pub struct RegisteredHandler {
    /// Qualified dispatch path: `/{peer_id}/{bare_pattern}`.
    pattern: String,
    /// Qualified interface path: `/{peer_id}/system/handler/{bare_pattern}`.
    interface_path: String,
    /// Qualified grant path. Always `Some` since 0.8.3.13 — a handler is
    /// registered WITH a grant or it is not dispatchable (§6.8). The `Option`
    /// survives because `close` reverses whatever was written.
    grant_path: Option<String>,
    peer_handler_registry: Arc<HandlerRegistry>,
    location_index: Arc<dyn LocationIndex>,
    closed: AtomicBool,
}

impl RegisteredHandler {
    /// The qualified handler dispatch pattern.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// The qualified interface entity path.
    pub fn interface_path(&self) -> &str {
        &self.interface_path
    }

    /// The qualified handler-grant path. Always present since 0.8.3.13 — see the
    /// field's doc.
    pub fn grant_path(&self) -> Option<&str> {
        self.grant_path.as_deref()
    }

    /// Explicit close. Idempotent — safe to call more than once; second
    /// and later calls are no-ops. Drop also triggers close.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        // 1. Dispatch index first — stop accepting dispatch immediately.
        self.peer_handler_registry.unregister(&self.pattern);
        // 2. Tree entries in reverse write order: grant, handler, interface.
        if let Some(gp) = &self.grant_path {
            // ⛔ Its signature stays bound at `system/signature/{grant}`: only
            // `keep` writes or unbinds a signature pointer, and it has no unbind
            // yet (`B-153`; entity-browser-rust's tracker, `K-39`).
            if let Some(grant) = self.location_index.remove(gp) {
                // -K §5.1: the grant is no longer installed, so its issuance
                // record goes with it (dropping a record is not revocation).
                // ⚠ **A record names a TOKEN, not an installation**: two grants
                // with equal fields minted in one millisecond are one entity
                // (an empty-scope grant is the common case), so the record is
                // dropped only once no other grant path still binds it.
                if let Some(pid) = gp.strip_prefix('/').and_then(|r| r.split('/').next()) {
                    let still_installed = self
                        .location_index
                        .list(&format!("/{pid}/system/capability/grants/"))
                        .iter()
                        .any(|e| e.hash == grant);
                    if !still_installed {
                        drop_issuance_record_now(pid, &grant, self.location_index.as_ref());
                    }
                }
            }
        }
        self.location_index.remove(&self.pattern);
        self.location_index.remove(&self.interface_path);
    }
}

impl std::fmt::Debug for RegisteredHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisteredHandler")
            .field("pattern", &self.pattern)
            .field("interface_path", &self.interface_path)
            .field("grant_path", &self.grant_path)
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for RegisteredHandler {
    fn drop(&mut self) {
        self.close();
    }
}

// ---------------------------------------------------------------------------
// Body adapter — wraps a closure body into the core Handler trait
// ---------------------------------------------------------------------------

struct BodyAdapter {
    pattern: String,
    name: String,
    /// Leaked static references to own the operation names so the
    /// `Handler::operations` trait method can return `&[&'static str]`.
    /// The leak is intentional: registration is rare and the handler
    /// typically lives as long as the process. Each registration leaks
    /// `sum(op.name.len() + 24)` bytes — negligible in practice.
    operations: Box<[&'static str]>,
    internal_scope: Option<Vec<GrantEntry>>,
    body: HandlerBody,
}

impl BodyAdapter {
    fn new(
        pattern: String,
        name: String,
        operation_names: Vec<String>,
        internal_scope: Option<Vec<GrantEntry>>,
        body: HandlerBody,
    ) -> Self {
        let operations: Box<[&'static str]> = operation_names
            .into_iter()
            .map(|s| Box::leak(s.into_boxed_str()) as &'static str)
            .collect();
        Self {
            pattern,
            name,
            operations,
            internal_scope,
            body,
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Handler for BodyAdapter {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        (self.body)(ctx).await
    }

    fn pattern(&self) -> &str {
        &self.pattern
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn operations(&self) -> &[&str] {
        &self.operations
    }

    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        self.internal_scope.clone()
    }
}

// ---------------------------------------------------------------------------
// register_handler method
// ---------------------------------------------------------------------------

impl PeerContext {
    /// Register a dynamic handler at runtime per SDK-OPERATIONS §11.5.
    ///
    /// Writes three tree entities (interface, handler, optional grant) and
    /// one dispatch-index entry — the four mutations enumerated in §11.5.1.
    /// Tree writes first, dispatch-index write last; if any step fails, all
    /// prior writes are reverted (§11.5.4).
    ///
    /// On success, the returned [`RegisteredHandler`] handle owns the
    /// lifecycle: dropping it (or calling `close`) unregisters both sides.
    ///
    /// # Errors
    ///
    /// - **400** `invalid_handler_spec` — empty pattern, leading-slash pattern,
    ///   or empty operations list.
    /// - **409** `pattern_collision` — a handler is already registered at the
    ///   pattern (either in the tree or the dispatch index).
    /// - **500** `partial_registration_failure` — a write step failed after
    ///   compensation. The tree and dispatch index are left clean.
    ///
    /// Returns an **owning** future (K-57): the collision check, the grant's
    /// issuance record and its signature keep read and write through the roads
    /// that wait and fail. A collision check that cannot read the index is an
    /// error, never *free*.
    pub fn register_handler(
        &self,
        spec: HandlerSpec,
        body: HandlerBody,
    ) -> crate::sdk::SdkFuture<RegisteredHandler> {
        let pid = self.peer_id().to_string();
        let peer = self.peer();
        let index = peer.location_index().clone();
        let registry = peer.handler_registry().clone();
        let store = peer.content_store().clone();
        let pipeline = self.peer_shared().pipeline.clone();
        let keypair = peer
            .keypair()
            .as_ed25519()
            .expect("entity-sdk peers are Ed25519-only (Ed448 backends use core PeerBuilder)")
            .clone_inner();
        let generation = self.generation.clone();
        Box::pin(async move {
            register_handler_owned(
                spec, body, pid, index, registry, store, pipeline, keypair, generation,
            )
            .await
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn register_handler_owned(
    spec: HandlerSpec,
    body: HandlerBody,
    pid: String,
    index: Arc<dyn LocationIndex>,
    registry: Arc<entity_handler::HandlerRegistry>,
    store: Arc<dyn ContentStore>,
    pipeline: Arc<dyn entity_store::WritePipeline>,
    keypair: Keypair,
    generation: Arc<std::sync::atomic::AtomicU64>,
) -> Result<RegisteredHandler, SdkError> {
    {
        validate_spec(&spec)?;
        let bare = &spec.pattern;
        let interface_rel = format!("system/handler/{}", bare);
        let interface_path = format!("/{}/{}", pid, interface_rel);
        let handler_path = format!("/{}/{}", pid, bare);
        let grant_path = format!("/{}/system/capability/grants/{}", pid, bare);

        // Collision check — both sides of the invariant.
        //
        // ⭐ **A previous session's registration is not a collision.** The tree
        // is durable and a page unload never drops the `RegisteredHandler`, so
        // a browser peer boots holding the handler entity its last session
        // wrote, with no body behind it: every runtime handler then refused
        // itself `409` on the second boot of any profile (entity-browser-rust
        // `e2e-webrtc-doc-app`: the files handler never registered, the §3
        // filter dropped its grant, every byte read was `403`). So the pattern
        // is reclaimed when nothing is dispatchable there AND the tree holds
        // exactly the handler entity this registration writes — which names
        // only the interface path, so it is the same entity for the same
        // pattern. Anything else bound there is somebody's, and still `409`.
        let bound = index.lookup(&handler_path).await.map_err(|e| {
            internal_err(format!(
                "{handler_path} could not be read for the collision check: {e}"
            ))
        })?;
        let ours_from_before = match bound {
            Some(h) => {
                build_handler_entity(&interface_rel)
                    .map_err(internal_err)?
                    .content_hash
                    == h
            }
            None => false,
        };
        let live = registry.get(&handler_path).is_some();
        if live || (bound.is_some() && !ours_from_before) {
            return Err(SdkError::Conflict {
                status: 409,
                code: Some("pattern_collision".into()),
                message: format!("pattern_collision: {}", bare),
            });
        }

        // 1. Interface entity — public contract, single source of truth for
        //    pattern/name/operations.
        let interface_entity = build_interface_entity(&spec).map_err(internal_err)?;
        let iface_hash = store.put(interface_entity).map_err(internal_err)?;
        index.set(&interface_path, iface_hash);

        // 2. Handler entity — dispatch target, references interface by path.
        let handler_entity = match build_handler_entity(&interface_rel) {
            Ok(e) => e,
            Err(e) => {
                index.remove(&interface_path);
                return Err(internal_err(e));
            }
        };
        let handler_hash = match store.put(handler_entity) {
            Ok(h) => h,
            Err(e) => {
                index.remove(&interface_path);
                return Err(internal_err(e.to_string()));
            }
        };
        index.set(&handler_path, handler_hash);

        // 3. Grant — **always**, and an absent `internal_scope` is an EMPTY
        //    `grants` array rather than no grant `[MUST]` (§6.8; 0.8.3.13).
        //
        // ⚠ **These are two different states and this site used to encode the
        // first as the second.** §6.8: *"Empty grants are valid. A grant with an
        // empty `grants` array (no scope entries) is a valid, signed grant for a
        // pure-functional handler. The handler is registered, the grant is
        // present and verified, but the handler has no impure authority."* That
        // is how *this handler cannot call other handlers* is written down. The
        // ABSENCE of a grant means something else entirely — §6.8's dispatch-time
        // validation refuses a handler with no grant `403 permission_denied` and
        // does not invoke it — so a pure-functional handler registered here was
        // registered un-dispatchable.
        //
        // It read as correct for as long as the dispatcher had a fall-through:
        // `ctx.handler_grant` was simply `None` and a compiled body ran anyway.
        // Landing `0.8.3.13`'s fail-closed refusal in `connection.rs` is what
        // surfaced it, and it surfaced as eleven red SDK tests — `register_handler`,
        // every `subscription` row, and `follow` — i.e. the entire SDK handler
        // surface, not an edge case.
        let scope = spec.internal_scope.clone().unwrap_or_default();
        if let Err(e) = write_handler_grant(
            scope,
            &keypair,
            &store,
            &index,
            pipeline.as_ref(),
            &grant_path,
        )
        .await
        {
            index.remove(&handler_path);
            index.remove(&interface_path);
            return Err(internal_err(e));
        }
        let grant_written = true;

        // 4. Dispatch index — final step. If this failed we would compensate
        //    the tree writes, but `HandlerRegistry::register` is infallible
        //    today (pure in-memory BTreeMap insert under a RwLock), so no
        //    compensation path is reachable here.
        let adapter = Arc::new(BodyAdapter::new(
            handler_path.clone(),
            spec.name,
            spec.operations.into_iter().map(|o| o.name).collect(),
            spec.internal_scope,
            body,
        ));
        registry.register(adapter);

        // Increment generation so watchers see the tree mutations.
        generation.fetch_add(1, Ordering::Relaxed);

        Ok(RegisteredHandler {
            pattern: handler_path,
            interface_path,
            grant_path: if grant_written {
                Some(grant_path)
            } else {
                None
            },
            peer_handler_registry: registry,
            location_index: index,
            closed: AtomicBool::new(false),
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Drop `root`'s issuance record over the synchronous index, for a `close`
/// that runs from `Drop` and cannot await (K-57). The kernel's synchronous
/// `drop_issuance_record` goes in step 5; this is its body over the index
/// methods step 5 keeps. Dropping a record is not revocation.
pub(crate) fn drop_issuance_record_now(
    pid: &str,
    root: &entity_hash::Hash,
    index: &dyn LocationIndex,
) {
    let path = entity_hash::issuance_record_path(pid, root);
    if index.get(&path) == Some(*root) {
        index.remove(&path);
    }
}

fn validate_spec(spec: &HandlerSpec) -> Result<(), SdkError> {
    if spec.pattern.is_empty() {
        return Err(SdkError::BadRequest {
            status: 400,
            code: Some("invalid_handler_spec".into()),
            message: "invalid_handler_spec: empty pattern".into(),
        });
    }
    if spec.pattern.starts_with('/') {
        return Err(SdkError::BadRequest {
            status: 400,
            code: Some("invalid_handler_spec".into()),
            message: "invalid_handler_spec: bare pattern must not start with '/'".into(),
        });
    }
    if spec.operations.is_empty() {
        return Err(SdkError::BadRequest {
            status: 400,
            code: Some("invalid_handler_spec".into()),
            message: "invalid_handler_spec: empty operations list".into(),
        });
    }
    Ok(())
}

fn internal_err(e: impl std::fmt::Display) -> SdkError {
    SdkError::Internal {
        status: 500,
        code: Some("partial_registration_failure".into()),
        message: format!("partial_registration_failure: {}", e),
    }
}

fn build_interface_entity(spec: &HandlerSpec) -> Result<Entity, String> {
    let operations_map = Value::Map(
        spec.operations
            .iter()
            .map(|op| {
                let mut fields: Vec<(Value, Value)> = Vec::new();
                if let Some(input) = &op.input_type {
                    fields.push((text("input_type"), text(input)));
                }
                if let Some(output) = &op.output_type {
                    fields.push((text("output_type"), text(output)));
                }
                (text(&op.name), Value::Map(fields))
            })
            .collect(),
    );

    let data = entity_ecf::to_ecf(&Value::Map(vec![
        (text("name"), text(&spec.name)),
        (text("operations"), operations_map),
        (text("pattern"), text(&spec.pattern)),
    ]));

    Entity::new(entity_types::TYPE_HANDLER_INTERFACE, data).map_err(|e| e.to_string())
}

fn build_handler_entity(interface_rel: &str) -> Result<Entity, String> {
    // Matches core bootstrap (core/peer/src/lib.rs::bootstrap_handler):
    // the handler entity stores only the interface path reference.
    // `max_scope`, `internal_scope`, and `expression_path` are declared
    // as optional on the type (V7 §3.7); the scope is separately captured
    // in the grant entity and on the Handler trait adapter.
    let data = entity_ecf::to_ecf(&Value::Map(vec![(text("interface"), text(interface_rel))]));
    Entity::new(entity_types::TYPE_HANDLER, data).map_err(|e| e.to_string())
}

/// Mint and store a signed self-grant for a handler at
/// `/{pid}/system/capability/grants/{bare}`. Mirrors the core's
/// `create_handler_grant` (§6.9) — token entity + signature entity in the
/// content store, binding in the tree.
async fn write_handler_grant(
    scope: Vec<GrantEntry>,
    keypair: &Keypair,
    content_store: &Arc<dyn ContentStore>,
    location_index: &Arc<dyn LocationIndex>,
    pipeline: &dyn entity_store::WritePipeline,
    grant_path: &str,
) -> Result<(), String> {
    let peer_entity = keypair.peer_entity().map_err(|e| e.to_string())?;
    let identity_hash = peer_entity.content_hash;

    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let cap_token = CapabilityToken {
        minted_under: None,
        grants: scope,
        granter: entity_capability::Granter::Single(identity_hash),
        grantee: identity_hash, // self-grant
        parent: None,
        created_at: now_ms,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
        nonce: Some(entity_capability::Nonce::fresh()),
    };

    let cap_entity = cap_token.to_entity().map_err(|e| e.to_string())?;
    // ⛔ -K §5.1: a handler grant is a root this peer signs and a handler can
    // present (a continuation's `dispatch_capability`), so it is recorded —
    // the same rule as the core's `create_handler_grant`.
    entity_handler::record_issuance_async(
        keypair.peer_id().as_str(),
        &cap_entity,
        content_store.as_ref(),
        pipeline,
    )
    .await
    .map_err(|e| e.to_string())?;
    let cap_hash = cap_entity.content_hash;

    // Sign the token (same shape as bootstrap handler grants).
    let sig_bytes = keypair.sign(&cap_entity.content_hash.to_bytes());
    let sig_data = entity_ecf::to_ecf(&Value::Map(vec![
        (text("signature"), Value::Bytes(sig_bytes.to_vec())),
        (
            text("signer"),
            Value::Bytes(identity_hash.to_bytes().to_vec()),
        ),
        (
            text("target"),
            Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
        ),
    ]));
    let sig_entity =
        Entity::new(entity_entity::TYPE_SIGNATURE, sig_data).map_err(|e| e.to_string())?;

    // ⛔ **Bind the signature at the §3.5 invariant-pointer path, or the grant is
    // unloadable `[MUST]`** (§6.8 check 3; v7.74 §3.4 CONVERGENT).
    //
    // `load_local_handler_grant` verifies the grant's signature by looking it up
    // at `system/signature/{grant_hash}` — the tree path — and treats a grant
    // whose signature it cannot find there as *failing validation*, which §6.8
    // says is *"treated identically to a missing grant."* This function put the
    // signature in the content store and bound it nowhere, so **every grant the
    // SDK has ever written failed §6.8 validation at dispatch time** and arrived
    // at the handler as `None`.
    //
    // Invisible until now for the same reason as the empty-grant conflation above:
    // the dispatcher ignored `None` and dispatched anyway, so the only observable
    // consequence was that an SDK handler's sub-dispatches ran with no ceiling.
    // This mirrors `create_handler_grant` in `core/peer`, which has always bound
    // both — the two writers of the same tree shape had diverged, and only one of
    // them was exercised by a dispatch that checked.
    // ⭐ **Through `keep`** (post-`0.8.3.30` C §2 items 3a, 3c), the one
    // function `core/peer`'s `create_handler_grant` calls too — the two
    // writers of this tree shape had already diverged once (see above).
    //
    // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6): kept
    // BEFORE the grant binds — `window` holds the grant until its binding,
    // below, does.
    let identity = keypair.peer_entity().map_err(|e| e.to_string())?;
    let window = entity_store::Retentions::new();
    if let (Err(refusal), _) = entity_handler::keep_ahead_async(
        &sig_entity,
        &identity,
        content_store.as_ref(),
        pipeline,
        &window,
        entity_store::EmitContext::default(),
    )
    .await
    {
        return Err(format!(
            "handler grant signature was not kept: {}",
            refusal.message()
        ));
    }
    location_index.set(grant_path, cap_hash);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::PeerContextBuilder;
    use std::sync::Mutex;

    fn make_peer_context() -> PeerContext {
        PeerContextBuilder::new()
            .generate_keypair()
            .build()
            .expect("PeerContext build should succeed")
    }

    fn noop_body() -> HandlerBody {
        Arc::new(|_ctx: &HandlerContext| {
            Box::pin(async move {
                let result_data = entity_ecf::to_ecf(&Value::Map(Vec::new()));
                let result = Entity::new("app/test/result", result_data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult::ok(result))
            })
        })
    }

    fn basic_spec(pattern: &str) -> HandlerSpec {
        HandlerSpec::new(pattern, "test-handler", vec![OperationSpec::new("ping")])
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_writes_all_three_entities() {
        let ctx = make_peer_context();
        let pid = ctx.peer_id().to_string();

        let handle = ctx
            .register_handler(basic_spec("app/test/reg"), noop_body())
            .await
            .expect("register should succeed");

        let store = ctx.store();
        let iface_path = format!("/{}/system/handler/app/test/reg", pid);
        let handler_path = format!("/{}/app/test/reg", pid);

        assert!(store.get(&iface_path).is_some(), "interface entity written");
        let handler_entity = store.get(&handler_path).expect("handler entity written");
        assert_eq!(handler_entity.entity_type, entity_types::TYPE_HANDLER);
        assert_eq!(handle.pattern(), handler_path);
        assert_eq!(handle.interface_path(), iface_path);
    }

    /// §6.8 `[MUST]` (0.8.3.13) — a handler with **no `internal_scope`** gets a
    /// grant with an **empty `grants` array**, not no grant.
    ///
    /// This test asserted the opposite until 0.8.3.13, and the assertion was the
    /// defect rather than the detector of one: *"no impure authority"* and *"no
    /// grant"* are different states, and §6.8 gives the second one a refusal —
    /// *"If absent → 403 `permission_denied`"*, with no dispatch. Registering a
    /// pure-functional handler without a grant registered it un-dispatchable; it
    /// only worked because the dispatcher had a fall-through, which 0.8.3.13
    /// closes.
    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_without_internal_scope_still_writes_an_empty_grant() {
        let ctx = make_peer_context();
        let pid = ctx.peer_id().to_string();
        let h = ctx
            .register_handler(basic_spec("app/test/nogr"), noop_body())
            .await
            .expect("register should succeed");
        let grant_path = format!("/{}/system/capability/grants/app/test/nogr", pid);
        assert_eq!(
            h.grant_path(),
            Some(grant_path.as_str()),
            "the registration reports the grant it wrote"
        );
        let grant = ctx
            .store()
            .get(&grant_path)
            .expect("§6.8: the grant is PRESENT — an absent one is not dispatched");
        let token = entity_capability::CapabilityToken::from_entity(&grant)
            .expect("the grant decodes as a capability token");
        assert!(
            token.grants.is_empty(),
            "and it carries NO scope entries — that is how 'this handler has no \
             impure authority' is written down (§6.8 'Empty grants are valid'). A \
             wildcard here would be the opposite error: silently granting a \
             pure-functional handler the run of the peer"
        );

        // And the dispatcher can actually LOAD it: the detached signature is
        // bound at the §3.5 invariant-pointer path, which this writer omitted for
        // its whole history — so every grant it wrote failed §6.8 check 3 and
        // arrived at the handler as `None`.
        let sig_path = entity_hash::invariant_signature_path(&pid, &grant.content_hash);
        assert!(
            ctx.store().get(&sig_path).is_some(),
            "§6.8 check 3 / v7.74 §3.4: `load_local_handler_grant` finds the \
             signature at the TREE path, not in the content store. A grant whose \
             signature is bound nowhere fails validation, and §6.8 treats that \
             identically to a missing grant"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_with_internal_scope_writes_grant() {
        let ctx = make_peer_context();
        let pid = ctx.peer_id().to_string();

        let scope = entity_capability::wildcard_handler_grant();

        let spec = HandlerSpec::new("app/test/gr", "scoped", vec![OperationSpec::new("do")])
            .with_internal_scope(scope);

        let _h = ctx
            .register_handler(spec, noop_body())
            .await
            .expect("register should succeed");

        let grant_path = format!("/{}/system/capability/grants/app/test/gr", pid);
        assert!(
            ctx.store().get(&grant_path).is_some(),
            "grant written when internal_scope present"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_pattern_collision_returns_409() {
        let ctx = make_peer_context();
        let _h = ctx
            .register_handler(basic_spec("app/test/dup"), noop_body())
            .await
            .expect("first register should succeed");

        let err = ctx
            .register_handler(basic_spec("app/test/dup"), noop_body())
            .await
            .expect_err("duplicate should fail");
        assert!(matches!(err, SdkError::Conflict { status: 409, .. }));
    }

    /// ⭐ **A registration a previous session left in the durable tree is
    /// reclaimed, not refused** — the second boot of a browser profile, where
    /// the handler entity survived and its body did not. The tree is seeded
    /// with exactly what a registration writes and nothing is put in the
    /// dispatch registry, which is that boot's state.
    ///
    /// ⛔ The control: a different entity bound at the pattern is not ours and
    /// is still `409`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_registration_left_by_a_previous_session_is_reclaimed() {
        let ctx = make_peer_context();
        let pid = ctx.peer_id().to_string();
        let index = ctx.peer().location_index().clone();
        let store = ctx.peer().content_store().clone();

        let stale = build_handler_entity("system/handler/app/test/again").unwrap();
        let hash = store.put(stale).unwrap();
        index.set(&format!("/{pid}/app/test/again"), hash);
        let h = ctx
            .register_handler(basic_spec("app/test/again"), noop_body())
            .await
            .expect("the previous session's own registration is reclaimed");
        assert!(
            ctx.peer().handler_registry().get(h.pattern()).is_some(),
            "and the body is dispatchable again"
        );

        let other = Entity::new(
            entity_types::TYPE_HANDLER,
            entity_ecf::to_ecf(&Value::Map(vec![(
                text("interface"),
                text("system/handler/somebody/else"),
            )])),
        )
        .unwrap();
        let hash = store.put(other).unwrap();
        index.set(&format!("/{pid}/app/test/theirs"), hash);
        let err = ctx
            .register_handler(basic_spec("app/test/theirs"), noop_body())
            .await
            .expect_err("an entity this registration did not write is a collision");
        assert!(matches!(err, SdkError::Conflict { status: 409, .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_rejects_leading_slash_pattern() {
        let ctx = make_peer_context();
        let err = ctx
            .register_handler(basic_spec("/app/nope"), noop_body())
            .await
            .expect_err("leading-slash pattern should fail");
        assert!(matches!(err, SdkError::BadRequest { status: 400, .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_rejects_empty_pattern() {
        let ctx = make_peer_context();
        let spec = HandlerSpec::new("", "n", vec![OperationSpec::new("op")]);
        let err = ctx
            .register_handler(spec, noop_body())
            .await
            .expect_err("empty pattern should fail");
        assert!(matches!(err, SdkError::BadRequest { status: 400, .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_rejects_empty_operations() {
        let ctx = make_peer_context();
        let spec = HandlerSpec::new("app/test/noops", "n", vec![]);
        let err = ctx
            .register_handler(spec, noop_body())
            .await
            .expect_err("empty operations should fail");
        assert!(matches!(err, SdkError::BadRequest { status: 400, .. }));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_close_removes_tree_entries() {
        let ctx = make_peer_context();
        let pid = ctx.peer_id().to_string();
        let handle = ctx
            .register_handler(basic_spec("app/test/close"), noop_body())
            .await
            .expect("register should succeed");
        let iface_path = handle.interface_path().to_string();
        let handler_path = handle.pattern().to_string();
        assert!(ctx.store().get(&iface_path).is_some());
        assert!(ctx.store().get(&handler_path).is_some());

        handle.close();

        assert!(
            ctx.store().get(&iface_path).is_none(),
            "interface removed on close"
        );
        assert!(
            ctx.store().get(&handler_path).is_none(),
            "handler removed on close"
        );
        let _ = pid; // suppress unused binding
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_drop_closes() {
        let ctx = make_peer_context();
        let iface_path;
        let handler_path;
        {
            let handle = ctx
                .register_handler(basic_spec("app/test/drop"), noop_body())
                .await
                .expect("register should succeed");
            iface_path = handle.interface_path().to_string();
            handler_path = handle.pattern().to_string();
            assert!(ctx.store().get(&handler_path).is_some());
        } // <- drop runs here

        assert!(
            ctx.store().get(&handler_path).is_none(),
            "handler removed on drop"
        );
        assert!(
            ctx.store().get(&iface_path).is_none(),
            "interface removed on drop"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn register_handler_close_idempotent() {
        let ctx = make_peer_context();
        let handle = ctx
            .register_handler(basic_spec("app/test/idem"), noop_body())
            .await
            .expect("register should succeed");
        handle.close();
        handle.close(); // Second call: no-op, must not panic.
    }

    #[tokio::test]
    async fn register_handler_body_dispatches() {
        let ctx = make_peer_context();
        let called = Arc::new(Mutex::new(0u32));
        let counter = called.clone();

        let body: HandlerBody = Arc::new(move |_ctx: &HandlerContext| {
            let counter = counter.clone();
            Box::pin(async move {
                *counter.lock().unwrap() += 1;
                let data = entity_ecf::to_ecf(&Value::Map(Vec::new()));
                let result = Entity::new("app/test/pong", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult::ok(result))
            })
        });

        let _h = ctx
            .register_handler(basic_spec("app/test/dispatch"), body)
            .await
            .expect("register should succeed");

        let params = Entity::new(
            "app/test/params",
            entity_ecf::to_ecf(&Value::Map(Vec::new())),
        )
        .unwrap();
        let result = ctx
            .execute(
                "app/test/dispatch",
                "ping",
                params,
                entity_handler::ExecuteOptions::default(),
            )
            .await
            .expect("execute should succeed");
        assert_eq!(result.status, 200);
        assert_eq!(*called.lock().unwrap(), 1);
    }
}

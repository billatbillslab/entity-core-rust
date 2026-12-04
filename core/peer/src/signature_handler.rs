//! ⛔ **The `system/signature` handler — `keep`** (post-`0.8.3.30` C §2 item
//! 3c, `[MUST]` for a peer that hosts any handler that keeps a signature,
//! which this one does).
//!
//! ```text
//! Signature Handler:
//!   pattern:    "system/signature"
//!   operations: { keep: {input_type:  "system/signature/keep-request",
//!                        output_type: "system/signature/keep-result"} }
//! ```
//!
//! The contract is `entity_handler::keep_signature`, which every in-process
//! keeper calls too — one statement of the rule. This file only decodes the
//! request and maps the refusal.
//!
//! **Authority is on the operation, not on paths.** A caller is authorized by
//! a grant naming this handler and `keep`, like any other operation (§5.2).
//! The store at the pointer is the peer's own write under `keep`'s contract
//! (§6.8, peer-level writes), so this handler declares no scope and holds no
//! grant over any `system/signature/` path.
//!
//! ⛔ **A REMOTE caller's `keep` answers *held* only at a path it may already
//! read** (`POST-0.8.3.31-A` DRAFT 2 §2, X-2). A caller with any key produces
//! a genuine signature over any hash, so the old order — every check that
//! reads the request before the one that reads the peer's state — protected
//! nothing: `200` against `404 target_not_held` was an oracle over every
//! computable hash, and a kept signature, being bound, was itself a held
//! target (sign it, keep it, repeat). The peer's own `keep` is unchanged; a
//! remote caller's is [`SignatureHandler::keep_remote`].

use std::sync::Arc;

use async_trait::async_trait;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerError, HandlerResult};
use entity_store::{ContentStore, Retentions, WritePipeline};

/// Resolves `system/tree`'s serve bound as the dispatcher computes it, for a
/// remote `keep`'s reach check. `None` is a bound that cannot be read.
///
/// ⛔ **Awaited, and `Err` when the bound could not be READ** (K-59): the
/// synchronous form read an unreadable `system/tree` manifest as *no manifest*,
/// and the reach check ran under the compiled `max_scope` instead of the
/// operator's. `Ok(None)` is a bound that does not resolve (refused, `403`).
pub type TreeServeBound = Arc<
    dyn Fn() -> entity_store::PipelineFuture<
            'static,
            Result<Option<entity_capability::ServeBound>, entity_store::StoreError>,
        > + Send
        + Sync,
>;

/// The `system/signature/keep-request` type name.
pub const TYPE_KEEP_REQUEST: &str = "system/signature/keep-request";
/// The `system/signature/keep-result` type name.
pub const TYPE_KEEP_RESULT: &str = "system/signature/keep-result";

/// The handler at `system/signature`.
pub struct SignatureHandler {
    content_store: Arc<dyn ContentStore>,
    /// The write pipeline (K-54 (b)): a kept signature binds through its
    /// awaited write, so its consumers run awaited and a refusal is answered.
    location_index: Arc<dyn WritePipeline>,
    retentions: Arc<Retentions>,
    qualified_pattern: String,
    local_peer_id: String,
    /// This peer's identity hash: an EXECUTE authored by anyone else is a
    /// remote caller's. `None` (the plain constructor) treats every authored
    /// or external request as remote — which then fails closed below.
    local_identity: Option<entity_hash::Hash>,
    tree_serve_bound: Option<TreeServeBound>,
}

impl SignatureHandler {
    /// A handler over the peer's stores and its ONE retention set.
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn WritePipeline>,
        retentions: Arc<Retentions>,
        local_peer_id: &str,
    ) -> Self {
        Self {
            content_store,
            location_index,
            retentions,
            qualified_pattern: format!("/{local_peer_id}/system/signature"),
            local_peer_id: local_peer_id.to_string(),
            local_identity: None,
            tree_serve_bound: None,
        }
    }

    /// [`Self::new`], able to answer a remote caller: this peer's identity
    /// (who is NOT a remote caller) and `system/tree`'s serve bound (the
    /// reach check's ceiling). Without them a remote `keep` is refused `403`
    /// at the reach check — an unreadable bound is never "no ceiling".
    pub fn new_serving_remote_callers(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn WritePipeline>,
        retentions: Arc<Retentions>,
        local_peer_id: &str,
        local_identity: entity_hash::Hash,
        tree_serve_bound: TreeServeBound,
    ) -> Self {
        Self {
            local_identity: Some(local_identity),
            tree_serve_bound: Some(tree_serve_bound),
            ..Self::new(content_store, location_index, retentions, local_peer_id)
        }
    }

    /// DRAFT 2 §2.3: *"A remote caller's request — an EXECUTE whose `author`
    /// is not the peer."* An inbound wire dispatch always is.
    fn is_remote(&self, ctx: &HandlerContext) -> bool {
        ctx.is_external
            || match (ctx.author, self.local_identity) {
                (None, _) => false,
                (Some(author), Some(local)) => author != local,
                (Some(_), None) => true,
            }
    }

    async fn keep(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // `signature` and `identity` are typed-struct fields — bare maps, read
        // AS CARRIED (C DRAFT 7: a decoder that rebuilt the identity would
        // judge a different one than the one that arrived).
        let data = &ctx.params.data;
        let signature = entity_wire::cbor_map_field_raw(data, "signature");
        let identity = entity_wire::cbor_map_field_raw(data, "identity");
        let (Some(signature), Some(identity)) = (signature, identity) else {
            return Ok(refused(
                400,
                "invalid_params",
                "keep-request requires `signature` and `identity`",
            ));
        };
        let signature = match Entity::new(entity_types::TYPE_SIGNATURE, signature.to_vec()) {
            Ok(e) => e,
            Err(e) => {
                return Ok(refused(
                    400,
                    "invalid_params",
                    &format!("keep-request `signature`: {e}"),
                ))
            }
        };
        if self.is_remote(ctx) {
            return self.keep_remote(ctx, &signature, identity).await;
        }
        match entity_handler::keep_signature_async(
            &signature,
            identity,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.retentions,
            entity_store::ExecutionContext::default(),
        )
        .await
        {
            Ok(kept) => kept_result(&kept),
            Err(refusal) => Ok(refusal_result(&refusal)),
        }
    }

    /// ⛔ **A remote caller's `keep`, in DRAFT 2 §2.4's order `[MUST]`.** The
    /// dispatcher's scope check has already applied the `keep` grant to P
    /// (§6.1), so its 403 precedes all of this. Then, first failure answers:
    ///
    /// 1. the request against `keep-request` → `400 invalid_params`;
    /// 2. the EFFECTIVE targets of `resource` (after the caller's excludes)
    ///    are exactly one concrete path P → `400 path_required` /
    ///    `ambiguous_resource` / `malformed_resource`;
    /// 3. `signer` is the request's `author`, and P is under no
    ///    `system/signature/` path → `400 invalid_params`;
    /// 4. the identity floor, the key type, the bytes → `400
    ///    signature_unverified` / `unsupported_key_type` (unreachable for a
    ///    remote caller once its session is accepted; kept for their place);
    /// 5. a `system/tree:get` of P by this caller would pass
    ///    `check_caller_path` — the presented capability in its granter's
    ///    frame AND `system/tree`'s serve bound → `403 capability_denied`;
    /// 6. the entity BOUND AT P is the one `target` names → `404
    ///    target_not_held`. A retention is not held for a remote caller.
    ///
    /// Every check before 6 reads the request, the caller's capability and the
    /// serve bound — never the peer's state — so 6's answer is exactly the one
    /// `get P` already gave. Rule 3's second half ends the recursion: a kept
    /// signature is never itself kept at a remote caller's request.
    async fn keep_remote(
        &self,
        ctx: &HandlerContext,
        signature: &Entity,
        identity: &[u8],
    ) -> Result<HandlerResult, HandlerError> {
        // 1.
        let request = match entity_handler::parse_keep_request(signature, identity) {
            Ok(r) => r,
            Err(refusal) => return Ok(refusal_result(&refusal)),
        };
        // 2.
        let held_at = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "keep (the path at which the target is held)",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        // 3.
        let Some(author) = ctx.author else {
            return Ok(refused(
                400,
                "invalid_params",
                "a remote keep names its author's own signature, and this request has no author",
            ));
        };
        if !request.signer_is_the_author(&author) {
            return Ok(refused(
                400,
                "invalid_params",
                "a remote caller keeps only its own signature: `signature.signer` must be the \
                 request's author (POST-0.8.3.31-A §2.3 rule 4)",
            ));
        }
        if is_under_a_signature_path(&held_at) {
            return Ok(refused(
                400,
                "invalid_params",
                "a signature pointer is never a held location for a remote caller \
                 (POST-0.8.3.31-A §2.3 rule 5)",
            ));
        }
        // 4.
        if let Err(refusal) = entity_handler::verify_keep_request(&request) {
            return Ok(refusal_result(&refusal));
        }
        // 5.
        let may_get = match self.caller_may_get(ctx, &held_at).await {
            Ok(may_get) => may_get,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "keep: system/tree's serve bound",
                ))
            }
        };
        if !may_get {
            return Ok(refused(
                403,
                "capability_denied",
                "keep answers only at a path the caller may read: a system/tree:get of the \
                 `resource` by this caller would not pass check_caller_path (§6.3)",
            ));
        }
        // 6.
        // ⛔ A binding the index could not read is `500 storage_error`, never
        // `404 target_not_held` (§6.7.6 item 2).
        let bound = match self.location_index.lookup(&held_at).await {
            Ok(bound) => bound,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    &format!("keep: the index could not be read at {held_at}"),
                ))
            }
        };
        if bound != Some(*request.target()) {
            return Ok(refusal_result(&entity_handler::KeepRefusal::TargetNotHeld));
        }
        match entity_handler::store_kept_async(
            &request,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            entity_store::ExecutionContext::default(),
        )
        .await
        {
            Ok(kept) => kept_result(&kept),
            Err(refusal) => Ok(refusal_result(&refusal)),
        }
    }

    /// Step 5: exactly `get P`'s `check_caller_path` — the presented
    /// capability, its resources in its granter's frame (a capability this
    /// peer granted, and a multi-signature root, in this peer's), and
    /// `system/tree`'s serve bound, in this peer's. Any input that cannot be
    /// read refuses.
    async fn caller_may_get(
        &self,
        ctx: &HandlerContext,
        path: &str,
    ) -> Result<bool, entity_store::StoreError> {
        let Some(principal) = ctx.principal_capability.as_ref() else {
            return Ok(false);
        };
        let Some(resolve) = self.tree_serve_bound.as_ref() else {
            return Ok(false);
        };
        let Some(bound) = resolve().await? else {
            return Ok(false);
        };
        let frame = if principal.granter.as_single().is_some()
            && principal.granter.as_single() == self.local_identity.as_ref()
        {
            Some(self.local_peer_id.clone())
        } else {
            entity_capability::resolve_granter_peer_id(
                &principal.granter,
                &self.local_peer_id,
                |h| ctx.included.get(h),
            )
        };
        let Some(frame) = frame else {
            return Ok(false);
        };
        Ok(entity_capability::check_caller_path(
            "get",
            path,
            principal,
            &bound,
            "system/tree",
            &self.local_peer_id,
            &frame,
        ))
    }
}

/// P is under a `system/signature/` path — any peer's.
fn is_under_a_signature_path(path: &str) -> bool {
    let bare = entity_entity::EntityUri::strip_peer_prefix(path);
    bare == "system/signature" || bare.starts_with("system/signature/")
}

fn kept_result(kept: &entity_handler::Kept) -> Result<HandlerResult, HandlerError> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("path"), entity_ecf::text(&kept.path)),
        (
            entity_ecf::text("stored"),
            entity_ecf::bool_val(kept.stored),
        ),
    ]));
    let result =
        Entity::new(TYPE_KEEP_RESULT, data).map_err(|e| HandlerError::Internal(e.to_string()))?;
    Ok(HandlerResult::ok(result))
}

fn refusal_result(refusal: &entity_handler::KeepRefusal) -> HandlerResult {
    let (status, code) = refusal.status_code();
    refused(status, code, &refusal.message())
}

fn refused(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, entity_handler::error_entity(code, message))
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for SignatureHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "keep" => self.keep(ctx).await,
            other => Ok(refused(
                entity_handler::STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("signature handler does not support operation: {other}"),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "signature"
    }

    fn operations(&self) -> &[&str] {
        &["keep"]
    }
}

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

use std::sync::Arc;

use async_trait::async_trait;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerError, HandlerResult};
use entity_store::{ContentStore, LocationIndex, Retentions};

/// The `system/signature/keep-request` type name.
pub const TYPE_KEEP_REQUEST: &str = "system/signature/keep-request";
/// The `system/signature/keep-result` type name.
pub const TYPE_KEEP_RESULT: &str = "system/signature/keep-result";

/// The handler at `system/signature`.
pub struct SignatureHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    retentions: Arc<Retentions>,
    qualified_pattern: String,
}

impl SignatureHandler {
    /// A handler over the peer's stores and its ONE retention set.
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        retentions: Arc<Retentions>,
        local_peer_id: &str,
    ) -> Self {
        Self {
            content_store,
            location_index,
            retentions,
            qualified_pattern: format!("/{local_peer_id}/system/signature"),
        }
    }

    fn keep(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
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
        match entity_handler::keep_signature(
            &signature,
            identity,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.retentions,
        ) {
            Ok(kept) => {
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("path"), entity_ecf::text(&kept.path)),
                    (
                        entity_ecf::text("stored"),
                        entity_ecf::bool_val(kept.stored),
                    ),
                ]));
                let result = Entity::new(TYPE_KEEP_RESULT, data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult::ok(result))
            }
            Err(refusal) => {
                let (status, code) = refusal.status_code();
                Ok(refused(status, code, &refusal.message()))
            }
        }
    }
}

fn refused(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, entity_handler::error_entity(code, message))
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for SignatureHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "keep" => self.keep(ctx),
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

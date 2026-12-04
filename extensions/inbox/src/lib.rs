//! system/inbox handler — message delivery and continuation integration.
//!
//! Per spec: receives messages at a resource path, stores them in the tree,
//! and optionally advances continuations if one exists at the inbox path.

use std::sync::Arc;

mod carried;
pub use carried::DEFAULT_CARRIED_HORIZON_MS;

use async_trait::async_trait;
use entity_entity::Entity;

// Platform-aware task spawning: tokio::spawn on native, wasm_bindgen_futures::spawn_local on WASM.
#[cfg(not(target_arch = "wasm32"))]
fn spawn_task<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    tokio::spawn(f);
}
#[cfg(target_arch = "wasm32")]
fn spawn_task<F: std::future::Future<Output = ()> + 'static>(f: F) {
    wasm_bindgen_futures::spawn_local(f);
}
use entity_handler::{
    ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_NOT_SUPPORTED,
    STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{ContentStore, EmitContext, LocationIndex, WritePipeline};

/// The inbox handler: system/inbox with operation "receive".
pub struct InboxHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler binds through ([`Self::with_pipeline`]);
    /// until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` — on a peer the dispatcher, whose synchronous write
    /// runs the consumers (the awaited write polled once).
    pipeline: Arc<dyn WritePipeline>,
    qualified_pattern: String,
    /// Needed by the §3.3/§5.2 subject derivation.
    local_peer_id: String,
    /// How far ahead of now a carried request's `expires_at` may lie
    /// (`EXTENSION-INBOX` §3.2a step 2; [`DEFAULT_CARRIED_HORIZON_MS`]).
    carried_horizon_ms: u64,
}

impl InboxHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/inbox", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            qualified_pattern,
            local_peer_id,
            carried_horizon_ms: DEFAULT_CARRIED_HORIZON_MS,
        }
    }

    /// The carried horizon this inbox applies (`EXTENSION-INBOX` §3.2a step
    /// 2): a carried request whose `expires_at` lies further ahead than this is
    /// `400 invalid_request`. It also bounds how long admission records are
    /// kept.
    pub fn with_carried_horizon_ms(mut self, ms: u64) -> Self {
        self.carried_horizon_ms = ms;
        self
    }

    /// ⭐ Bind through the awaited write pipeline (PLAN-2026-11-18-a step 4):
    /// a message whose binding does not land answers the refusal's own pair,
    /// never a receipt. The pipeline is also the index this handler reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.location_index = pipeline.clone();
        self.pipeline = pipeline;
        self
    }

    /// Bind `path` → `hash`: `Some(refusal)` when the write did not land. A
    /// halt (committed, a consumer stopped the chain) answers as before.
    async fn bind(&self, path: &str, hash: Hash) -> Option<HandlerResult> {
        let cascade = self
            .pipeline
            .set_async(path, hash, EmitContext::default())
            .await;
        entity_handler::write_refusal_result(&cascade, "inbox receive: the message")
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for InboxHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "receive" => self.handle_receive(ctx).await,
            _ => Ok(HandlerResult::error(
                STATUS_NOT_SUPPORTED,
                make_error_entity(
                    "unsupported_operation",
                    &format!("unknown: {}", ctx.operation),
                ),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "inbox"
    }

    fn operations(&self) -> &[&str] {
        &["receive"]
    }

    /// ⛔ **`continuation:advance` on its own paths — a receive advances a
    /// continuation** (go's `-10-12-a` §2.3 table).
    ///
    /// ⚠ **AND THIS IS HALF OF GO'S THIRD READER CLASS.** go found that
    /// *"delivery presented the **inbox's** grant as its caller capability.
    /// That only worked because the inbox held the default."* So the inbox's own
    /// grant was doing a job nobody wrote down: standing in as the authority for
    /// subscription delivery. Deleting the default exposes both halves — the
    /// inbox needs its own reach declared, **and** the delivering handler must
    /// stop borrowing it (see `system/subscription`'s declaration).
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/continuation".into()]),
                resources: entity_capability::PathScope::new(vec![
                    "system/inbox/*".into(),
                    "/*/*".into(),
                ]),
                operations: entity_capability::IdScope::new(vec![
                    "advance".into(),
                    "install".into(),
                ]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ])
    }
}

impl InboxHandler {
    async fn handle_receive(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Extract path from resource target
        // §3.3 + §5.2's subject rule (0.8.2.20). `targets.first()` is the
        // `F68`/`CP-12a` bypass: the authorizer SKIPS a caller-excluded target,
        // so `targets:[P] exclude:[P]` reaches ALLOW with nothing checked and a
        // handler indexing `targets[0]` then delivers to P.
        let path = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/inbox:receive (the delivery path)",
        ) {
            Ok(p) => p,
            Err(e) => {
                tracing::debug!(request_id = %ctx.request_id, "inbox receive: resource target refused");
                return Ok(e);
            }
        };

        tracing::debug!(
            request_id = %ctx.request_id,
            path = %path,
            params_type = %ctx.params.entity_type,
            "inbox receive"
        );

        // ⛔ **A carried request is EXECUTED by carried admission, never filed**
        // (`EXTENSION-INBOX` §3.1, §3.2a `[MUST]`). This was the mailbox
        // below: a deposited `system/inbox/carried` answered `200` and never
        // ran (`R-RELAY-TERM-1`).
        if carried::is_carried(&ctx.params) {
            return carried::admit(self, ctx).await;
        }

        // Params entity is pre-extracted by the dispatch layer
        let params_entity = ctx.params.clone();

        // Storage key = request_id, storage path = {path}/{key}
        let storage_key = if ctx.request_id.is_empty() {
            format!("{}", ctx.execute.content_hash)
        } else {
            ctx.request_id.clone()
        };
        let storage_path = format!("{}/{}", path, storage_key);

        // Write-ahead: store the message entity and index it.
        //
        // **Convergence assumption (PROPOSAL-CROSS-IMPL-STANDARDIZATION-
        // CATCHUP §6 latent-hole tracking):** `storage_path` is derived
        // from `request_id`, which is required to be unique per logical
        // message per V7 §6.8. The unconditional `set` is safe under this
        // uniqueness contract — two concurrent deliveries with the same
        // request_id are an upstream protocol violation, not a convergence
        // event. If inbox is ever repurposed as a peer-mirroring surface
        // (where the SAME logical message could legitimately arrive twice
        // with the same request_id from independently-converging peers),
        // this set needs the receiver-local CAS/convergent-mirroring
        // primitive (Go track) instead.
        let stored_hash = self
            .content_store
            .put(params_entity.clone())
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        if let Some(refused) = self.bind(&storage_path, stored_hash).await {
            return Ok(refused);
        }

        tracing::debug!(
            request_id = %ctx.request_id,
            storage_path = %storage_path,
            hash = %stored_hash,
            "inbox receive: message stored"
        );

        // Check for continuation at the inbox path.
        // If found, spawn the advance asynchronously to avoid deadlock —
        // continuation dispatch may make remote calls that block if the
        // serve loop is occupied (same rationale as Go's goroutine approach).
        //
        // ⛔ An index that cannot be read at the path is not "no continuation"
        // (A-17f-3): answered `500 storage_error`, never a mailbox receipt
        // with the advance skipped.
        let at_path = match self.location_index.lookup(&path).await {
            Ok(at_path) => at_path,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "inbox receive: the index at the path could not be read",
                ))
            }
        };
        if let Some(cont_hash) = at_path {
            // ⛔ A body read may wait, and a failed one is not an absent one
            // (PLAN-2026-11-17-c stage 1): answered `500 storage_error`, not
            // "accepted" with the advance silently skipped. The message is
            // stored write-ahead under its `request_id`, so a retry is the
            // same binding.
            let cont = match self.content_store.load(&cont_hash).await {
                Ok(cont) => cont,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "inbox receive: the continuation at the path could not be read",
                    ))
                }
            };
            if let Some(cont_entity) = cont {
                if cont_entity.entity_type == "system/continuation"
                    || cont_entity.entity_type == "system/continuation/join"
                {
                    if let Some(execute_fn) = &ctx.execute_fn {
                        let execute_fn = execute_fn.clone();
                        let path = path.clone();
                        let params_entity = params_entity.clone();
                        let storage_path = storage_path.clone();
                        let pipeline = self.pipeline.clone();

                        tracing::debug!(path = %path, "inbox: continuation found, spawning async advance");
                        // ⛔ **A spawned task is its own root, so it opens its
                        // own write scope** (`entity_store::scope`). The advance
                        // joins it, and so does the cleanup that follows it:
                        // one commit, so a message is never removed while its
                        // advance is lost. Unscoped, the cleanup was visible
                        // before it was kept (K-50 (b)).
                        spawn_task(async move {
                            let (advance_result, kept) =
                                entity_store::scope::run(try_advance_continuation_async(
                                    &execute_fn,
                                    &path,
                                    &params_entity,
                                    &storage_path,
                                    &pipeline,
                                ))
                                .await;
                            match kept {
                                Err(e) => {
                                    tracing::warn!(path = %path, error = %e, "inbox: continuation advance not kept; the message stays")
                                }
                                Ok(()) if advance_result => {
                                    tracing::debug!(path = %path, "inbox: async continuation advanced")
                                }
                                Ok(()) => {}
                            }
                        });

                        // Return 200 immediately — advance runs in background
                        let result_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                            entity_ecf::text("accepted"),
                            entity_ecf::Value::Bool(true),
                        )]));
                        let result_entity = Entity::new("system/inbox/receive-result", result_data)
                            .map_err(|e| HandlerError::Internal(e.to_string()))?;
                        return Ok(HandlerResult {
                            status: STATUS_OK,
                            result: result_entity,
                            included: std::collections::HashMap::new(),
                        });
                    }
                }
            }
        }

        // Mailbox fallback: return receipt
        let result_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("content_hash"),
                entity_ecf::Value::Bytes(stored_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("path"), entity_ecf::text(&storage_path)),
        ]));
        let result_entity = Entity::new("system/inbox/receive-result", result_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        Ok(HandlerResult {
            status: STATUS_OK,
            result: result_entity,
            included: std::collections::HashMap::new(),
        })
    }
}

/// Advance a continuation asynchronously (runs in a spawned task).
/// Returns true if advanced successfully, false otherwise.
async fn try_advance_continuation_async(
    execute_fn: &entity_handler::ExecuteFn,
    path: &str,
    params_entity: &Entity,
    storage_path: &str,
    pipeline: &Arc<dyn WritePipeline>,
) -> bool {
    // Per INBOX spec §3.2: unwrap InboxDeliveryData before advancing.
    // The type string is `entity_types::TYPE_INBOX_DELIVERY`, spelled literally
    // here because `entity-types` is a dev-dependency of this crate (extensions
    // sit below it in the DAG). Renamed from `system/protocol/inbox/delivery`
    // by EXTENSION-INBOX §2.1 `[RATIFIED 2026-08-10]`.
    let (result_bytes, status) = if params_entity.entity_type == "system/inbox/delivery" {
        extract_delivery_fields(&params_entity.data)
            .unwrap_or_else(|| (params_entity.data.clone(), STATUS_OK))
    } else {
        (params_entity.data.clone(), STATUS_OK)
    };

    // Build advance request: {result: <inline value>, status: <status>}
    // The result is embedded as an inline CBOR value (not byte-string wrapped)
    // so the continuation handler sees the actual structure for inject mode.
    let result_value: entity_ecf::Value =
        ciborium::from_reader(result_bytes.as_slice()).unwrap_or(entity_ecf::Value::Null);
    let mut advance_fields = vec![(entity_ecf::text("result"), result_value)];
    if status != STATUS_OK {
        advance_fields.push((
            entity_ecf::text("status"),
            entity_ecf::integer(status as i64),
        ));
    }
    let advance_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(advance_fields));
    let advance_entity = match Entity::new("system/continuation/advance-request", advance_data) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(path = %path, error = %e, "inbox: failed to build advance request");
            return false;
        }
    };

    let opts = ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![path.to_string()],
            exclude: vec![],
        }),
        // PROPOSAL-CONTINUATION-STANDING-MODEL §3 / standing-model O1: this
        // advance is a **reactive delivery trigger** — the inbox route advancing
        // a continuation as a consequence of a delivered message. Declaring it
        // in-band (rather than an impl inferring it from the dispatch seam) is
        // the pinned O1 signal the cohort converges on. The advance runs under
        // the continuation's own `dispatch_capability`; the deliverer never
        // needs advance-cap on the continuation path.
        reactive_trigger: true,
        ..Default::default()
    };

    tracing::debug!(path = %path, "inbox: attempting continuation advance");
    match execute_fn(
        "system/continuation".to_string(),
        "advance".to_string(),
        advance_entity,
        opts,
    )
    .await
    {
        Ok(result) => {
            if check_advanced(&result.result) {
                tracing::debug!(path = %path, "inbox: continuation advanced, cleaning up stored message");
                let (_, cascade) = pipeline
                    .remove_async(storage_path, EmitContext::default())
                    .await;
                if !cascade.binding_committed {
                    // The advance happened; the message stays bound (a stored
                    // message nobody removes is a retry's binding, never a lost
                    // advance).
                    tracing::warn!(path = %path, storage_path = %storage_path, "inbox: advanced, but the message's removal was refused; the message stays");
                }
                true
            } else {
                tracing::debug!(path = %path, "inbox: continuation not advanced, message stays");
                false
            }
        }
        Err(e) => {
            tracing::warn!(path = %path, error = %e, "inbox: continuation advance failed");
            false
        }
    }
}

/// Check if an advancement result entity contains {advanced: true}.
fn check_advanced(entity: &Entity) -> bool {
    let val: ciborium::Value = match ciborium::from_reader(entity.data.as_slice()) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let map = match val.as_map() {
        Some(m) => m,
        None => return false,
    };
    for (k, v) in map {
        if k.as_text() == Some("advanced") {
            return v.as_bool() == Some(true);
        }
    }
    false
}

/// Extract result and status fields from an InboxDeliveryData entity's data.
/// Returns (result_bytes, status) or None if parsing fails.
fn extract_delivery_fields(data: &[u8]) -> Option<(Vec<u8>, u32)> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;
    let mut result_bytes = None;
    let mut status = STATUS_OK;
    for (k, v) in map {
        match k.as_text()? {
            "result" => {
                // result may be null (valid per spec), raw bytes, or any CBOR value
                if v.is_null() {
                    result_bytes = Some(vec![0xf6]); // CBOR null
                } else if let Some(b) = v.as_bytes() {
                    result_bytes = Some(b.to_vec());
                } else {
                    // Re-encode as CBOR bytes
                    let mut buf = Vec::new();
                    ciborium::into_writer(v, &mut buf).ok()?;
                    result_bytes = Some(buf);
                }
            }
            "status" => {
                if let Some(i) = v.as_integer() {
                    status = i128::from(i) as u32;
                }
            }
            _ => {}
        }
    }
    Some((result_bytes.unwrap_or_else(|| vec![0xf6]), status))
}

fn make_error_entity(code: &str, message: &str) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    // Canonical error type per ENTITY-NATIVE-TYPE-SYSTEM.
    Entity::new("system/protocol/error", data).unwrap()
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn test_peer_id() -> String {
        entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_id()
            .to_string()
    }

    fn make_inbox() -> InboxHandler {
        InboxHandler::new(
            Arc::new(MemoryContentStore::new()),
            Arc::new(MemoryLocationIndex::new()),
            test_peer_id(),
        )
    }

    fn make_test_execute(operation: &str, params_data: &[u8], resource_path: &str) -> Entity {
        // Per spec §3.4, params is an inline entity {content_hash, data, type}.
        let params_entity =
            Entity::new("system/inbox/receive-params", params_data.to_vec()).unwrap();
        let params_data_val: ciborium::Value =
            ciborium::from_reader(params_data).unwrap_or(ciborium::Value::Null);
        let params_inline = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("content_hash"),
                entity_ecf::Value::Bytes(params_entity.content_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("data"), params_data_val),
            (
                entity_ecf::text("type"),
                entity_ecf::text("system/inbox/receive-params"),
            ),
        ]);
        let mut fields = vec![
            (entity_ecf::text("operation"), entity_ecf::text(operation)),
            (entity_ecf::text("params"), params_inline),
            (
                entity_ecf::text("request_id"),
                entity_ecf::text("test-req-1"),
            ),
            (entity_ecf::text("uri"), entity_ecf::text("system/inbox")),
        ];
        if !resource_path.is_empty() {
            fields.push((
                entity_ecf::text("resource"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("targets"),
                    entity_ecf::Value::Array(vec![entity_ecf::text(resource_path)]),
                )]),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new(entity_types::TYPE_EXECUTE, data).unwrap()
    }

    fn make_ctx(_inbox: &InboxHandler, operation: &str, resource_path: &str) -> HandlerContext {
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("message"),
            entity_ecf::text("hello"),
        )]));
        let params = Entity::new("system/inbox/receive-params", params_data.clone()).unwrap();
        let execute = make_test_execute(operation, &params_data, resource_path);
        let resource_target = if resource_path.is_empty() {
            None
        } else {
            Some(entity_capability::ResourceTarget {
                targets: vec![resource_path.to_string()],
                exclude: vec![],
            })
        };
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
            pattern: format!("/{}/system/inbox", test_peer_id()),
            suffix: String::new(),
            resource_target,
            author: None,
            session_peer_id: None,
            request_id: "test-req-1".to_string(),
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

    #[test]
    fn test_inbox_pattern() {
        let inbox = make_inbox();
        assert_eq!(inbox.pattern(), format!("/{}/system/inbox", test_peer_id()));
        assert_eq!(inbox.name(), "inbox");
        assert_eq!(inbox.operations(), &["receive"]);
    }

    #[tokio::test]
    async fn test_receive_stores_message() {
        let inbox = make_inbox();
        let ctx = make_ctx(&inbox, "receive", "user/messages");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, "system/inbox/receive-result");

        // Verify the message was stored
        // The handler's subject is `effective_targets[0]`, which canonicalizes
        // (§5.2) — so a bare fixture target lands at `/{peer}/user/messages`,
        // which is also the only shape the wire produces.
        let entries = inbox
            .location_index
            .list(&format!("/{}/user/messages/", test_peer_id()));
        assert_eq!(entries.len(), 1);
        assert!(entries[0]
            .path
            .starts_with(&format!("/{}/user/messages/", test_peer_id())));
    }

    /// ⛔ **A continuation that is held and cannot be read is not an absent
    /// one** (PLAN-2026-11-17-c stage 1). Bound at the delivery path, held, and
    /// unreadable: `receive` answers `(500, storage_error)`. Read with `get`, it
    /// was `None`, so the message was "accepted" and the advance silently
    /// skipped.
    #[tokio::test]
    async fn an_unreadable_continuation_is_a_storage_error_not_an_accepted_message() {
        let pid = test_peer_id();
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let index = Arc::new(MemoryLocationIndex::new());
        let inbox = InboxHandler::new(store.clone(), index.clone(), pid.clone());
        let cont = Entity::new("system/continuation", vec![0xa0]).unwrap();
        let cont_hash = store.put(cont).unwrap();
        index.set(&format!("/{pid}/user/messages"), cont_hash);
        store.make_unreadable(cont_hash);

        let ctx = make_ctx(&inbox, "receive", "user/messages");
        let result = inbox.handle(&ctx).await.unwrap();
        let code = entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c);
        assert_eq!(
            (result.status, code.as_deref()),
            (500, Some("storage_error")),
            "a failed read of the continuation answered as no continuation"
        );
    }

    /// ⛔ **The spawned advance is one write scope, its cleanup included**
    /// (K-50 (b), `PLAN-2026-11-18-a` step 1). Driven through `receive`, the
    /// road's real entry point. The fake `execute_fn` opens no scope and binds
    /// a path as an advance does, so both writes are unscoped unless the
    /// spawned task opens one. Asserted: neither write is unscoped, and both
    /// are in the **same** scope, so they commit together.
    #[tokio::test]
    async fn the_spawned_advance_and_its_cleanup_are_one_write_scope() {
        let pid = test_peer_id();
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let content = Arc::new(MemoryContentStore::new());
        let inbox = InboxHandler::new(content.clone(), probe.clone(), pid.clone());

        let inbox_path = format!("/{pid}/user/messages");
        let cont = Entity::new(
            "system/continuation",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let cont_hash = content.put(cont).unwrap();
        probe.set(&inbox_path, cont_hash);

        let advance_write = format!("/{pid}/system/continuation/state");
        let (advance_write_f, probe_f) = (advance_write.clone(), probe.clone());
        let execute_fn: entity_handler::ExecuteFn = Arc::new(move |_, _, _, _| {
            let (path, probe) = (advance_write_f.clone(), probe_f.clone());
            Box::pin(async move {
                probe.set(&path, entity_hash::Hash::zero());
                let advanced = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("advanced"),
                    entity_ecf::Value::Bool(true),
                )]));
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result: Entity::new("system/continuation/advance-result", advanced).unwrap(),
                    included: std::collections::HashMap::new(),
                })
            })
        });

        let mut ctx = make_ctx(&inbox, "receive", "user/messages");
        ctx.execute_fn = Some(execute_fn);
        let before = probe.writes().len();
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let stored = format!("{inbox_path}/test-req-1");
        for _ in 0..1000 {
            if !probe.has(&stored) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            !probe.has(&stored),
            "the advance never cleaned up the message"
        );

        // The receive's own store of `stored` is in its caller's scope, and
        // here there is no caller. The cleanup is the LAST write to `stored`.
        let spawned = probe.writes().split_off(before);
        let advance = spawned
            .iter()
            .find(|(p, _)| *p == advance_write)
            .expect("the advance wrote");
        let cleanup = spawned
            .iter()
            .rev()
            .find(|(p, _)| *p == stored)
            .expect("the cleanup removed");
        assert!(
            advance.1.is_some(),
            "the advance's write was made in no scope"
        );
        assert!(
            cleanup.1.is_some(),
            "the cleanup was made in no scope (K-50 (b))"
        );
        assert_eq!(
            advance.1, cleanup.1,
            "the advance and its cleanup must commit as one scope"
        );
    }

    #[tokio::test]
    async fn test_receive_no_resource_returns_400() {
        let inbox = make_inbox();
        let ctx = make_ctx(&inbox, "receive", "");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(result.status, entity_handler::STATUS_BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_unknown_operation_returns_501() {
        let inbox = make_inbox();
        let ctx = make_ctx(&inbox, "delete", "user/messages");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_SUPPORTED);
        // §3.3's 501 row (0.8.2.7): the unit of conformance is the code SLOT,
        // so the pair is pinned, not just the status. Asserting the status
        // alone is what let five synonyms share this slot.
        assert!(
            result
                .result
                .data
                .windows(21)
                .any(|w| w == b"unsupported_operation"),
            "the 501 slot carries exactly one spelling"
        );
    }

    #[tokio::test]
    async fn test_receive_result_contains_path_and_hash() {
        let inbox = make_inbox();
        let ctx = make_ctx(&inbox, "receive", "inbox/test");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let has_path = map.iter().any(|(k, _)| k.as_text() == Some("path"));
        let has_hash = map.iter().any(|(k, _)| k.as_text() == Some("content_hash"));
        assert!(has_path, "result should contain path");
        assert!(has_hash, "result should contain content_hash");
    }

    #[tokio::test]
    async fn test_receive_multiple_messages() {
        let inbox = make_inbox();

        // Send two messages with different request IDs
        let mut ctx1 = make_ctx(&inbox, "receive", "inbox/multi");
        ctx1.request_id = "req-1".to_string();
        inbox.handle(&ctx1).await.unwrap();

        let mut ctx2 = make_ctx(&inbox, "receive", "inbox/multi");
        ctx2.request_id = "req-2".to_string();
        inbox.handle(&ctx2).await.unwrap();

        let entries = inbox
            .location_index
            .list(&format!("/{}/inbox/multi/", test_peer_id()));
        assert_eq!(entries.len(), 2);
    }

    // --- InboxDeliveryData extraction tests ---

    #[test]
    fn test_extract_delivery_fields_basic() {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("original_request_id"),
                entity_ecf::text("req-42"),
            ),
            (
                entity_ecf::text("result"),
                entity_ecf::Value::Bytes(vec![1, 2, 3]),
            ),
            (entity_ecf::text("status"), entity_ecf::integer(404)),
        ]));
        let (result, status) = extract_delivery_fields(&data).unwrap();
        assert_eq!(result, vec![1, 2, 3]);
        assert_eq!(status, 404);
    }

    #[test]
    fn test_extract_delivery_fields_null_result() {
        // Per spec: result may be null — that's valid
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("original_request_id"),
                entity_ecf::text("req-1"),
            ),
            (entity_ecf::text("result"), entity_ecf::Value::Null),
            (entity_ecf::text("status"), entity_ecf::integer(200)),
        ]));
        let (result, status) = extract_delivery_fields(&data).unwrap();
        assert_eq!(result, vec![0xf6]); // CBOR null
        assert_eq!(status, 200);
    }

    #[test]
    fn test_extract_delivery_fields_default_status() {
        // No status field → defaults to 200
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("original_request_id"),
                entity_ecf::text("req-1"),
            ),
            (
                entity_ecf::text("result"),
                entity_ecf::Value::Bytes(vec![42]),
            ),
        ]));
        let (result, status) = extract_delivery_fields(&data).unwrap();
        assert_eq!(result, vec![42]);
        assert_eq!(status, STATUS_OK);
    }

    #[test]
    fn test_extract_delivery_fields_cbor_value_result() {
        // result is a CBOR map (not raw bytes) — should be re-encoded
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("original_request_id"),
                entity_ecf::text("req-1"),
            ),
            (
                entity_ecf::text("result"),
                entity_ecf::Value::Map(vec![(entity_ecf::text("key"), entity_ecf::text("value"))]),
            ),
            (entity_ecf::text("status"), entity_ecf::integer(200)),
        ]));
        let (result, status) = extract_delivery_fields(&data).unwrap();
        assert_eq!(status, 200);
        // Result should be valid CBOR
        let val: ciborium::Value = ciborium::from_reader(result.as_slice()).unwrap();
        assert!(val.as_map().is_some());
    }

    // -------------------------------------------------------------------
    // Step 4 (PLAN-2026-11-18-a): the awaited write and the waiting reads
    // -------------------------------------------------------------------

    fn result_code(r: &HandlerResult) -> Option<String> {
        let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).ok()?;
        v.as_map()?.iter().find_map(|(k, v)| {
            (k.as_text() == Some("code")).then(|| v.as_text().map(str::to_string))?
        })
    }

    /// ⛔ **A message whose binding does not land is not a receipt.** The
    /// index under the delivery path cannot be read, so the pipeline refuses
    /// the write before it binds: `(500, storage_error)`, where the
    /// synchronous `set` answered a receipt naming a path nothing was bound
    /// at.
    ///
    /// **Mutation:** in `InboxHandler::bind`, discard `write_refusal_result`
    /// and answer `None`; the receive answers `200` and this goes red.
    #[tokio::test]
    async fn a_message_whose_bind_is_refused_answers_500_storage_error_not_a_receipt() {
        let pid = test_peer_id();
        let unreadable = Arc::new(entity_store::testing::UnreadableUnder::new(format!(
            "/{pid}/user/messages/"
        )));
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            unreadable.clone(),
            Arc::new(|_| {}),
        ));
        let inbox = InboxHandler::new(
            Arc::new(MemoryContentStore::new()),
            pipeline.clone(),
            pid.clone(),
        )
        .with_pipeline(pipeline);
        let ctx = make_ctx(&inbox, "receive", "user/messages");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(
            (result.status, result_code(&result).as_deref()),
            (500, Some("storage_error")),
            "a refused bind answered as a receipt"
        );
        assert!(unreadable
            .list(&format!("/{pid}/user/messages/"))
            .is_empty());
    }

    /// ⛔ **An index that cannot be read at the delivery path is not "no
    /// continuation"** (A-17f-3). With `get` it was `None`: the message was
    /// receipted and a continuation bound there was never advanced.
    ///
    /// **Mutation:** answer the `lookup`'s `Err` as `None` (the mailbox
    /// fallback); the receive answers `200` and this goes red.
    #[tokio::test]
    async fn an_unreadable_index_at_the_delivery_path_is_a_storage_error_not_a_receipt() {
        let pid = test_peer_id();
        // Unreadable AT the delivery path only (the message binds below it,
        // at `/{pid}/user/messages/{key}`, which the double also refuses —
        // so this inbox binds through the synchronous road, which does not
        // read, and the row isolates the continuation lookup).
        let index = Arc::new(entity_store::testing::UnreadableUnder::new(format!(
            "/{pid}/user/messages"
        )));
        let inbox = InboxHandler::new(Arc::new(MemoryContentStore::new()), index, pid.clone());
        let ctx = make_ctx(&inbox, "receive", "user/messages");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(
            (result.status, result_code(&result).as_deref()),
            (500, Some("storage_error")),
            "an unreadable index at the path was answered as no continuation"
        );
    }

    /// A receive through the pipeline binds the message where a reader finds it.
    #[tokio::test]
    async fn a_receive_through_the_pipeline_binds_the_message() {
        let pid = test_peer_id();
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        ));
        let inbox = InboxHandler::new(
            Arc::new(MemoryContentStore::new()),
            pipeline.clone(),
            pid.clone(),
        )
        .with_pipeline(pipeline.clone());
        let ctx = make_ctx(&inbox, "receive", "user/messages");
        let result = inbox.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK, "{:?}", result_code(&result));
        let listed = entity_store::scan_all(pipeline.as_ref(), &format!("/{pid}/user/messages/"))
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
    }
}

//! system/history handler — query and rollback operations.
//!
//! Provides history traversal and rollback for paths with history enabled.
//! History transitions are recorded by the HistoryEngine (engine.rs).

pub mod engine;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use entity_entity::Entity;
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_FORBIDDEN, STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

use crate::engine::canonicalize_pattern;

// ---------------------------------------------------------------------------
// HistoryHandler
// ---------------------------------------------------------------------------

pub struct HistoryHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// The peer's pipeline, when the builder names it: `rollback` rebinds
    /// through its awaited write and answers a refused bind. Absent, it
    /// rebinds through the synchronous `set` (step 5 removes the choice).
    pipeline: Option<Arc<dyn entity_store::WritePipeline>>,
    local_peer_id: String,
    qualified_pattern: String,
}

impl HistoryHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/history", local_peer_id);
        Self {
            content_store,
            location_index,
            pipeline: None,
            local_peer_id,
            qualified_pattern,
        }
    }

    /// Rebind through `pipeline`'s awaited write (step 4) — the peer's own,
    /// the same index `location_index` reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn entity_store::WritePipeline>) -> Self {
        self.pipeline = Some(pipeline);
        self
    }

    /// ⛔ The rollback's rebind. Through the pipeline: a bind refused before
    /// it bound is that refusal's answer, never `restored`.
    async fn rebind(&self, path: &str, target_hash: Hash) -> Option<HandlerResult> {
        match &self.pipeline {
            Some(pipeline) => {
                let cascade = pipeline
                    .set_async(path, target_hash, entity_store::ExecutionContext::default())
                    .await;
                entity_handler::write_refusal_result(&cascade, "system/history:rollback")
            }
            None => {
                self.rebind_unawaited(path, target_hash);
                None
            }
        }
    }

    // step 5 deletes: the synchronous rebind, for a handler built without
    // its pipeline (`core/peer` names it with `with_pipeline`). ⚠ A refused
    // bind is not seen here and is answered `restored`.
    #[allow(clippy::disallowed_methods)]
    fn rebind_unawaited(&self, path: &str, target_hash: Hash) {
        self.location_index.set(path, target_hash);
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for HistoryHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "query" => self.handle_query(ctx).await,
            "rollback" => self.handle_rollback(ctx).await,
            other => Ok(HandlerResult::error(
                STATUS_NOT_SUPPORTED,
                error_entity(
                    "unsupported_operation",
                    &format!("unknown operation: {}", other),
                ),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "history"
    }

    fn operations(&self) -> &[&str] {
        &["query", "rollback"]
    }

    /// ⛔ **The serve bound this handler's row-1 check needs, and it was the
    /// DEFAULT until revision 14** (S-15; go's `-10-12-a` §2.3 — *"each serves
    /// caller-directed paths, and its serve bound **was** the default"*, which
    /// is what took `history`, `query` and `compute` down at go).
    ///
    /// The frame is **`system/tree`**, not `system/history`: a tree read reached
    /// through this handler is authorized as the operation's owner (§6.3,
    /// `0.8.2.23`), which is what `authorize_tree_path` passes.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree"],
            &["get", "put"],
        ))
    }
}

impl HistoryHandler {
    /// §6.8's row for ONE access, decided here: a tree path this handler
    /// touches **for its caller**.
    ///
    /// Both of this handler's operations are caller-serving — `query` returns
    /// the path's transitions to the caller and `rollback` writes the path on
    /// their instruction — so the row is row 1 whenever a principal armed the
    /// access, and row 2 (the handler's own grant, and only that) when none
    /// did. The frame is the literal `system/tree` at both: the authority
    /// being spent is a tree read or write, and reaching it through the
    /// history surface is the caller's route, not a second grant they must
    /// hold (§6.3's frame rule; `EXTENSION-HISTORY` §4.2 is one of its three
    /// worked examples).
    ///
    /// ⚠ **Not a shared path-check helper in the sense go's gate caught** —
    /// it is a two-operation handler whose two operations are the same row,
    /// so the classification is a fact about this handler rather than a rule
    /// applied by a helper. A third operation that touched a path on the
    /// handler's own behalf would call `check_own_behalf_path` directly.
    fn authorize_caller_tree_access(
        &self,
        ctx: &HandlerContext,
        mapped_permission: &str,
        path: &str,
    ) -> Result<(), entity_handler::Row1Refusal> {
        if ctx.peer_root {
            return Ok(());
        }
        if ctx.principal_capability.is_some() {
            ctx.check_caller_path(mapped_permission, path, "system/tree", &self.local_peer_id)
        } else {
            ctx.check_own_behalf_path(mapped_permission, path, "system/tree", &self.local_peer_id)
        }
    }

    async fn handle_query(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = decode_params(ctx)?;

        let raw_path = params.path;
        let path = self.canonicalize_path(&raw_path);

        // ⛔ **§6.8 ROW 1: the caller named this path and its CONTENT reaches
        // them, so the access exercises the caller's authority — the
        // principal's capability AND this handler's serve bound, both MUST
        // pass** (`0.8.3.1`, ceiling `0.8.3.2`; `EXTENSION-HISTORY` §4.2 is
        // one of §6.3's three worked examples for the frame).
        //
        // Three things changed here and each was its own defect:
        //
        // 1. **It was `if let Some(cap)`** — a check wrapped in *"if we have
        //    something to check with"*, which is the shape `0.8.3.17` closes:
        //    an absent authority has no grants and DENIES. The row below is
        //    now total.
        // 2. **It called `check_permission`, the four-dimension DISPATCH
        //    check.** §6.3's handler-level check consults three — `handlers`,
        //    `operations`, `resources` — and the `peers` dimension belongs to
        //    the dispatch boundary, which has already run. Re-asking it here
        //    is not a stricter check, it is a different question.
        // 3. **It omitted the ceiling.** A single call on the caller's
        //    capability alone *"is not row 1"* in §6.3's words.
        //
        // No principal → the access serves nobody, which is row 2: the
        // executing handler's own grant, and only that. Frame is the literal
        // `system/tree` because what is authorized is a TREE read reached
        // through the history surface (§6.3's frame rule, 0.8.2.23).
        if let Err(refusal) = self.authorize_caller_tree_access(ctx, "get", &path) {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity("access_denied", refusal.message()),
            ));
        }

        let head_pointer_path = format!("/{}/system/history/head{}", self.local_peer_id, path);
        let head_hash = match self.location_index.lookup(&head_pointer_path).await {
            Ok(h) => h,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/history:query: the history head",
                ))
            }
        };

        let Some(head_hash) = head_hash else {
            // No history for this path
            let result = build_query_result(&path, None, vec![], false);
            let envelope = build_envelope_result(result, HashMap::new());
            return Ok(HandlerResult::ok(envelope));
        };

        let limit = params.limit.unwrap_or(50) as usize;
        let mut transitions = Vec::new();
        let mut current_hash = Some(head_hash);
        let mut has_more = false;

        while let Some(hash) = current_hash {
            // ⛔ A transition this peer holds and cannot READ is `500`, never
            // the end of the chain: ending there answered a shorter history
            // than the one held (K-41).
            let entity = match self.content_store.load(&hash).await {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/history:query: a transition",
                    ))
                }
            };

            let transition_data = match decode_transition(&entity) {
                Some(t) => t,
                None => break,
            };

            // Check "since" filter — stop when we hit this hash
            if let Some(ref since) = params.since {
                if hash == *since {
                    break;
                }
            }

            // Check "before" filter — skip transitions at or after this timestamp
            if let Some(before) = params.before {
                if transition_data.timestamp >= before {
                    current_hash = transition_data.previous;
                    continue;
                }
            }

            // Check event type filter
            if let Some(ref event_filter) = params.events {
                if !event_filter.iter().any(|e| e == &transition_data.event) {
                    current_hash = transition_data.previous;
                    continue;
                }
            }

            if transitions.len() >= limit {
                has_more = true;
                break;
            }

            transitions.push((hash, entity));
            current_hash = transition_data.previous;
        }

        if current_hash.is_some() && !has_more {
            has_more = true;
        }

        // Build included map and inline transition data for the result
        let mut included = HashMap::new();
        let mut transition_values = Vec::new();
        for (hash, entity) in transitions {
            // Decode entity data to inline CBOR map for the transitions array (spec §2.4)
            if let Ok(val) = ciborium::from_reader::<entity_ecf::Value, _>(entity.data.as_slice()) {
                transition_values.push(val);
            }
            included.insert(hash, entity);
        }

        let result = build_query_result(&path, Some(head_hash), transition_values, has_more);
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }

    async fn handle_rollback(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = decode_rollback_params(ctx)?;

        let raw_path = params.path;
        let path = self.canonicalize_path(&raw_path);
        let target_hash = params.target_hash;

        // §6.8 row 1, same reasoning as `handle_query` — see
        // `authorize_caller_tree_access`. `rollback` WRITES the target path on
        // the caller's behalf, so the mapped permission is `put`; §6.7 is
        // act-neutral and the rule is the same for both verbs.
        if let Err(refusal) = self.authorize_caller_tree_access(ctx, "put", &path) {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity("access_denied", refusal.message()),
            ));
        }

        // Validate target_hash is in the path's history
        let in_history = match self.is_in_history(&path, &target_hash).await {
            Ok(found) => found,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/history:rollback: the history chain",
                ))
            }
        };
        if !in_history {
            return Ok(HandlerResult::error(
                STATUS_NOT_FOUND,
                error_entity(
                    "not_in_history",
                    "target hash not found in history for this path",
                ),
            ));
        }

        // Verify entity exists in content store
        if !self.content_store.has(&target_hash) {
            return Ok(HandlerResult::error(
                STATUS_NOT_FOUND,
                error_entity("entity_not_found", "target entity not in content store"),
            ));
        }

        // Restore by rebinding the path to the old entity's hash.
        // This goes through normal set, which will itself be recorded in history.
        if let Some(refused) = self.rebind(&path, target_hash).await {
            return Ok(refused);
        }

        let result_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (
                entity_ecf::text("restored"),
                entity_ecf::Value::Bytes(target_hash.to_bytes().to_vec()),
            ),
        ]));
        let result = Entity::new(entity_types::TYPE_HISTORY_ROLLBACK_RESULT, result_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult::ok(result))
    }

    fn canonicalize_path(&self, path: &str) -> String {
        canonicalize_pattern(path, &self.local_peer_id)
    }

    /// Check if a target_hash appears in the history chain for a path.
    ///
    /// ⛔ **`Err` when a link cannot be READ**: stopping there answered
    /// `not_in_history` for a target further down a chain this peer holds.
    async fn is_in_history(
        &self,
        path: &str,
        target_hash: &Hash,
    ) -> Result<bool, entity_store::StoreError> {
        let head_pointer_path = format!("/{}/system/history/head{}", self.local_peer_id, path);
        let mut current = self.location_index.lookup(&head_pointer_path).await?;

        while let Some(hash) = current {
            let Some(entity) = self.content_store.load(&hash).await? else {
                break;
            };
            let transition = match decode_transition(&entity) {
                Some(t) => t,
                None => break,
            };

            if transition.hash.as_ref() == Some(target_hash)
                || transition.previous_hash.as_ref() == Some(target_hash)
            {
                return Ok(true);
            }

            current = transition.previous;
        }
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Params decoding
// ---------------------------------------------------------------------------

struct QueryParams {
    path: String,
    limit: Option<u64>,
    since: Option<Hash>,
    before: Option<u64>,
    events: Option<Vec<String>>,
}

struct RollbackParams {
    path: String,
    target_hash: Hash,
}

fn decode_params(ctx: &HandlerContext) -> Result<QueryParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(ctx.params.data.as_slice())
        .map_err(|e| HandlerError::InvalidParams(format!("invalid CBOR: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params must be a map".into()))?;

    let path = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("path"))
        .and_then(|(_, v)| v.as_text())
        .ok_or_else(|| HandlerError::InvalidParams("path is required".into()))?
        .to_string();

    let limit = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("limit"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok());

    let since = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("since"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok());

    let before = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("before"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok());

    let events = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("events"))
        .and_then(|(_, v)| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_text().map(|s| s.to_string()))
                .collect()
        });

    Ok(QueryParams {
        path,
        limit,
        since,
        before,
        events,
    })
}

fn decode_rollback_params(ctx: &HandlerContext) -> Result<RollbackParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(ctx.params.data.as_slice())
        .map_err(|e| HandlerError::InvalidParams(format!("invalid CBOR: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params must be a map".into()))?;

    let path = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("path"))
        .and_then(|(_, v)| v.as_text())
        .ok_or_else(|| HandlerError::InvalidParams("path is required".into()))?
        .to_string();

    let target_hash = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("target_hash"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok())
        .ok_or_else(|| HandlerError::InvalidParams("target_hash is required".into()))?;

    Ok(RollbackParams { path, target_hash })
}

// ---------------------------------------------------------------------------
// Transition decoding
// ---------------------------------------------------------------------------

struct TransitionData {
    event: String,
    hash: Option<Hash>,
    previous_hash: Option<Hash>,
    timestamp: u64,
    previous: Option<Hash>,
}

fn decode_transition(entity: &Entity) -> Option<TransitionData> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;

    let event = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("event"))
        .and_then(|(_, v)| v.as_text())
        .unwrap_or("")
        .to_string();

    let hash = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("hash"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok());

    let previous_hash = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("previous_hash"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok());

    let timestamp = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("timestamp"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok())
        .unwrap_or(0);

    let previous = map
        .iter()
        .find(|(k, _)| k.as_text() == Some("previous"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok());

    Some(TransitionData {
        event,
        hash,
        previous_hash,
        timestamp,
        previous,
    })
}

// ---------------------------------------------------------------------------
// Response builders
// ---------------------------------------------------------------------------

fn build_query_result(
    path: &str,
    head: Option<Hash>,
    transition_values: Vec<entity_ecf::Value>,
    has_more: bool,
) -> Entity {
    let mut fields = vec![(entity_ecf::text("path"), entity_ecf::text(path))];

    if let Some(h) = head {
        fields.push((
            entity_ecf::text("head"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }

    fields.push((
        entity_ecf::text("transitions"),
        entity_ecf::Value::Array(transition_values),
    ));
    fields.push((entity_ecf::text("has_more"), entity_ecf::bool_val(has_more)));

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_HISTORY_QUERY_RESULT, data)
        .expect("query result entity creation should not fail")
}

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

fn build_envelope_result(root: Entity, included: HashMap<Hash, Entity>) -> Entity {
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
    if !included_entries.is_empty() {
        envelope_fields.push((
            entity_ecf::text("included"),
            entity_ecf::Value::Map(included_entries),
        ));
    }

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(envelope_fields));
    Entity::new(entity_types::TYPE_ENVELOPE, data)
        .expect("envelope entity creation should not fail")
}

fn error_entity(code: &str, message: &str) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    Entity::new(entity_types::TYPE_ERROR, data).expect("error entity creation should not fail")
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
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    /// ⚠ **MUST decode as a peer-id.** This was
    /// `"TestPeerABCDEFGH123456789ABCDEFGHJKLMNPQRSTUVW"` — Base58-shaped and
    /// not a peer id — which is the same fixture class that cost a whole
    /// suite the day `0.8.2.29` landed. §6.8 row 1 resolves the principal's
    /// granter to a peer id (PR-8) and fails closed when it cannot, so the
    /// authorization rows below need a real one.
    fn local_peer_entity() -> Entity {
        entity_crypto::peer_entity_from_components(&[0x11u8; 32]).expect("peer entity")
    }

    fn test_peer_id() -> String {
        entity_types::PeerData::from_entity(&local_peer_entity())
            .expect("peer data")
            .canonical_peer_id()
            .expect("canonical peer id")
    }

    fn make_handler() -> HistoryHandler {
        let store = Arc::new(MemoryContentStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        HistoryHandler::new(store, li, test_peer_id())
    }

    fn make_ctx(handler: &HistoryHandler, operation: &str, params: Entity) -> HandlerContext {
        let execute_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("request_id"),
            entity_ecf::text("test-req"),
        )]));
        let execute = Entity::new(entity_types::TYPE_EXECUTE, execute_data).unwrap();
        HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // §6.8 row 3: a bare fixture is the PEER invoking the handler
            // directly with no caller and no capability, which takes no
            // Level-2 check. These rows are about transition recording and
            // rollback mechanics, not authorization; the authorization rows
            // arm a principal.
            principal_capability: None,
            serve_bound: None,
            peer_root: true,
            execute,
            params,
            pattern: handler.qualified_pattern.clone(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: "test-req".to_string(),
            operation: operation.to_string(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
        }
    }

    /// Extract the root entity's data bytes from an envelope result entity.
    /// Data is embedded as a raw CBOR value (not a byte string), so we
    /// re-encode it to get bytes for further decoding.
    fn unwrap_envelope_root_data(envelope: &Entity) -> Vec<u8> {
        assert_eq!(envelope.entity_type, entity_types::TYPE_ENVELOPE);
        let val: ciborium::Value = ciborium::from_reader(envelope.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let root = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("root"))
            .unwrap()
            .1
            .as_map()
            .unwrap();
        let data_value = &root
            .iter()
            .find(|(k, _)| k.as_text() == Some("data"))
            .unwrap()
            .1;
        let mut buf = Vec::new();
        ciborium::into_writer(data_value, &mut buf).unwrap();
        buf
    }

    /// Count the included entities inside an envelope result entity.
    fn envelope_included_count(envelope: &Entity) -> usize {
        let val: ciborium::Value = ciborium::from_reader(envelope.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        match map.iter().find(|(k, _)| k.as_text() == Some("included")) {
            Some((_, v)) => v.as_map().unwrap().len(),
            None => 0,
        }
    }

    fn store_transition(
        handler: &HistoryHandler,
        path: &str,
        event: &str,
        entity_hash: Option<Hash>,
        previous: Option<Hash>,
    ) -> Hash {
        let mut fields = vec![
            (entity_ecf::text("path"), entity_ecf::text(path)),
            (entity_ecf::text("event"), entity_ecf::text(event)),
            (
                entity_ecf::text("author"),
                entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("capability"),
                entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
            ),
            (entity_ecf::text("handler"), entity_ecf::text("")),
            (entity_ecf::text("operation"), entity_ecf::text("put")),
            (entity_ecf::text("timestamp"), entity_ecf::integer(1000)),
        ];
        if let Some(h) = entity_hash {
            fields.push((
                entity_ecf::text("hash"),
                entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
            ));
        }
        if let Some(prev) = previous {
            fields.push((
                entity_ecf::text("previous"),
                entity_ecf::Value::Bytes(prev.to_bytes().to_vec()),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let entity = Entity::new(entity_types::TYPE_HISTORY_TRANSITION, data).unwrap();
        handler.content_store.put(entity).unwrap()
    }

    /// ⛔ **§6.8 ROW 1 at this handler's two access sites `[MUST]`**
    /// (`0.8.3.1`, ceiling `0.8.3.2`; `EXTENSION-HISTORY` §4.2 is one of
    /// §6.3's three worked examples for the frame).
    ///
    /// `query` returns a path's transitions to the caller and `rollback`
    /// writes the path on their instruction, so both exercise the CALLER's
    /// authority over a **tree** path reached through the history surface.
    /// Three things this file could not see before:
    ///
    /// 1. **The check was `if let Some(cap)`** — absent authority skipped the
    ///    check instead of denying (`0.8.3.17`). Row (a) is that: a dispatch
    ///    that is not peer-root and carries no principal is refused.
    /// 2. **It called `check_permission`**, the four-dimension dispatch check,
    ///    where §6.3's handler-level check consults three.
    /// 3. **It omitted the ceiling.** Row (c) is the ceiling half, and it is
    ///    the one no other row in this file can reach: under the own-grant
    ///    default the bound admits everything and the principal decides alone.
    #[tokio::test]
    async fn history_authorizes_the_tree_path_against_the_caller_and_the_serve_bound() {
        let handler = make_handler();
        let peer = test_peer_id();
        let query_params = |path: &str| {
            let d = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("path"),
                entity_ecf::text(path),
            )]));
            Entity::new(entity_types::TYPE_HISTORY_QUERY_PARAMS, d).unwrap()
        };
        let granter = local_peer_entity();
        let granter_hash = granter.content_hash;
        let own = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: entity_capability::Granter::Single(granter_hash),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
        };
        let cap = |resources: Vec<String>| entity_capability::CapabilityToken {
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(resources),
                operations: entity_capability::IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            ..own.clone()
        };
        // A wire caller: principal + ceiling armed together, the way the
        // dispatcher arms them.
        let wire = |path: &str, principal, bound| {
            let mut ctx = make_ctx(&handler, "query", query_params(path));
            ctx.peer_root = false;
            ctx.is_external = true;
            ctx.included.insert(granter_hash, granter.clone());
            ctx.handler_grant = Some(own.clone());
            ctx.principal_capability = principal;
            ctx.serve_bound = Some(bound);
            ctx
        };
        let wide_bound = entity_capability::ServeBound::for_handler(None, &own);
        let app_only = entity_capability::ServeBound::for_handler(
            Some(cap(vec![format!("/{}/app/*", peer)]).grants),
            &own,
        );

        // (a) NO PRINCIPAL is §6.8 **row 2**, not a skipped check: the access
        // serves nobody, so the authority is *the executing handler's own
        // grant, and only that*. Measured with a NARROW own grant, because
        // the bootstrap default is `/*/*` and under it row 2 and the old
        // `if let Some(cap)` fail-open are indistinguishable — which is
        // exactly the pair of readings a wide default hides.
        let narrow_own = entity_capability::CapabilityToken {
            grants: cap(vec![format!("/{}/app/*", peer)]).grants,
            ..own.clone()
        };
        let mut a = wire("other/doc", None, wide_bound.clone());
        a.handler_grant = Some(narrow_own.clone());
        assert_eq!(
            handler.handle(&a).await.unwrap().status,
            STATUS_FORBIDDEN,
            "row 2 binds: the handler's own grant does not cover \
             /{peer}/other/doc. Under the old `if let Some(cap)` this was \
             unchecked — an absent authority is not an absent question \
             (§6.3; 0.8.3.17)"
        );
        let mut a_ok = wire("app/doc", None, wide_bound.clone());
        a_ok.handler_grant = Some(narrow_own);
        assert_eq!(
            handler.handle(&a_ok).await.unwrap().status,
            200,
            "CONTROL: inside its own grant the same own-behalf access is served"
        );
        let mut a_none = wire("app/doc", None, wide_bound.clone());
        a_none.handler_grant = None;
        assert_eq!(
            handler.handle(&a_none).await.unwrap().status,
            STATUS_FORBIDDEN,
            "and row 2 with NO own grant denies — 0.8.3.13 refuses the \
             dispatch before this is reachable in production, so this is the \
             fail-closed floor under it"
        );

        // (b) the principal half: covered path serves, uncovered refuses.
        let covered = wire(
            "app/doc",
            Some(cap(vec![format!("/{}/app/*", peer)])),
            wide_bound.clone(),
        );
        assert_eq!(
            handler.handle(&covered).await.unwrap().status,
            200,
            "CONTROL: a caller whose capability covers the tree path is served \
             — without this every row here is satisfied by a handler that \
             refuses everything"
        );
        let uncovered = wire(
            "other/doc",
            Some(cap(vec![format!("/{}/app/*", peer)])),
            wide_bound,
        );
        assert_eq!(
            handler.handle(&uncovered).await.unwrap().status,
            STATUS_FORBIDDEN,
            "the principal half: the caller's capability does not cover \
             /{peer}/other/doc"
        );

        // (c) the CEILING half — the row no other test in this file can see.
        let over_bound = wire(
            "other/doc",
            Some(cap(vec!["/*/*".to_string()])),
            app_only.clone(),
        );
        assert_eq!(
            handler.handle(&over_bound).await.unwrap().status,
            STATUS_FORBIDDEN,
            "the caller covers the path and the SERVE BOUND does not — *Both \
             MUST pass*. A peer that checks only the caller's capability \
             answers 200 here"
        );
        let in_bound = wire("app/doc", Some(cap(vec!["/*/*".to_string()])), app_only);
        assert_eq!(
            handler.handle(&in_bound).await.unwrap().status,
            200,
            "CONTROL: inside the declared bound the same caller is served, so \
             the row above is not a ceiling that refuses everything"
        );
    }

    #[tokio::test]
    async fn test_query_empty_history() {
        let handler = make_handler();
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("path"),
            entity_ecf::text("docs/readme"),
        )]));
        let params = Entity::new(entity_types::TYPE_HISTORY_QUERY_PARAMS, params_data).unwrap();
        let ctx = make_ctx(&handler, "query", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);

        let root_data = unwrap_envelope_root_data(&result.result);
        let val: ciborium::Value = ciborium::from_reader(root_data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let transitions = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("transitions"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert!(transitions.is_empty());
    }

    #[tokio::test]
    async fn test_query_with_chain() {
        let handler = make_handler();
        let pid = test_peer_id();
        let path = format!("/{}/docs/readme", pid);

        let entity_hash = Hash::compute("test", b"content");

        // Build a chain: t1 -> t2 -> t3 (t3 is head)
        let t1 = store_transition(&handler, &path, "created", Some(entity_hash), None);
        let t2 = store_transition(&handler, &path, "updated", Some(entity_hash), Some(t1));
        let t3 = store_transition(&handler, &path, "updated", Some(entity_hash), Some(t2));

        // Set head pointer
        let head_path = format!("/{}/system/history/head{}", pid, path);
        handler.location_index.set(&head_path, t3);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("path"),
            entity_ecf::text(&path),
        )]));
        let params = Entity::new(entity_types::TYPE_HISTORY_QUERY_PARAMS, params_data).unwrap();
        let ctx = make_ctx(&handler, "query", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);

        let root_data = unwrap_envelope_root_data(&result.result);
        let val: ciborium::Value = ciborium::from_reader(root_data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let transitions = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("transitions"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(transitions.len(), 3);

        // Transitions must be inline CBOR maps, not byte strings (spec §2.4, issue #15)
        for t in transitions {
            assert!(
                t.as_map().is_some(),
                "transition must be an inline map, not {:?}",
                t
            );
        }

        // Envelope included map should contain the 3 transition entities
        assert_eq!(envelope_included_count(&result.result), 3);
    }

    #[tokio::test]
    async fn test_query_limit() {
        let handler = make_handler();
        let pid = test_peer_id();
        let path = format!("/{}/docs/readme", pid);

        let entity_hash = Hash::compute("test", b"content");
        let t1 = store_transition(&handler, &path, "created", Some(entity_hash), None);
        let t2 = store_transition(&handler, &path, "updated", Some(entity_hash), Some(t1));
        let t3 = store_transition(&handler, &path, "updated", Some(entity_hash), Some(t2));

        let head_path = format!("/{}/system/history/head{}", pid, path);
        handler.location_index.set(&head_path, t3);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (entity_ecf::text("limit"), entity_ecf::integer(2)),
        ]));
        let params = Entity::new(entity_types::TYPE_HISTORY_QUERY_PARAMS, params_data).unwrap();
        let ctx = make_ctx(&handler, "query", params);
        let result = handler.handle(&ctx).await.unwrap();

        let root_data = unwrap_envelope_root_data(&result.result);
        let val: ciborium::Value = ciborium::from_reader(root_data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let transitions = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("transitions"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(transitions.len(), 2);

        let has_more = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(has_more);
    }

    #[tokio::test]
    async fn test_rollback_restores_binding() {
        let handler = make_handler();
        let pid = test_peer_id();
        let path = format!("/{}/docs/readme", pid);

        // Store an entity at the path
        let original_data = entity_ecf::to_ecf(&entity_ecf::text("original"));
        let original = Entity::new("test/doc", original_data).unwrap();
        let original_hash = handler.content_store.put(original).unwrap();
        handler.location_index.set(&path, original_hash);

        // Store a different entity
        let new_data = entity_ecf::to_ecf(&entity_ecf::text("modified"));
        let new_entity = Entity::new("test/doc", new_data).unwrap();
        let new_hash = handler.content_store.put(new_entity).unwrap();
        handler.location_index.set(&path, new_hash);

        // Build history chain: created(original) -> updated(new)
        let t1 = store_transition(&handler, &path, "created", Some(original_hash), None);
        let t2 = store_transition(&handler, &path, "updated", Some(new_hash), Some(t1));
        let head_path = format!("/{}/system/history/head{}", pid, path);
        handler.location_index.set(&head_path, t2);

        // Rollback to original
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (
                entity_ecf::text("target_hash"),
                entity_ecf::Value::Bytes(original_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new(entity_types::TYPE_HISTORY_ROLLBACK_PARAMS, params_data).unwrap();
        let ctx = make_ctx(&handler, "rollback", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200);

        // Verify path is now bound to original
        assert_eq!(handler.location_index.get(&path), Some(original_hash));
    }

    #[tokio::test]
    async fn test_rollback_rejects_unknown_hash() {
        let handler = make_handler();
        let pid = test_peer_id();
        let path = format!("/{}/docs/readme", pid);

        // No history for this path
        let unknown_hash = Hash::compute("test", b"unknown");

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (
                entity_ecf::text("target_hash"),
                entity_ecf::Value::Bytes(unknown_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new(entity_types::TYPE_HISTORY_ROLLBACK_PARAMS, params_data).unwrap();
        let ctx = make_ctx(&handler, "rollback", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    /// ⛔ **A transition this peer holds and cannot read is not the end of the
    /// chain** (PLAN-2026-11-18-a step 3, K-41). Read with `get`, the walk
    /// stopped at it: `rollback` to a target below it answered `404
    /// not_in_history`, and `query` answered a shorter history as `200`. Now
    /// both are `(500, storage_error)`, and the rollback rebinds nothing.
    #[tokio::test]
    async fn an_unreadable_transition_is_a_storage_error_not_the_end_of_history() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = HistoryHandler::new(store.clone(), li, test_peer_id());
        let pid = test_peer_id();
        let path = format!("/{}/docs/readme", pid);
        let original = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("a"))).unwrap();
        let original_hash = handler.content_store.put(original).unwrap();
        let newer = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("b"))).unwrap();
        let new_hash = handler.content_store.put(newer).unwrap();
        handler.location_index.set(&path, new_hash);
        let t1 = store_transition(&handler, &path, "created", Some(original_hash), None);
        let t2 = store_transition(&handler, &path, "updated", Some(new_hash), Some(t1));
        let t3 = store_transition(&handler, &path, "updated", Some(new_hash), Some(t2));
        handler
            .location_index
            .set(&format!("/{}/system/history/head{}", pid, path), t3);
        store.make_unreadable(t2);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (
                entity_ecf::text("target_hash"),
                entity_ecf::Value::Bytes(original_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new(entity_types::TYPE_HISTORY_ROLLBACK_PARAMS, params_data).unwrap();
        let res = handler
            .handle(&make_ctx(&handler, "rollback", params))
            .await
            .unwrap();
        let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
        assert_eq!(
            (res.status, code.as_deref()),
            (500, Some("storage_error")),
            "an unreadable transition ended the walk: the target read as not in history"
        );
        assert_eq!(
            handler.location_index.get(&path),
            Some(new_hash),
            "nothing is rebound on a failed read"
        );

        let query_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("path"),
            entity_ecf::text(&path),
        )]));
        let query = Entity::new(entity_types::TYPE_HISTORY_QUERY_PARAMS, query_data).unwrap();
        let res = handler
            .handle(&make_ctx(&handler, "query", query))
            .await
            .unwrap();
        let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
        assert_eq!(
            (res.status, code.as_deref()),
            (500, Some("storage_error")),
            "an unreadable transition ended the walk: a shorter history was served"
        );
    }

    /// ⛔ **A rollback whose rebind the pipeline refuses answers that
    /// refusal's pair, never `restored`** (step 4). Before: the synchronous
    /// `set` on the peer's pipeline was refused in silence and the rollback
    /// answered `200` with the path still bound to the newer entity. A path
    /// whose first segment is not a peer id (§5.4) is refused by every
    /// pipeline write, so the history is seeded under the pipeline, in the
    /// index it wraps.
    #[tokio::test]
    async fn a_rollback_whose_rebind_is_refused_answers_the_refusal() {
        let pid = test_peer_id();
        let store = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let handler =
            HistoryHandler::new(store, pipeline.clone(), pid.clone()).with_pipeline(pipeline);
        let path = "/peerx/docs/readme".to_string();
        let original = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("a"))).unwrap();
        let original_hash = handler.content_store.put(original).unwrap();
        let newer = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("b"))).unwrap();
        let newer_hash = handler.content_store.put(newer).unwrap();
        inner.set(&path, newer_hash);
        let t1 = store_transition(&handler, &path, "created", Some(original_hash), None);
        let t2 = store_transition(&handler, &path, "updated", Some(newer_hash), Some(t1));
        inner.set(&format!("/{pid}/system/history/head{path}"), t2);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text(&path)),
            (
                entity_ecf::text("target_hash"),
                entity_ecf::Value::Bytes(original_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new(entity_types::TYPE_HISTORY_ROLLBACK_PARAMS, params_data).unwrap();
        let ctx = make_ctx(&handler, "rollback", params);
        let r = handler.handle(&ctx).await.unwrap();
        let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
        assert_eq!(
            (r.status, code.as_deref()),
            (400, Some("invalid_path")),
            "a refused rebind was answered as restored"
        );
        assert_eq!(inner.get(&path), Some(newer_hash), "nothing was restored");
    }
}

//! Local-name backend (§6) — the v1 concrete registry backend.
//!
//! Handler `system/registry/local-name` serving `:bind` / `:unbind` / `:list` /
//! `:update-transports`. Two-layer storage: the immutable binding **body** at
//! `system/registry/binding/{hash}` (§3 universal) + a mutable **tree pointer**
//! at `system/registry/binding/local-name/{name}` (the live name→hash index, §6.3).
//! No `system/signature` — the user is the trust source (§6.3 carve-out).
//!
//! The meta-resolver (`resolver.rs`) calls [`resolve_one`] directly for
//! `local-name` chain entries; the local-name handler itself does not expose a wire
//! `:resolve` op (that's the substrate `system/registry:resolve` surface).

use std::sync::Arc;

use async_trait::async_trait;
use entity_ecf::{text, Value};
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_CONFLICT,
    STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, StoreError, WritePipeline};

use crate::data::{
    decode_map, get_field, normalize_name, validate_name_safety, BindingData, LocalNameConfigData,
    ResolutionResult, KIND_LOCAL_NAME, STATUS_RESOLVED, TRUST_LOCAL_NAME,
};
use crate::log::now_ms;
use crate::result::{error, hash_result, status_result};
use crate::{
    binding_body_path, local_name_config_path, local_name_pointer_path, local_name_pointer_prefix,
};

/// Load the peer's local-name-config, falling back to defaults when absent.
///
/// ⛔ **`Err` when the stored config could not be read** — never the
/// defaults: a different `case_normalization` is a different key, so a name
/// would bind or resolve somewhere the operator's config does not put it.
pub async fn load_local_name_config(
    content_store: &Arc<dyn ContentStore>,
    location_index: &Arc<dyn LocationIndex>,
    peer_id: &str,
) -> Result<LocalNameConfigData, StoreError> {
    let Some(h) = location_index
        .lookup(&local_name_config_path(peer_id))
        .await?
    else {
        return Ok(LocalNameConfigData::default());
    };
    Ok(content_store
        .load(&h)
        .await?
        .and_then(|e| LocalNameConfigData::from_entity(&e).ok())
        .unwrap_or_default())
}

/// Backend resolve (§6.5) — invoked by the meta-resolver for `local-name` chain
/// entries. Applies the same NFC + case normalization as `:bind` before lookup
/// (normalization symmetry, absorption §5.4). Empty transports still resolve.
///
/// ⛔ **`Err` when a read failed**, never `None`: the meta-resolver would
/// advance and a different backend answer for the name.
pub async fn resolve_one(
    content_store: &Arc<dyn ContentStore>,
    location_index: &Arc<dyn LocationIndex>,
    peer_id: &str,
    config: &LocalNameConfigData,
    name: &str,
) -> Result<Option<ResolutionResult>, StoreError> {
    let key = normalize_name(name, &config.case_normalization);
    let Some(pointer) = location_index
        .lookup(&local_name_pointer_path(peer_id, &key))
        .await?
    else {
        return Ok(None);
    };
    let Some(body) = content_store.load(&pointer).await? else {
        return Ok(None);
    };
    let Ok(binding) = BindingData::from_entity(&body) else {
        return Ok(None);
    };
    Ok(Some(ResolutionResult {
        status: STATUS_RESOLVED.into(),
        binding: Some(pointer),
        peer_id: Some(binding.target_peer_id),
        transports: binding.transports,
        attestations: Vec::new(),
        trust_anchor: Some(TRUST_LOCAL_NAME.into()),
        ttl: None,
        neg_ttl: None,
        backend_id: Some(peer_id.to_string()),
    }))
}

/// `system/registry/local-name` handler.
pub struct LocalNameHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// What this handler's writes go through ([`Self::with_pipeline`]); ⚠
    /// until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` (on a peer the dispatcher's synchronous write).
    pipeline: Arc<dyn WritePipeline>,
    peer_id: String,
    qualified_pattern: String,
}

/// `transports` on a `:bind` / `:update-transports` request is `[system/hash]`
/// (REGISTRY §3, ruled 2026-08-21 D8) — the same fail-closed shape
/// `BindingData` decodes, applied at the *request* boundary so a caller cannot
/// get an inline profile map into a binding body this handler mints.
fn decode_transport_refs(map: &[(Value, Value)]) -> Result<Vec<Hash>, String> {
    let Some(v) = get_field(map, "transports") else {
        return Ok(Vec::new());
    };
    if matches!(v, Value::Null) {
        return Ok(Vec::new());
    }
    let items = v
        .as_array()
        .ok_or_else(|| "transports must be an array of system/hash".to_string())?;
    items
        .iter()
        .map(|item| {
            let b = item.as_bytes().ok_or_else(|| {
                "transports entries are bare system/hash, not inline profile maps".to_string()
            })?;
            Hash::from_bytes(b).map_err(|e| e.to_string())
        })
        .collect()
}

impl LocalNameHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/registry/local-name", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            peer_id: local_peer_id,
            qualified_pattern,
        }
    }

    /// ⭐ **The peer's write pipeline** (the same object as the index): the
    /// handler's binds then wait, run each consumer's awaited form, and report
    /// a bind that did not commit (PLAN-2026-11-18-a step 4).
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    /// The local-name-config, or the refusal a failed read answers.
    async fn config(&self, op: &str) -> Result<LocalNameConfigData, HandlerResult> {
        load_local_name_config(&self.content_store, &self.location_index, &self.peer_id)
            .await
            .map_err(|e| refused(&e, op, "the local-name-config"))
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for LocalNameHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "bind" => Ok(self.handle_bind(ctx).await),
            "unbind" => Ok(self.handle_unbind(ctx).await),
            "list" => Ok(self.handle_list(ctx).await),
            "update-transports" => Ok(self.handle_update_transports(ctx).await),
            other => Ok(error(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown local-name op: {}", other),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "registry-local-name"
    }

    fn operations(&self) -> &[&str] {
        &["bind", "unbind", "list", "update-transports"]
    }
}

impl LocalNameHandler {
    // -------------------------------------------------------------------
    // §6.5 :bind
    // -------------------------------------------------------------------
    async fn handle_bind(&self, ctx: &HandlerContext) -> HandlerResult {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string()),
        };
        let name = match get_field(&map, "name").and_then(|v| v.as_text()) {
            Some(n) => n.to_string(),
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "name required"),
        };
        let target = match get_field(&map, "target_peer_id").and_then(|v| v.as_text()) {
            Some(t) if !t.is_empty() => t.to_string(),
            _ => {
                return error(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    "target_peer_id required",
                )
            }
        };
        // §6.3 name-path safety (rejects `/`, control chars, non-NFC, empty).
        if let Err(reason) = validate_name_safety(&name) {
            return error(STATUS_BAD_REQUEST, "bind_invalid_name", &reason);
        }
        let config = match self.config("bind").await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let key = normalize_name(&name, &config.case_normalization);

        let transports = match decode_transport_refs(&map) {
            Ok(t) => t,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e),
        };
        let notes = get_field(&map, "notes")
            .and_then(|v| v.as_text())
            .map(|s| s.to_string());

        let pointer_path = local_name_pointer_path(&self.peer_id, &key);
        let existing = match self.location_index.lookup(&pointer_path).await {
            Ok(existing) => existing,
            Err(e) => return refused(&e, "bind", "the name's pointer"),
        };
        if existing.is_some() && !config.allow_supersede {
            return error(
                STATUS_CONFLICT,
                "bind_already_exists",
                "name already bound and allow_supersede is false",
            );
        }
        let supersedes = if config.allow_supersede {
            existing
        } else {
            None
        };

        self.write_binding(
            &key,
            target,
            transports,
            notes,
            supersedes,
            config.default_pinned,
        )
        .await
    }

    // -------------------------------------------------------------------
    // §6.5 :unbind
    // -------------------------------------------------------------------
    async fn handle_unbind(&self, ctx: &HandlerContext) -> HandlerResult {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string()),
        };
        let name = match get_field(&map, "name").and_then(|v| v.as_text()) {
            Some(n) => n.to_string(),
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "name required"),
        };
        let config = match self.config("unbind").await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let key = normalize_name(&name, &config.case_normalization);
        let pointer_path = local_name_pointer_path(&self.peer_id, &key);
        // Remove the tree pointer; the binding body remains in the content tree
        // (supersedes-chain preserved per the ATTESTATION audit discipline).
        // ⛔ Through the awaited write: a removal that did not commit is the
        // store's answer, never `not_found` (step 4).
        let (removed, cascade) = self
            .pipeline
            .remove_async(&pointer_path, entity_store::EmitContext::default())
            .await;
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, "registry/local-name:unbind")
        {
            return refused;
        }
        match removed {
            Some(_) => status_result(vec![(text("unbound"), Value::Bool(true))]),
            None => error(STATUS_NOT_FOUND, "not_found", "no such local-name"),
        }
    }

    // -------------------------------------------------------------------
    // §6.5 :list — reads the tree-pointer prefix (the live index)
    // -------------------------------------------------------------------
    async fn handle_list(&self, _ctx: &HandlerContext) -> HandlerResult {
        let prefix = local_name_pointer_prefix(&self.peer_id);
        let mut entries: Vec<Value> = Vec::new();
        // ⛔ A binding this peer could not READ is `500`, never left out of the
        // list as though it were not bound.
        let listed = match entity_store::scan_all(self.location_index.as_ref(), &prefix).await {
            Ok(l) => l,
            Err(e) => return refused(&e, "list", "the local-name pointers"),
        };
        for entry in listed {
            let body = match self.content_store.load(&entry.hash).await {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(e) => return refused(&e, "list", "a bound local-name"),
            };
            let binding = match BindingData::from_entity(&body) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let (notes, pinned) = binding_metadata(&binding);
            let mut m: Vec<(Value, Value)> = vec![
                (text("name"), text(&binding.name)),
                (text("hash"), Value::Bytes(entry.hash.to_bytes().to_vec())),
                (text("target_peer_id"), text(&binding.target_peer_id)),
                (text("pinned"), Value::Bool(pinned)),
            ];
            if let Some(n) = notes {
                m.push((text("notes"), text(n)));
            }
            entries.push(Value::Map(m));
        }
        status_result(vec![(text("entries"), Value::Array(entries))])
    }

    // -------------------------------------------------------------------
    // §6.5 :update-transports — successor binding, same target
    // -------------------------------------------------------------------
    async fn handle_update_transports(&self, ctx: &HandlerContext) -> HandlerResult {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string()),
        };
        let name = match get_field(&map, "name").and_then(|v| v.as_text()) {
            Some(n) => n.to_string(),
            None => return error(STATUS_BAD_REQUEST, "invalid_params", "name required"),
        };
        let transports = match decode_transport_refs(&map) {
            Ok(t) => t,
            Err(e) => return error(STATUS_BAD_REQUEST, "invalid_params", &e),
        };
        let config = match self.config("update-transports").await {
            Ok(c) => c,
            Err(r) => return r,
        };
        let key = normalize_name(&name, &config.case_normalization);
        let pointer_path = local_name_pointer_path(&self.peer_id, &key);
        let existing = match self.location_index.lookup(&pointer_path).await {
            Ok(Some(h)) => h,
            Ok(None) => return error(STATUS_NOT_FOUND, "not_found", "no such local-name"),
            Err(e) => return refused(&e, "update-transports", "the name's pointer"),
        };
        // ⛔ A head this peer could not READ is `500`, not `404 head binding
        // body missing`.
        let prev = match self.content_store.load(&existing).await {
            Ok(found) => match found.and_then(|e| BindingData::from_entity(&e).ok()) {
                Some(p) => p,
                None => return error(STATUS_NOT_FOUND, "not_found", "head binding body missing"),
            },
            Err(e) => return refused(&e, "update-transports", "the head binding"),
        };
        let (notes_ref, pinned) = binding_metadata(&prev);
        let notes = notes_ref.map(|s| s.to_string());
        let target = prev.target_peer_id;
        self.write_binding(&key, target, transports, notes, Some(existing), pinned)
            .await
    }

    // -------------------------------------------------------------------
    // Shared body+pointer write
    // -------------------------------------------------------------------
    async fn write_binding(
        &self,
        key: &str,
        target_peer_id: String,
        transports: Vec<Hash>,
        notes: Option<String>,
        supersedes: Option<Hash>,
        pinned: bool,
    ) -> HandlerResult {
        let mut meta: Vec<(Value, Value)> = vec![(text("pinned"), Value::Bool(pinned))];
        if let Some(n) = &notes {
            meta.push((text("notes"), text(n)));
        }
        let binding = BindingData {
            name: key.to_string(),
            kind: KIND_LOCAL_NAME.into(),
            target_peer_id,
            transports,
            issued_at: now_ms(),
            ttl: None,
            supersedes,
            issuer_attestation: None,
            metadata: Some(Value::Map(meta)),
        };
        let entity = match binding.to_entity() {
            Ok(e) => e,
            Err(e) => return error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string()),
        };
        let hash = entity.content_hash;
        // Write body first, then pointer (§6.3 / strategy R2 atomicity note: a
        // failed pointer-write leaves an orphan body, GC'd later; correctness
        // preserved — :list/:resolve only follow the pointer).
        if let Err(e) = self.content_store.put(entity) {
            return error(STATUS_BAD_REQUEST, "store_failed", &e.to_string());
        }
        // ⛔ Each bind through the awaited write, and one that did not commit
        // is the store's answer (step 4): the pointer only after the body, so
        // a pointer never names a body that did not bind.
        for (path, what) in [
            (binding_body_path(&self.peer_id, &hash), "the binding body"),
            (
                local_name_pointer_path(&self.peer_id, key),
                "the name pointer",
            ),
        ] {
            let cascade = self
                .pipeline
                .set_async(&path, hash, entity_store::EmitContext::default())
                .await;
            if let Some(refused) = entity_handler::write_refusal_result(
                &cascade,
                &format!("registry/local-name: {what}"),
            ) {
                return refused;
            }
        }
        hash_result("binding_hash", hash)
    }
}

/// A failed read's refusal (`500 storage_error` / `507`), naming the op.
fn refused(e: &StoreError, op: &str, what: &str) -> HandlerResult {
    entity_handler::store_refusal_result(e, &format!("registry/local-name:{op}: {what}"))
}

/// Extract `(notes, pinned)` from a local-name binding's `metadata` map.
fn binding_metadata(binding: &BindingData) -> (Option<&str>, bool) {
    let map = match &binding.metadata {
        Some(Value::Map(m)) => m,
        _ => return (None, true),
    };
    let notes = map.iter().find_map(|(k, v)| {
        if k.as_text() == Some("notes") {
            v.as_text()
        } else {
            None
        }
    });
    let pinned = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("pinned") {
                match v {
                    Value::Bool(b) => Some(*b),
                    _ => None,
                }
            } else {
                None
            }
        })
        .unwrap_or(true);
    (notes, pinned)
}

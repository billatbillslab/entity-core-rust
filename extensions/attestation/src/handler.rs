//! `system/attestation` handler — 4 operations
//! (EXTENSION-ATTESTATION v1.0 §6).
//!
//! Operations: `create`, `supersede`, `revoke`, `verify`. All ops follow
//! path-as-resource per V7 §3.2 (per spec §10.1 cross-extension MUST).
//!
//! Storage paths are consumer-supplied. The substrate primitive does NOT
//! mandate a canonical path (§7) — callers pass the storage path via
//! `resource_target`; the handler writes there.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, WritePipeline};

use crate::data::{
    decode_map, field_hash, field_hash_opt, field_u64_opt, get_field, AttestationData,
};
use crate::helpers::{is_attestation_live, verify_attestation_signature, AttestationCtx};
use crate::index::AttestationIndex;
use crate::{AttestationError, KIND_REVOCATION};

/// Public persistence helper for consumer extensions that wrap
/// `system/attestation:create`. Encodes the attestation, persists into
/// the content store, binds at `storage_path`, and inserts into the
/// attestation index. Returns the attestation's content hash.
///
/// Per spec §6 — identity / quorum / future consumers MAY call this
/// directly (instead of dispatching through the substrate handler) when
/// they have already constructed the kind-specific properties shape.
// step 5 deletes: the synchronous form, kept for callers outside this crate
// (`persist_attestation_async` is the awaited one every caller here uses).
#[allow(clippy::disallowed_methods)]
pub fn persist_attestation(
    content_store: &Arc<dyn ContentStore>,
    location_index: &Arc<dyn LocationIndex>,
    index: &AttestationIndex,
    storage_path: &str,
    att: AttestationData,
) -> Result<Hash, AttestationError> {
    let entity = att.to_entity()?;
    let hash = entity.content_hash;
    content_store
        .put(entity)
        .map_err(|e| AttestationError::Encode(e.to_string()))?;
    location_index.set(storage_path, hash);
    index.insert(hash, att);
    Ok(hash)
}

/// Why [`persist_attestation_async`] persisted nothing.
#[derive(Debug)]
pub enum PersistFailure {
    /// The attestation does not encode.
    Attestation(AttestationError),
    /// ⛔ **The store refused the entity or the bind did not commit** — the
    /// store's answer (`500 storage_error` / `507 storage_full`), never an
    /// attestation the caller is told was created.
    Store(entity_store::StoreError),
}

impl std::fmt::Display for PersistFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PersistFailure::Attestation(e) => write!(f, "{e}"),
            PersistFailure::Store(e) => write!(f, "{e}"),
        }
    }
}

/// [`persist_attestation`] through the awaited write (PLAN-2026-11-18-a step
/// 4): the bind runs each consumer's awaited form, and ⛔ **a bind that did not
/// commit is an `Err`** — the index learns the attestation only once it is
/// bound. A content-store refusal is the store's (`507` when full), where
/// [`persist_attestation`] reported it as an encoding failure.
pub async fn persist_attestation_async(
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    index: &AttestationIndex,
    storage_path: &str,
    att: AttestationData,
) -> Result<Hash, PersistFailure> {
    let entity = att.to_entity().map_err(PersistFailure::Attestation)?;
    let hash = entity.content_hash;
    content_store.put(entity).map_err(PersistFailure::Store)?;
    let cascade = pipeline
        .set_async(storage_path, hash, entity_store::EmitContext::default())
        .await;
    entity_handler::refused_as_store_error(&cascade, storage_path)
        .map_err(PersistFailure::Store)?;
    index.insert(hash, att);
    Ok(hash)
}

/// `system/attestation` handler.
pub struct AttestationHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// What this handler's writes go through ([`Self::with_pipeline`]);
    /// ⚠ until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` — on a peer the dispatcher, whose synchronous write
    /// runs the consumers as every write here did before step 4.
    pipeline: Arc<dyn WritePipeline>,
    index: Arc<AttestationIndex>,
    qualified_pattern: String,
    /// Needed by `resource_path` — `effective_targets` canonicalizes against
    /// the local peer (§5.2), so the subject rule cannot be applied without it.
    local_peer_id: String,
}

impl AttestationHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        index: Arc<AttestationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/attestation", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            index,
            qualified_pattern,
            local_peer_id,
        }
    }

    /// ⭐ **The peer's write pipeline** (the same object as the index): the
    /// handler's binds then wait, run each consumer's awaited form, and report
    /// a bind that did not commit (PLAN-2026-11-18-a step 4).
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    pub fn index(&self) -> Arc<AttestationIndex> {
        self.index.clone()
    }

    fn ctx<'a>(&'a self, included: &'a HashMap<Hash, Entity>) -> AttestationCtx<'a> {
        AttestationCtx {
            index: &self.index,
            content_store: &self.content_store,
            location_index: &self.location_index,
            included,
        }
    }

    /// The single concrete `EXECUTE.resource` target this handler acts on
    /// (§3.3 + §5.2's subject rule, 0.8.2.20).
    ///
    /// ⛔ **This was `targets.first()`.** That is the `F68`/`CP-12a` bypass:
    /// `check_resource_scope` SKIPS a target the caller's own `exclude` covers
    /// — correctly, a caller that excludes a target is not asking for it — so
    /// `targets:[P] exclude:[P]` reaches `ALLOW` with nothing checked, and a
    /// handler indexing `targets[0]` then acts on `P`. Counting is not the fix
    /// either: `targets:[P,Q] exclude:[P]` has an effective list of exactly
    /// one, so an arity check passes while `targets[0]` is still `P`.
    /// `require_single_resource_path` returns the ELEMENT, so the count and
    /// the index cannot come from different lists.
    // A §3.3/§6.3 refusal is a RESPONSE, not a transport error — see
    // `entity_handler::require_single_resource_path`.
    #[allow(clippy::result_large_err)]
    fn resource_path(&self, ctx: &HandlerContext, what: &str) -> Result<String, HandlerResult> {
        entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            what,
        )
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for AttestationHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "create" => self.handle_create(ctx).await,
            "supersede" => self.handle_supersede(ctx).await,
            "revoke" => self.handle_revoke(ctx).await,
            "verify" => self.handle_verify(ctx).await,
            other => Ok(error(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown attestation op: {}", other),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "attestation"
    }

    fn operations(&self) -> &[&str] {
        &["create", "supersede", "revoke", "verify"]
    }
}

impl AttestationHandler {
    // -------------------------------------------------------------------
    // §6.1 create
    // -------------------------------------------------------------------

    async fn handle_create(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let resource = match self.resource_path(
            ctx,
            "resource.targets[0] required (storage path for new attestation)",
        ) {
            Ok(r) => r,
            Err(e) => return Ok(e),
        };
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let attesting = match field_hash(&map, "attesting") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let attested = match field_hash(&map, "attested") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let properties = match get_field(&map, "properties") {
            None | Some(ciborium::Value::Null) => Vec::new(),
            Some(v) => match v.as_map() {
                Some(m) => m.clone(),
                None => {
                    return Ok(error(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        "properties must be CBOR map",
                    ))
                }
            },
        };
        let supersedes = match field_hash_opt(&map, "supersedes") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let not_before = match field_u64_opt(&map, "not_before") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let expires_at = match field_u64_opt(&map, "expires_at") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };

        let att = AttestationData {
            attesting,
            attested,
            properties,
            supersedes,
            not_before,
            expires_at,
        };
        // PR-7: kind-namespacing MUST. Reject unnamespaced kinds (other than
        // the universal `revocation` substrate kind) at substrate-binding
        // time. Within-extension internal kinds bypass `system/attestation:create`
        // and aren't validated here; only kinds entering the wire-bound
        // attestation surface are checked.
        if let Some(kind) = att.kind() {
            if let Err(e) = crate::validate_kind(kind) {
                return Ok(error(STATUS_BAD_REQUEST, "invalid_kind", &e.to_string()));
            }
        }
        let entity = match att.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string())),
        };
        self.persist(&resource, entity, &att, ctx).await
    }

    // -------------------------------------------------------------------
    // §6.2 supersede
    // -------------------------------------------------------------------

    async fn handle_supersede(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let resource = match self.resource_path(ctx, "resource.targets[0] required") {
            Ok(r) => r,
            Err(e) => return Ok(e),
        };
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let previous_hash = match field_hash(&map, "previous_hash") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let previous = match self.index.get(&previous_hash) {
            Some(p) => p,
            None => {
                return Ok(error(
                    STATUS_NOT_FOUND,
                    "previous_not_found",
                    "previous_hash not in attestation index",
                ))
            }
        };
        let properties = match get_field(&map, "properties") {
            None | Some(ciborium::Value::Null) => previous.properties.clone(),
            Some(v) => match v.as_map() {
                Some(m) => m.clone(),
                None => {
                    return Ok(error(
                        STATUS_BAD_REQUEST,
                        "invalid_params",
                        "properties must be CBOR map",
                    ))
                }
            },
        };
        let not_before = match field_u64_opt(&map, "not_before") {
            Ok(v) => v.or(previous.not_before),
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let expires_at = match field_u64_opt(&map, "expires_at") {
            Ok(v) => v.or(previous.expires_at),
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };

        let att = AttestationData {
            attesting: previous.attesting,
            attested: previous.attested,
            properties,
            supersedes: Some(previous_hash),
            not_before,
            expires_at,
        };
        let entity = match att.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string())),
        };
        self.persist(&resource, entity, &att, ctx).await
    }

    // -------------------------------------------------------------------
    // §6.3 revoke (convenience wrapper)
    // -------------------------------------------------------------------

    async fn handle_revoke(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let resource = match self.resource_path(ctx, "resource.targets[0] required") {
            Ok(r) => r,
            Err(e) => return Ok(e),
        };
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let target_hash = match field_hash(&map, "target_hash") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let attesting = match field_hash(&map, "attesting") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let mut properties: Vec<(ciborium::Value, ciborium::Value)> = Vec::new();
        properties.push((text("kind"), text(KIND_REVOCATION)));
        if let Some(reason) = get_field(&map, "reason").and_then(|v| v.as_text()) {
            properties.push((text("reason"), text(reason)));
        }
        let att = AttestationData {
            attesting,
            attested: target_hash,
            properties,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = match att.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string())),
        };
        self.persist(&resource, entity, &att, ctx).await
    }

    // -------------------------------------------------------------------
    // §6.4 verify (orchestration helper)
    // -------------------------------------------------------------------

    async fn handle_verify(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let attestation_hash = match field_hash(&map, "attestation_hash") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let as_of = match field_u64_opt(&map, "as_of") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        // ⛔ **The index, THEN this request's `included` `[MUST]`**
        // (EXTENSION-ATTESTATION §6.2: an attestation *"in-flight via
        // envelope"*; core S-7 rev 7 R-1 is what made it load-bearing).
        //
        // The index alone was the whole lookup, so `verify` answered
        // `attestation_not_indexed` for an attestation the caller **carried in
        // the same envelope** — the surface §6.2 names explicitly. It read as
        // fine because every path that mattered had already *persisted* the
        // attestation: §6.5's ingest put the envelope's entities in the store
        // and `persist` indexed what this handler minted.
        //
        // ⚠ **R-1 removed the first of those and go's K-34 row found it.** That
        // row drives *"a handler in the same request still finds a carried
        // signature at its pointer"* through `attestation:verify`, and the
        // refusal came back **on an operator-chosen chain too** — so the arm
        // could not be driven at all, and the reported failure was about the
        // attestation rather than about the signature the row is testing.
        // *"Its refusal is about the attestation, not the signature's
        // visibility"* is go's wording, and it is the more useful half: a check
        // that cannot reach its subject reports on something else.
        let att = match self.index.get(&attestation_hash) {
            Some(a) => a,
            None => match ctx
                .included
                .get(&attestation_hash)
                .filter(|e| e.entity_type == entity_types::TYPE_ATTESTATION)
                .and_then(|e| AttestationData::from_entity(e).ok())
            {
                Some(a) => a,
                None => {
                    return Ok(verify_result(false, Some("attestation_not_indexed")));
                }
            },
        };
        let actx = self.ctx(&ctx.included);
        if !verify_attestation_signature(&attestation_hash, &att, &actx) {
            return Ok(verify_result(false, Some("invalid_signature")));
        }
        if !is_attestation_live(&attestation_hash, &att, &actx, as_of) {
            return Ok(verify_result(false, Some("not_live")));
        }
        Ok(verify_result(true, None))
    }

    // -------------------------------------------------------------------
    // Persistence + index maintenance
    // -------------------------------------------------------------------

    async fn persist(
        &self,
        resource: &str,
        _entity: Entity,
        att: &AttestationData,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, HandlerError> {
        // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 items 6 and
        // 23): the entitled signatures are kept BEFORE the attestation binds,
        // the attestation held until then by `window`, which ends when this
        // function returns — after the binding, which then holds it. Binding
        // first made the statement reachable before it verified.
        let window = entity_store::Retentions::new();
        let att_hash = match att.to_entity() {
            Ok(e) => e.content_hash,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "store_failed", &e.to_string())),
        };
        // ⛔ An attesting identity this peer could not READ is not an absent
        // one: the create would be answered as kept with its entitled
        // signature silently dropped. `500`/`507`, nothing bound.
        if let Err(e) = self
            .keep_entitled_signatures(&att_hash, att, ctx, &window)
            .await
        {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "attestation: the attesting identity",
            ));
        }
        match persist_attestation_async(
            self.content_store.as_ref(),
            self.pipeline.as_ref(),
            &self.index,
            resource,
            att.clone(),
        )
        .await
        {
            Ok(hash) => Ok(create_result(hash)),
            Err(PersistFailure::Attestation(e)) => {
                Ok(error(STATUS_BAD_REQUEST, "store_failed", &e.to_string()))
            }
            // ⛔ A bind that did not commit, or a store that refused the
            // entity, is the store's answer — `500` / `507`, never `200` and
            // never `400` (step 4).
            Err(PersistFailure::Store(e)) => Ok(entity_handler::store_refusal_result(
                &e,
                "attestation: binding the attestation",
            )),
        }
    }

    /// ⛔ **`:create` (and `:supersede`, `:revoke`) keeps the signatures of
    /// the ENTITLED signers carried with it, and nothing else** (companion
    /// DRAFT 8 items 23 and §0; §6.1–§6.3). The entitled signer of an
    /// attestation is its `attesting` party, which the caller cannot add to,
    /// so one attestation keeps a bounded set: a second signature over it by
    /// a fresh key stays where it was carried. Each through `keep`, which
    /// verifies and stores the signer's identity; the attestation is not yet
    /// bound, so `window` holds it for the keep (`keep_ahead`). A signature
    /// that is not carried is not an error
    /// — *"The handler does NOT validate the signature"* stays: a create is
    /// not refused for lacking one.
    ///
    /// ⚠ A quorum `attesting` entitles its signer set, which this substrate
    /// cannot name; QUORUM's `:update` / `:publish` keep those
    /// (`QuorumHandler::keep_entitled_signatures`). ⚠ This line claimed it
    /// for weeks while QUORUM kept nothing — invisible until item 30 made an
    /// update count only when its signature is found.
    ///
    /// `Err`: the attesting identity is not carried and the store could not
    /// read it — never answered as *no identity*.
    async fn keep_entitled_signatures(
        &self,
        att_hash: &Hash,
        att: &AttestationData,
        ctx: &HandlerContext,
        window: &entity_store::Retentions,
    ) -> Result<(), entity_store::StoreError> {
        let candidates: Vec<&Entity> =
            entity_entity::signatures_by_signer(ctx.included.values(), att_hash, &att.attesting);
        // Nothing carried, nothing to keep: the identity is not read.
        if candidates.is_empty() {
            return Ok(());
        }
        let identity = match ctx.included.get(&att.attesting).cloned() {
            Some(i) => i,
            None => match self.content_store.load(&att.attesting).await? {
                Some(i) => i,
                None => return Ok(()),
            },
        };
        for candidate in candidates {
            let (kept, _effect) = entity_handler::keep_ahead_async(
                candidate,
                &identity,
                self.content_store.as_ref(),
                self.pipeline.as_ref(),
                window,
                entity_store::EmitContext::default(),
            )
            .await;
            match kept {
                Ok(_) => break,
                // ⛔ A keep the store could not do is not a candidate that
                // did not verify: the next one would meet the same store.
                Err(entity_handler::KeepRefusal::Storage {
                    status, message, ..
                }) => {
                    return Err(if status == entity_handler::STATUS_INSUFFICIENT_STORAGE {
                        entity_store::StoreError::Full(message)
                    } else {
                        entity_store::StoreError::Internal(message)
                    })
                }
                Err(_) => {}
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Result + error helpers
// ---------------------------------------------------------------------------

fn make_error_entity(code: &str, message: &str) -> Entity {
    let data = to_ecf(&Value::Map(vec![
        (text("code"), text(code)),
        (text("message"), text(message)),
    ]));
    Entity::new(entity_types::TYPE_ERROR, data).unwrap()
}

fn error(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, make_error_entity(code, message))
}

fn create_result(attestation_hash: Hash) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_PROTOCOL_STATUS,
        to_ecf(&Value::Map(vec![(
            text("attestation_hash"),
            Value::Bytes(attestation_hash.to_bytes().to_vec()),
        )])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

fn verify_result(valid: bool, reason: Option<&str>) -> HandlerResult {
    let mut fields: Vec<(Value, Value)> = vec![(text("valid"), Value::Bool(valid))];
    if let Some(r) = reason {
        fields.push((text("reason"), text(r)));
    }
    let result = Entity::new(
        entity_types::TYPE_PROTOCOL_STATUS,
        to_ecf(&Value::Map(fields)),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

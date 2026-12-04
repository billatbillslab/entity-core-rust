//! `system/quorum` handler — 4 operations
//! (EXTENSION-QUORUM v1.0 §6).
//!
//! `create` / `update` / `publish` / `verify`. All ops follow
//! path-as-resource per V7 §3.2.
//!
//! `update` and `publish` delegate to EXTENSION-ATTESTATION:create with
//! the appropriate properties shape (`kind="quorum-update"` /
//! `kind="quorum-publish"`).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use entity_attestation::{AttestationData, AttestationIndex};
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{
    error_entity, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_CONFLICT, STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};
use entity_types::TYPE_QUORUM;

use crate::cache::SignerSetCache;
use crate::data::{
    decode_map, field_hash, field_hash_array, field_hash_opt, field_map_opt, field_string_opt,
    field_u64, get_field, QuorumData,
};
use crate::helpers::{constituents_signed, current_signer_set, QuorumCtx};
use crate::resolver::ResolverRegistry;
use crate::{KIND_QUORUM_PUBLISH, KIND_QUORUM_UPDATE};

pub struct QuorumHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    attestation_index: Arc<AttestationIndex>,
    resolver_registry: ResolverRegistry,
    signer_set_cache: Arc<SignerSetCache>,
    qualified_pattern: String,
    local_peer_id: String,
}

impl QuorumHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        attestation_index: Arc<AttestationIndex>,
        resolver_registry: ResolverRegistry,
        signer_set_cache: Arc<SignerSetCache>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/quorum", local_peer_id);
        // Item 26: QUORUM registers its attesting verifier at install.
        crate::helpers::register_attesting_verifier(
            &attestation_index,
            resolver_registry.clone(),
            signer_set_cache.clone(),
        );
        Self {
            content_store,
            location_index,
            attestation_index,
            resolver_registry,
            signer_set_cache,
            qualified_pattern,
            local_peer_id,
        }
    }

    pub fn resolver_registry(&self) -> ResolverRegistry {
        self.resolver_registry.clone()
    }

    pub fn signer_set_cache(&self) -> Arc<SignerSetCache> {
        self.signer_set_cache.clone()
    }

    fn ctx<'a>(&'a self, included: &'a HashMap<Hash, Entity>) -> QuorumCtx<'a> {
        QuorumCtx {
            attestation_index: &self.attestation_index,
            content_store: &self.content_store,
            location_index: &self.location_index,
            included,
            resolver_registry: &self.resolver_registry,
            signer_set_cache: &self.signer_set_cache,
        }
    }

    #[allow(dead_code)]
    fn qualify(&self, bare: &str) -> String {
        format!("/{}/{}", self.local_peer_id, bare)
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
impl Handler for QuorumHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "create" => self.handle_create(ctx).await,
            "update" => self.handle_update(ctx).await,
            "publish" => self.handle_publish(ctx).await,
            "verify" => self.handle_verify(ctx).await,
            other => Ok(error(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown quorum op: {}", other),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "quorum"
    }

    fn operations(&self) -> &[&str] {
        &["create", "update", "publish", "verify"]
    }
}

impl QuorumHandler {
    // -------------------------------------------------------------------
    // §6.1 create
    // -------------------------------------------------------------------

    async fn handle_create(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let signers = match field_hash_array(&map, "signers") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let threshold = match field_u64(&map, "threshold") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        if threshold == 0 || threshold > signers.len() as u64 {
            return Ok(error(
                STATUS_BAD_REQUEST,
                "invalid_threshold",
                "threshold must satisfy 1 ≤ K ≤ |signers|",
            ));
        }
        let signer_resolution = match field_string_opt(&map, "signer_resolution") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let name = match field_string_opt(&map, "name") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        // R-4 (cross-impl ACME ruling): `metadata` is part of
        // §3.1 QuorumData. Dropping it caused recomputed canonical paths
        // to diverge from caller-supplied paths (resource_target_mismatch
        // under R-3 strict). Preserve the raw CBOR map for byte fidelity.
        let metadata = match field_map_opt(&map, "metadata") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let q = QuorumData {
            signers,
            threshold,
            signer_resolution,
            name,
            metadata,
        };
        let entity = match q.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string())),
        };
        let q_hash = entity.content_hash;
        // Path-as-resource MUST per V7 §3.2 (architectural-side; spec
        // EXTENSION-QUORUM v1.1 §6 / SI-7/SI-22).
        let path =
            match self.resource_path(ctx, "system/quorum:create requires resource.targets[0]") {
                Ok(p) => p,
                Err(e) => return Ok(e),
            };
        if let Err(e) = self.content_store.put(entity) {
            return Ok(error(STATUS_BAD_REQUEST, "store_failed", &e.to_string()));
        }
        self.location_index.set(&path, q_hash);
        Ok(create_result("quorum_id", q_hash))
    }

    // -------------------------------------------------------------------
    // §6.2 update
    // -------------------------------------------------------------------

    async fn handle_update(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let quorum_id = match field_hash(&map, "quorum_id") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let new_signers = match field_hash_array(&map, "new_signers") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let new_threshold = match field_u64(&map, "new_threshold") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        if new_threshold == 0 || new_threshold > new_signers.len() as u64 {
            return Ok(error(
                STATUS_BAD_REQUEST,
                "invalid_threshold",
                "new_threshold must satisfy 1 ≤ K ≤ |new_signers|",
            ));
        }
        let supersedes = match field_hash_opt(&map, "supersedes") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
            (text("kind"), text(KIND_QUORUM_UPDATE)),
            (
                text("new_signers"),
                Value::Array(
                    new_signers
                        .iter()
                        .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                        .collect(),
                ),
            ),
            (
                text("new_threshold"),
                entity_ecf::integer(new_threshold as i64),
            ),
        ];
        // ECF sort: kind, new_signers, new_threshold (already sorted).
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let att = AttestationData {
            attesting: quorum_id,
            attested: quorum_id,
            properties: props,
            supersedes,
            not_before: None,
            expires_at: None,
        };
        let att_entity = match att.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string())),
        };
        let att_hash = att_entity.content_hash;
        // Path-as-resource MUST per spec §6 / SI-7.
        let path =
            match self.resource_path(ctx, "system/quorum:update requires resource.targets[0]") {
                Ok(p) => p,
                Err(e) => return Ok(e),
            };
        // ⛔ Retain, keep, bind, release (companion DRAFT 9 items 6, 23): the
        // entitled signatures are kept BEFORE the event binds, held until
        // then by `window`, which ends when this function returns.
        let window = entity_store::Retentions::new();
        self.keep_entitled_signatures(&att_hash, &att, ctx, &window);
        if let Err(e) = self.content_store.put(att_entity) {
            return Ok(error(STATUS_BAD_REQUEST, "store_failed", &e.to_string()));
        }
        self.location_index.set(&path, att_hash);
        // Index the attestation with the substrate primitive's index.
        self.attestation_index.insert(att_hash, att);
        // Cache invalidation per §4.2.1 trigger 1.
        self.signer_set_cache.invalidate(&quorum_id);
        Ok(create_result("update_hash", att_hash))
    }

    // -------------------------------------------------------------------
    // §6.3 publish
    // -------------------------------------------------------------------

    async fn handle_publish(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let quorum_id = match field_hash(&map, "quorum_id") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let signers = match field_hash_array(&map, "signers") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let threshold = match field_u64(&map, "threshold") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let published_handle = match field_hash_opt(&map, "published_handle") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let supersedes = match field_hash_opt(&map, "supersedes") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        // ⛔ **§6.3's initial check needs the set, and a fork determines none:
        // `409 quorum_chain_forked`** (companion DRAFT 12 item 38, QUORUM
        // §6.6), carrying `quorum_id` and the fork point. This answered `200`
        // and bound the publish: the check had never been built, so nothing
        // here asked for the set. ⚠ **Only the fork half is built.** §6.3's
        // *"signers and threshold match `current_signer_set`"* is not, because
        // under `identity-resolved` the landed text does not say whether a
        // publish's `signers` are the members or their resolved controllers
        // (`docs/SPEC-AMBIGUITIES.md`, A-R33-1).
        if supersedes.is_none() {
            if let Err(e @ crate::QuorumError::ChainForked { .. }) =
                current_signer_set(&quorum_id, &self.ctx(&ctx.included))
            {
                return Ok(error(
                    STATUS_CONFLICT,
                    "quorum_chain_forked",
                    &e.to_string(),
                ));
            }
        }
        // Merge consumer-supplied `properties` map (per §6.3) into the
        // attestation's properties, alongside the standard quorum-publish
        // fields.
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = vec![
            (text("kind"), text(KIND_QUORUM_PUBLISH)),
            (
                text("signers"),
                Value::Array(
                    signers
                        .iter()
                        .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                        .collect(),
                ),
            ),
            (text("threshold"), entity_ecf::integer(threshold as i64)),
        ];
        if let Some(h) = &published_handle {
            props.push((
                text("published_handle"),
                Value::Bytes(h.to_bytes().to_vec()),
            ));
        }
        if let Some(extra) = get_field(&map, "properties").and_then(|v| v.as_map()) {
            for (k, v) in extra {
                if let Some(ks) = k.as_text() {
                    if !matches!(ks, "kind" | "signers" | "threshold" | "published_handle") {
                        props.push((text(ks), v.clone()));
                    }
                }
            }
        }
        // ECF-sort by key.
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let att = AttestationData {
            attesting: quorum_id,
            attested: quorum_id,
            properties: props,
            supersedes,
            not_before: None,
            expires_at: None,
        };
        let att_entity = match att.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "encode_failed", &e.to_string())),
        };
        let att_hash = att_entity.content_hash;
        let path =
            match self.resource_path(ctx, "system/quorum:publish requires resource.targets[0]") {
                Ok(p) => p,
                Err(e) => return Ok(e),
            };
        // ⛔ Retain, keep, bind, release (companion DRAFT 9 items 6, 23): the
        // entitled signatures are kept BEFORE the event binds, held until
        // then by `window`, which ends when this function returns.
        let window = entity_store::Retentions::new();
        self.keep_entitled_signatures(&att_hash, &att, ctx, &window);
        if let Err(e) = self.content_store.put(att_entity) {
            return Ok(error(STATUS_BAD_REQUEST, "store_failed", &e.to_string()));
        }
        self.location_index.set(&path, att_hash);
        self.attestation_index.insert(att_hash, att);
        self.signer_set_cache.invalidate(&quorum_id);
        Ok(create_result("publish_hash", att_hash))
    }

    /// ⛔ **`:update` and `:publish` keep the signatures of the ENTITLED
    /// signers carried with them** (companion DRAFT 8 item 23; QUORUM §6.2,
    /// §6.3). Carrying persists nothing, and since item 30 an update counts
    /// only when its signatures are FOUND at the next call, so an update
    /// signed only in the request that created it never took effect (go's
    /// `quorum_unsigned_update_changes_nothing` control, measured 2026-11-02).
    /// `attestation:create` names this as QUORUM's job — a quorum's entitled
    /// signers are its set, which the substrate cannot name — and nothing did
    /// it. The entitled set is item 29's: the predecessor's, else the entity's.
    /// Each through `keep_ahead`, which verifies; the event is not yet bound,
    /// so the caller's `window` holds it for the keep.
    fn keep_entitled_signatures(
        &self,
        att_hash: &Hash,
        att: &AttestationData,
        ctx: &HandlerContext,
        window: &entity_store::Retentions,
    ) {
        let signers = crate::helpers::entitled_signers(att, &self.ctx(&ctx.included));
        self.keep_carried_signatures(att_hash, &signers, &ctx.included, window);
    }

    /// Keep, from `carried`, each of `signers`' signatures over `att_hash`
    /// with the identity it verifies under — the request path's keep and the
    /// sync path's (item 34), one loop.
    fn keep_carried_signatures(
        &self,
        att_hash: &Hash,
        signers: &[Hash],
        carried: &HashMap<Hash, Entity>,
        window: &entity_store::Retentions,
    ) {
        for signer in signers {
            let Some(identity) = carried
                .get(signer)
                .cloned()
                .or_else(|| self.content_store.get(signer))
            else {
                continue;
            };
            for candidate in entity_entity::signatures_by_signer(carried.values(), att_hash, signer)
            {
                let (kept, _effect) = entity_handler::keep_ahead(
                    candidate,
                    &identity,
                    self.content_store.as_ref(),
                    self.location_index.as_ref(),
                    window,
                );
                if kept.is_ok() {
                    break;
                }
            }
        }
    }

    // -------------------------------------------------------------------
    // §6.4 verify
    // -------------------------------------------------------------------

    async fn handle_verify(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let entity_hash = match field_hash(&map, "entity_hash") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let quorum_id = match field_hash(&map, "quorum_id") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let qctx = self.ctx(&ctx.included);
        let set = match current_signer_set(&quorum_id, &qctx) {
            Ok(s) => s,
            // Item 31: *"nothing verifies as the quorum"* — a verdict, not a
            // refusal: `200 {valid: false, signed_by: [], reason}` (companion
            // DRAFT 12 item 38). `reason` is the one state a caller must tell
            // apart from too few signatures.
            Err(crate::QuorumError::ChainForked { .. }) => {
                return Ok(verify_result(false, &[], Some(REASON_CHAIN_FORKED)))
            }
            Err(e) => {
                return Ok(error(
                    STATUS_BAD_REQUEST,
                    "signer_set_failed",
                    &e.to_string(),
                ))
            }
        };
        // §6.4's `signed_by` was never emitted here; the descriptor had it.
        // The verdict is counted from the same list, so the two cannot differ.
        let signed_by = constituents_signed(&entity_hash, &set.signers, &qctx);
        let valid = set.threshold == 0 || signed_by.len() as u64 >= set.threshold;
        Ok(verify_result(valid, &signed_by, None))
    }
}

/// ⛔ **QUORUM's keeper on the sync path** (companion DRAFT 12 item 34, item
/// 22): a quorum's own event — a `quorum-update`, a `quorum-publish` — or a
/// revocation by a quorum, arriving by `tree:merge`, has its entitled
/// signers' carried signatures kept BEFORE it binds, held until then by a
/// local window that the binding's commit replaces. Entitled is the RESOLVED
/// set (`entitled_signers_arriving`): under `identity-resolved` the members'
/// controllers. go's `199e390` kept for the member list and a synced update
/// never took effect. Nothing here judges the statement: an update whose
/// signatures were not carried binds, and is not a link, as before.
impl entity_store::PreBindHook for QuorumHandler {
    fn name(&self) -> &str {
        "quorum/sync-keeper"
    }

    fn before_bind(
        &self,
        _path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
    ) -> Option<entity_store::PreBindRelease> {
        let entity = self.content_store.get(&hash)?;
        if entity.entity_type != entity_types::TYPE_ATTESTATION {
            return None;
        }
        let att = AttestationData::from_entity(&entity).ok()?;
        let own_event = matches!(att.kind(), Some(KIND_QUORUM_UPDATE | KIND_QUORUM_PUBLISH))
            && att.attesting == att.attested;
        if !own_event && att.kind() != Some(entity_attestation::KIND_REVOCATION) {
            return None;
        }
        let signers = crate::helpers::entitled_signers_arriving(&att, &self.ctx(carried));
        if signers.is_empty() {
            return None;
        }
        let window = entity_store::Retentions::new();
        self.keep_carried_signatures(&hash, &signers, carried, &window);
        Some(Box::new(move || drop(window)))
    }
}

// ---------------------------------------------------------------------------
// Result helpers
// ---------------------------------------------------------------------------

fn error(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, error_entity(code, message))
}

fn create_result(field: &str, hash: Hash) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_PROTOCOL_STATUS,
        to_ecf(&Value::Map(vec![(
            text(field),
            Value::Bytes(hash.to_bytes().to_vec()),
        )])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// `quorum:verify`'s one `reason` value (companion DRAFT 12 item 38).
const REASON_CHAIN_FORKED: &str = "quorum_chain_forked";

/// §6.4: `{valid, signed_by, reason?}` — `signed_by` always present (`[]` when
/// none), `reason` only when no set is determined. Keys in ECF order.
fn verify_result(valid: bool, signed_by: &[Hash], reason: Option<&str>) -> HandlerResult {
    let mut fields = Vec::with_capacity(3);
    if let Some(r) = reason {
        fields.push((text("reason"), text(r)));
    }
    fields.push((
        text("signed_by"),
        Value::Array(
            signed_by
                .iter()
                .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                .collect(),
        ),
    ));
    fields.push((text("valid"), Value::Bool(valid)));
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

// Silence type warnings for unused TYPE_QUORUM import (referenced in docs).
#[allow(dead_code)]
const _: &str = TYPE_QUORUM;

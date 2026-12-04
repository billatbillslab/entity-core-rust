//! `system/quorum` handler — 4 operations
//! (EXTENSION-QUORUM v1.0 §6).
//!
//! `create` / `update` / `publish` / `verify`. All ops follow
//! path-as-resource per V7 §3.2.
//!
//! `update` and `publish` delegate to EXTENSION-ATTESTATION:create with
//! the appropriate properties shape (`kind="quorum-update"` /
//! `kind="quorum-publish"`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use entity_attestation::{AttestationData, AttestationIndex};
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{
    error_entity, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, WritePipeline};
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
    /// What this handler's writes go through ([`Self::with_pipeline`]);
    /// ⚠ until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` — on a peer the dispatcher, whose synchronous write
    /// runs the consumers as every write here did before step 4.
    pipeline: Arc<dyn WritePipeline>,
    attestation_index: Arc<AttestationIndex>,
    resolver_registry: ResolverRegistry,
    signer_set_cache: Arc<SignerSetCache>,
    qualified_pattern: String,
    local_peer_id: String,
}

/// Which write road the keeper runs on (PLAN-2026-11-18-a step 4, rule 2):
/// one statement of it, the road deciding only how a body is read and which
/// pipeline the keep binds through.
#[derive(Clone, Copy)]
enum Road {
    /// Inside a synchronous write (step 5 deletes it): `get`, and the
    /// synchronous writes through `Unhooked` over the index.
    Sync,
    /// An awaited write: `load`, and the peer's pipeline.
    Awaited,
}

/// Complete a [`Road::Sync`] future: every read and write on that road is
/// synchronous, so it is ready at its first poll. One that is not is
/// answered as nothing kept — a keeper never blocks a bind.
fn on_the_sync_road<T>(f: impl std::future::Future<Output = Option<T>>) -> Option<T> {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(out) => out,
        std::task::Poll::Pending => None,
    }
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
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            attestation_index,
            resolver_registry,
            signer_set_cache,
            qualified_pattern,
            local_peer_id,
        }
    }

    /// ⭐ **The peer's write pipeline** (the same object as the index): the
    /// handler's binds and keeps then wait, run each consumer's awaited form,
    /// and report a bind that did not commit (PLAN-2026-11-18-a step 4).
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    fn pipeline_on(&self, road: Road) -> Arc<dyn WritePipeline> {
        match road {
            Road::Awaited => self.pipeline.clone(),
            Road::Sync => Arc::new(entity_store::Unhooked::new(self.location_index.clone())),
        }
    }

    async fn body_on(
        &self,
        road: Road,
        hash: &Hash,
    ) -> Result<Option<Entity>, entity_store::StoreError> {
        match road {
            Road::Awaited => self.content_store.load(hash).await,
            Road::Sync => Ok(self.sync_body(hash)),
        }
    }

    // step 5 deletes: the synchronous road's read (a failed read there is an
    // absence, as it was).
    #[allow(clippy::disallowed_methods)]
    fn sync_body(&self, hash: &Hash) -> Option<Entity> {
        self.content_store.get(hash)
    }

    /// Bind an event or a quorum through the awaited write. ⛔ **A bind that
    /// did not commit is the store's answer**, never `200` (step 4).
    async fn bind(&self, path: &str, hash: Hash, what: &str) -> Option<HandlerResult> {
        let cascade = self
            .pipeline
            .set_async(path, hash, entity_store::EmitContext::default())
            .await;
        entity_handler::write_refusal_result(&cascade, what)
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

    /// ⛔ **`404 quorum_not_found` when no quorum is bound at Q's path**
    /// (companion DRAFT 14 item 47). `:update` never asked: an update naming
    /// a quorum this peer does not hold bound under it and answered `200`.
    // A refusal is a response, carried as the `Err` arm on a cold path.
    #[allow(clippy::result_large_err)]
    fn require_quorum(&self, quorum_id: &Hash, ctx: &HandlerContext) -> Result<(), HandlerResult> {
        if crate::helpers::is_quorum_id(quorum_id, &self.ctx(&ctx.included)) {
            Ok(())
        } else {
            Err(set_refusal(crate::QuorumError::NotFound {
                quorum_id_hex: crate::data::hex_segment(quorum_id),
            }))
        }
    }

    /// ⛔ **Where a quorum self-event binds: its own path, never the
    /// resource** (QUORUM §3.2 / §3.3: *"Stored at:
    /// `system/quorum/{quorum_id_hex}/event/{hash_hex}`"*). `:update` and
    /// `:publish` bound at `resource.targets[0]`, and the resource go's
    /// validator and **our own SDK** name is the quorum's path,
    /// `system/quorum/{quorum_id_hex}` — so the event REPLACED the quorum
    /// entity, `is_quorum_id` turned false, and nothing verified as Q again.
    /// Found by go's DRAFT 13 rows (`quorum_first_publish_judged_by_the_current_set`,
    /// `quorum_publish_is_not_resolved_again`), the first to publish through
    /// the operation. A resource is still required (§6, `path_required`).
    /// The event path is derived here, so dispatch never authorized it: it is
    /// checked as §6.8 ROW 1, the caller's authority, unless the peer acts
    /// as itself.
    // A §3.3 refusal is a response, carried as the `Err` arm on a cold path
    // (`core/handler`'s `require_single_resource_path` makes the same call).
    #[allow(clippy::result_large_err)]
    fn event_binding(
        &self,
        ctx: &HandlerContext,
        quorum_id: &Hash,
        att_hash: &Hash,
        what: &str,
    ) -> Result<String, HandlerResult> {
        // ⛔ **The resource names the quorum, and is compared** (companion
        // DRAFT 14 item 44): its single effective target is
        // `system/quorum/{hex(params.quorum_id)}`, anything else `400
        // invalid_request`. It was required and never compared, so a handler
        // acted on Q while dispatch had authorized Q′.
        let named = self.resource_path(ctx, what)?;
        let subject = self.qualify(&crate::data::path_quorum(quorum_id));
        if named != subject {
            return Err(error(
                STATUS_BAD_REQUEST,
                CODE_INVALID_REQUEST,
                &format!("item 44: the resource names the quorum, {subject}; got {named}"),
            ));
        }
        let path = format!(
            "/{}/{}",
            self.local_peer_id,
            crate::data::path_quorum_event(quorum_id, att_hash)
        );
        if !ctx.peer_root {
            if let Err(denial) =
                ctx.check_caller_path(&ctx.operation, &path, "system/quorum", &self.local_peer_id)
            {
                // The variant says which half of row 1 refused; two of them
                // are not about the caller's grant at all.
                tracing::debug!(path = %path, refusal = ?denial, "quorum event path refused");
                return Err(error(
                    STATUS_FORBIDDEN,
                    "capability_denied",
                    denial.message(),
                ));
            }
        }
        Ok(path)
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

    /// ⛔ **QUORUM serves a path its CALLER causes** — `:update` / `:publish`
    /// bind at an event path derived here, checked as §6.8 row 1
    /// (`event_binding`) — **so it declares a serve bound**. With none, the
    /// bound is the empty own grant and row 1 admits nothing: the first build
    /// of `event_binding` refused every wire `update` and `publish`
    /// (`403 capability_denied`, six convergence rows, measured 2026-11-03)
    /// while every in-process row passed on peer-root fixtures. A ceiling,
    /// not authority: the caller's capability is what narrows the access.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/quorum"],
            &["create", "update", "publish", "verify"],
        ))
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
                CODE_INVALID_REQUEST,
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
            Err(e) => {
                return Ok(error(
                    STATUS_BAD_REQUEST,
                    CODE_INVALID_REQUEST,
                    &e.to_string(),
                ))
            }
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
            return Ok(error(
                STATUS_BAD_REQUEST,
                CODE_INVALID_REQUEST,
                &e.to_string(),
            ));
        }
        if let Some(refused) = self.bind(&path, q_hash, "quorum:create: the quorum").await {
            return Ok(refused);
        }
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
                CODE_INVALID_REQUEST,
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
            Err(e) => {
                return Ok(error(
                    STATUS_BAD_REQUEST,
                    CODE_INVALID_REQUEST,
                    &e.to_string(),
                ))
            }
        };
        let att_hash = att_entity.content_hash;
        // Path-as-resource MUST per spec §6 / SI-7; the event binds at its
        // own path (§3.2), never at the resource.
        let path = match self.event_binding(
            ctx,
            &quorum_id,
            &att_hash,
            "system/quorum:update requires resource.targets[0]",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        if let Err(e) = self.require_quorum(&quorum_id, ctx) {
            return Ok(e);
        }
        // ⛔ Retain, keep, bind, release (companion DRAFT 9 items 6, 23): the
        // entitled signatures are kept BEFORE the event binds, held until
        // then by `window`, which ends when this function returns.
        let window = entity_store::Retentions::new();
        // ⛔ An entitled signer's identity this peer could not READ is not an
        // absent one: the event would bind with its signature silently not
        // kept, and so not counted. `500`/`507`, nothing bound.
        if let Err(e) = self
            .keep_entitled_signatures(&att_hash, &att, ctx, &window)
            .await
        {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "quorum: an entitled signer's identity",
            ));
        }
        if let Err(e) = self.content_store.put(att_entity) {
            return Ok(error(
                STATUS_BAD_REQUEST,
                CODE_INVALID_REQUEST,
                &e.to_string(),
            ));
        }
        if let Some(refused) = self.bind(&path, att_hash, "quorum:update: the event").await {
            return Ok(refused);
        }
        // Index the attestation with the substrate primitive's index — once
        // it is bound.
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
            Err(e) => {
                return Ok(error(
                    STATUS_BAD_REQUEST,
                    CODE_INVALID_REQUEST,
                    &e.to_string(),
                ))
            }
        };
        let att_hash = att_entity.content_hash;
        let path = match self.event_binding(
            ctx,
            &quorum_id,
            &att_hash,
            "system/quorum:publish requires resource.targets[0]",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        if let Err(e) = self.require_quorum(&quorum_id, ctx) {
            return Ok(e);
        }
        // ⛔ **§6.3's initial check: the publish names the RESOLVED set, as a
        // set, with an equal threshold** (companion DRAFT 13 item 41, A-R33-1).
        // A publish's `signers` are keys — what `current_signer_set` returns
        // at publication — and no reader resolves them again, so the check is
        // against the resolved answer. Order and repetition carry nothing:
        // K-of-N counts each signer once. A mismatch is `400` with the default
        // code. No set determined is the set's own refusal
        // (`set_refusal`): a fork `409 quorum_chain_forked`, an unregistered
        // mode `400 quorum_resolver_unavailable` (item 47). Runs after the
        // derived path, as every other judgement does (D DRAFT 3).
        if supersedes.is_none() {
            match current_signer_set(&quorum_id, &self.ctx(&ctx.included)) {
                Err(e) => return Ok(set_refusal(e)),
                Ok(set) => {
                    let named: HashSet<&Hash> = signers.iter().collect();
                    let in_effect: HashSet<&Hash> = set.signers.iter().collect();
                    if named != in_effect || threshold != set.threshold {
                        return Ok(error(
                            STATUS_BAD_REQUEST,
                            CODE_INVALID_REQUEST,
                            "§6.3: an initial publish's signers and threshold match \
                             current_signer_set's resolved answer, as a set",
                        ));
                    }
                }
            }
        }
        // ⛔ Retain, keep, bind, release (companion DRAFT 9 items 6, 23): the
        // entitled signatures are kept BEFORE the event binds, held until
        // then by `window`, which ends when this function returns.
        let window = entity_store::Retentions::new();
        // ⛔ An entitled signer's identity this peer could not READ is not an
        // absent one: the event would bind with its signature silently not
        // kept, and so not counted. `500`/`507`, nothing bound.
        if let Err(e) = self
            .keep_entitled_signatures(&att_hash, &att, ctx, &window)
            .await
        {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "quorum: an entitled signer's identity",
            ));
        }
        if let Err(e) = self.content_store.put(att_entity) {
            return Ok(error(
                STATUS_BAD_REQUEST,
                CODE_INVALID_REQUEST,
                &e.to_string(),
            ));
        }
        if let Some(refused) = self
            .bind(&path, att_hash, "quorum:publish: the event")
            .await
        {
            return Ok(refused);
        }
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
    ///
    /// `Err`: a signer with a signature carried whose identity is not carried
    /// and could not be read — never answered as *no identity*.
    async fn keep_entitled_signatures(
        &self,
        att_hash: &Hash,
        att: &AttestationData,
        ctx: &HandlerContext,
        window: &entity_store::Retentions,
    ) -> Result<(), entity_store::StoreError> {
        let signers = crate::helpers::entitled_signers(att, &self.ctx(&ctx.included));
        let mut identities = Vec::new();
        for signer in signers_with_carried_signatures(att_hash, &signers, &ctx.included) {
            let identity = match ctx.included.get(&signer).cloned() {
                Some(i) => i,
                None => match self.content_store.load(&signer).await? {
                    Some(i) => i,
                    None => continue,
                },
            };
            identities.push((signer, identity));
        }
        self.keep_carried_signatures_on(Road::Awaited, att_hash, &identities, &ctx.included, window)
            .await
    }

    /// Keep, from `carried`, each signer's signatures over `att_hash` with the
    /// identity it verifies under (`identities`: `(signer, identity)`) — the
    /// request path's keep and the sync path's (item 34), one loop. Each path
    /// resolves the identities its own way: the request path waits on the
    /// store and refuses a failed read; the keeper keeps nothing on one.
    ///
    /// ⛔ `Err` is a keep the STORE could not do (`KeepRefusal::Storage`),
    /// never a candidate that did not verify: the next would meet the same
    /// store (step 4).
    async fn keep_carried_signatures_on(
        &self,
        road: Road,
        att_hash: &Hash,
        identities: &[(Hash, Entity)],
        carried: &HashMap<Hash, Entity>,
        window: &entity_store::Retentions,
    ) -> Result<(), entity_store::StoreError> {
        let pipeline = self.pipeline_on(road);
        for (signer, identity) in identities {
            for candidate in entity_entity::signatures_by_signer(carried.values(), att_hash, signer)
            {
                let (kept, _effect) = entity_handler::keep_ahead_async(
                    candidate,
                    identity,
                    self.content_store.as_ref(),
                    pipeline.as_ref(),
                    window,
                    entity_store::EmitContext::default(),
                )
                .await;
                match kept {
                    Ok(_) => break,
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
        }
        Ok(())
    }

    /// QUORUM's keeper, once, for both forms of the hook. A keeper keeps; it
    /// judges nothing and refuses nothing, so **a read that fails keeps
    /// nothing**: the event binds unkept and is not counted as a link (fail
    /// closed).
    async fn keep_arriving_on(
        &self,
        road: Road,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &std::collections::HashSet<Hash>,
    ) -> Option<entity_store::PreBindRelease> {
        let entity = self.body_on(road, &hash).await.ok()??;
        if entity.entity_type != entity_types::TYPE_ATTESTATION {
            return None;
        }
        let att = AttestationData::from_entity(&entity).ok()?;
        let own_event = matches!(att.kind(), Some(KIND_QUORUM_UPDATE | KIND_QUORUM_PUBLISH))
            && att.attesting == att.attested;
        if !own_event && att.kind() != Some(entity_attestation::KIND_REVOCATION) {
            return None;
        }
        let signers = crate::helpers::entitled_signers_arriving(&att, &self.ctx(carried), binds);
        if signers.is_empty() {
            return None;
        }
        let mut identities: Vec<(Hash, Entity)> = Vec::new();
        for signer in signers_with_carried_signatures(&hash, &signers, carried) {
            let identity = match carried.get(&signer).cloned() {
                Some(i) => i,
                None => match self.body_on(road, &signer).await {
                    Ok(Some(i)) => i,
                    Ok(None) | Err(_) => continue,
                },
            };
            identities.push((signer, identity));
        }
        let window = entity_store::Retentions::new();
        // A keep the store could not do keeps nothing: fail closed, as above.
        let _ = self
            .keep_carried_signatures_on(road, &hash, &identities, carried, &window)
            .await;
        Some(Box::new(move || drop(window)))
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
            // Item 47: no set is determined, so `:verify` answers it as a
            // read — `reason`'s second value — never the operation's `400`.
            Err(crate::QuorumError::ResolverUnavailable { .. }) => {
                return Ok(verify_result(false, &[], Some(CODE_RESOLVER_UNAVAILABLE)))
            }
            Err(e) => return Ok(set_refusal(e)),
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

    // step 5 deletes: the synchronous form, for the synchronous write road.
    fn before_bind(
        &self,
        _path: &str,
        hash: Hash,
        carried: &HashMap<Hash, Entity>,
        binds: &std::collections::HashSet<Hash>,
    ) -> Option<entity_store::PreBindRelease> {
        on_the_sync_road(self.keep_arriving_on(Road::Sync, hash, carried, binds))
    }

    /// The awaited form: bodies through `load`, the keep through the awaited
    /// keep on the peer's pipeline.
    fn before_bind_async<'a>(
        &'a self,
        _path: &'a str,
        hash: Hash,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a std::collections::HashSet<Hash>,
    ) -> entity_store::PipelineFuture<'a, Option<entity_store::PreBindRelease>> {
        Box::pin(self.keep_arriving_on(Road::Awaited, hash, carried, binds))
    }
}

/// The `signers` with at least one signature over `att_hash` in `carried`:
/// the only ones whose identity a keep needs.
fn signers_with_carried_signatures(
    att_hash: &Hash,
    signers: &[Hash],
    carried: &HashMap<Hash, Entity>,
) -> Vec<Hash> {
    signers
        .iter()
        .filter(|s| !entity_entity::signatures_by_signer(carried.values(), att_hash, s).is_empty())
        .copied()
        .collect()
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

/// `quorum:verify`'s first `reason` value (companion DRAFT 12 item 38).
const REASON_CHAIN_FORKED: &str = "quorum_chain_forked";

/// QUORUM §6.6's `404` row (companion DRAFT 14 item 47).
const CODE_QUORUM_NOT_FOUND: &str = "quorum_not_found";

/// QUORUM §6.6's `400` row for §5.3.1, and `:verify`'s second `reason` value
/// (companion DRAFT 14 item 47).
const CODE_RESOLVER_UNAVAILABLE: &str = "quorum_resolver_unavailable";

/// ⛔ **The refusal of an operation that needs Q's set and has none** — one
/// mapping, so `:publish` and `:verify` cannot answer one condition two ways.
/// QUORUM's slot is its table (§6.6, items 38 and 47) plus core's rows:
/// `409 quorum_chain_forked`, `404 quorum_not_found`, `400
/// quorum_resolver_unavailable`, and the `400` default for anything else.
fn set_refusal(e: crate::QuorumError) -> HandlerResult {
    match e {
        crate::QuorumError::ChainForked { .. } => {
            error(STATUS_CONFLICT, "quorum_chain_forked", &e.to_string())
        }
        crate::QuorumError::NotFound { .. } => {
            error(STATUS_NOT_FOUND, CODE_QUORUM_NOT_FOUND, &e.to_string())
        }
        crate::QuorumError::ResolverUnavailable { .. } => error(
            STATUS_BAD_REQUEST,
            CODE_RESOLVER_UNAVAILABLE,
            &e.to_string(),
        ),
        other => error(STATUS_BAD_REQUEST, CODE_INVALID_REQUEST, &other.to_string()),
    }
}

/// ⛔ **Every QUORUM refusal but the fork's carries its status's default
/// code** (companion DRAFT 12 item 38: *"Every other refusal QUORUM's
/// operations answer carries its status's default code (core §3.3,
/// default-code force), until a row is added here"*). `invalid_threshold`,
/// `signer_set_failed`, `encode_failed` and `store_failed` were emitted at
/// `400` and defined in no code set; we missed the sentence at DRAFT 12 and go
/// found the same four-of-a-kind at its own seat (`-11-03-d` §4).
/// `invalid_params` is core §3.3's own 400 code and stays.
const CODE_INVALID_REQUEST: &str = "invalid_request";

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

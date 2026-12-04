//! `system/identity` handler — 7 operations
//! (EXTENSION-IDENTITY v3.2 §6).
//!
//! `configure`, `create_quorum`, `create_attestation`,
//! `supersede_attestation`, `revoke_attestation`, `publish_attestation`,
//! `process_attestation`. All ops follow path-as-resource per V7 §3.2.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use entity_attestation::{AttestationData, AttestationIndex};
use entity_capability::{CapabilityToken, GrantEntry, Granter};
use entity_crypto::IdentityKeypair;
use entity_ecf::{text, to_ecf, Value};
use entity_entity::{Entity, TYPE_SIGNATURE};
use entity_handler::{
    error_entity, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_FORBIDDEN, STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_quorum::{ResolverRegistry, SignerSetCache};
use entity_store::{ContentStore, LocationIndex};

use crate::kinds::{
    is_valid_mode_for_function, Function, Mode, KIND_IDENTITY_CERT, KIND_IDENTITY_RETIREMENT,
    KIND_IDENTITY_ROTATION_HANDOFF, KIND_IDENTITY_ROTATION_RECOVERY,
};
use crate::paths::{canonical_cert_path, path_identity_event};
use crate::road::Unfinished;
use crate::validation::{lookup_target_cert, read_function, read_mode, IdentityCtx};

pub struct IdentityHandler {
    pub(crate) content_store: Arc<dyn ContentStore>,
    pub(crate) location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler's awaited writes go through
    /// ([`Self::with_pipeline`]). ⚠ **Until the peer supplies it, an
    /// [`entity_store::Unhooked`] over `location_index`** — which on a peer is
    /// the dispatcher, so a write runs its consumers synchronously, as every
    /// write here did before step 4 (PLAN-2026-11-18-a).
    pub(crate) pipeline: Arc<dyn entity_store::WritePipeline>,
    pub(crate) attestation_index: Arc<AttestationIndex>,
    pub(crate) resolver_registry: ResolverRegistry,
    pub(crate) signer_set_cache: Arc<SignerSetCache>,
    pub(crate) local_peer_id: String,
    pub(crate) qualified_pattern: String,
    /// Local peer's identity entity hash. Used as granter for the
    /// peer→controller cap.
    pub(crate) identity_hash: Hash,
    /// Local keypair for signing peer→controller caps (and identity-cert
    /// agent entries this peer issues to itself in single-agent flows).
    /// Polymorphic over key_type (v7.67 Phase 2).
    pub(crate) keypair: IdentityKeypair,
    /// The peer's declared retentions: a `peer_config` written at a caller's
    /// request holds the caller's chain while it is bound (§7.6 rule 3 reads
    /// the link from durable state, so the link must stay there).
    pub(crate) retentions: Arc<entity_store::Retentions>,
}

/// The authority a bound `peer_config` names, for the commit observer: the
/// record itself, so its removal or replacement ends what it retained.
fn peer_config_authority(entity: &Entity) -> Option<String> {
    (entity.entity_type == entity_types::TYPE_IDENTITY_PEER_CONFIG)
        .then(|| entity.content_hash.to_string())
}

impl IdentityHandler {
    #[allow(clippy::too_many_arguments)] // composition-layer wiring: each substrate handle is distinct
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        attestation_index: Arc<AttestationIndex>,
        resolver_registry: ResolverRegistry,
        signer_set_cache: Arc<SignerSetCache>,
        local_peer_id: String,
        identity_hash: Hash,
        keypair: IdentityKeypair,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/identity", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            attestation_index,
            resolver_registry,
            signer_set_cache,
            local_peer_id,
            qualified_pattern,
            identity_hash,
            keypair,
            retentions: Self::registered(Arc::new(entity_store::Retentions::new())),
        }
    }

    /// ⭐ **The peer's write pipeline** (`entity_peer::Peer::pipeline`, the
    /// same object as the index): this handler's awaited writes then run each
    /// consumer's awaited form and report a write that did not commit
    /// (PLAN-2026-11-18-a step 4). It must be the pipeline over the index
    /// this handler was built with.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn entity_store::WritePipeline>) -> Self {
        self.pipeline = pipeline;
        self
    }

    /// Share the peer's retentions, so the commit observer ends a
    /// `peer_config`'s retention at a write this handler did not make.
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        self.retentions = Self::registered(retentions);
        self
    }

    fn registered(retentions: Arc<entity_store::Retentions>) -> Arc<entity_store::Retentions> {
        retentions.register_authority("identity/configure", Arc::new(peer_config_authority));
        retentions
    }

    /// ⛔ **IDENTITY repair set §7.6 rule 3: is this `peer_config` live?** Its
    /// own `expires_at` not passed, its `minted_under` resolvable from durable
    /// state and unrevoked — the one predicate a policy entry answers to
    /// (`entity_protocol::stored_authority_live_async`). A record the peer
    /// wrote as its own act carries neither field and is live. ⛔ **`Err` when
    /// the `minted_under` walk could not READ a link or a marker** (step 5
    /// (d2)) — never *dead*, which the synchronous walk answered.
    pub(crate) async fn peer_config_live(
        &self,
        pc: &crate::data::PeerConfigData,
    ) -> Result<bool, entity_store::StoreError> {
        entity_protocol::stored_authority_live_async(
            pc.expires_at,
            pc.minted_under,
            &entity_protocol::DurableRevocationView {
                local_peer_id: &self.local_peer_id,
                content_store: self.content_store.as_ref(),
                location_index: self.location_index.as_ref(),
            },
        )
        .await
    }

    /// The ctx a verdict reads through `reads` (see [`Self::judged`]).
    pub(crate) fn ctx<'a>(
        &'a self,
        reads: &'a dyn entity_attestation::StoreReads,
        included: &'a HashMap<Hash, Entity>,
    ) -> IdentityCtx<'a> {
        IdentityCtx {
            attestation_index: &self.attestation_index,
            reads,
            location_index: &self.location_index,
            included,
            resolver_registry: &self.resolver_registry,
            signer_set_cache: &self.signer_set_cache,
            local_peer_id: &self.local_peer_id,
        }
    }

    pub(crate) fn qualify(&self, bare: &str) -> String {
        format!("/{}/{}", self.local_peer_id, bare)
    }

    /// ⛔ **ROLE §4.7's recognition, which IS `identity_verify_cert`** (repair
    /// set §7.14 item 5, §7.15 rule 3): `peer` is recognized when an agent
    /// cert naming it verifies by **a** chain whose quorum link is
    /// `trusts_quorum`, or the quorum of a live contacts entry this reader
    /// holds for that link's handle. ROLE wrote its own walk, matching a
    /// controller `identity-cert` whose `attested` is the signer, so a
    /// handed-off key's, a recovered key's and a sub-controller's agents were
    /// recognized nowhere (`role_recognition_follows_a_handoff_*`). ROLE may
    /// not depend on IDENTITY (the crate DAG), so the peer hands it this.
    ///
    /// Over `reads` — under `entity_store::read_ahead`, a read that failed is
    /// the caller's `Err`.
    pub fn recognizes_agent_over(
        &self,
        reads: &dyn entity_attestation::StoreReads,
        peer: &Hash,
        trusts_quorum: &Hash,
    ) -> bool {
        let kept_only = HashMap::new();
        let ctx = self.ctx(reads, &kept_only);
        let recognizes = |link: &AttestationData| {
            link.attesting == *trusts_quorum
                || crate::lifecycle::contacts_entry(&link.attested, &ctx).is_some_and(|e| {
                    !crate::lifecycle::entry_dead(&e, &ctx)
                        && crate::lifecycle::cached_publish(&e, &ctx)
                            .is_some_and(|p| p.attesting == link.attesting)
                })
        };
        entity_attestation::find_attestations_targeting(
            peer,
            |a| {
                a.kind() == Some(crate::kinds::KIND_IDENTITY_CERT)
                    && read_function(a) == Some("agent")
            },
            &ctx.attestation_ctx(),
        )
        .iter()
        .any(|(h, a)| {
            crate::validation::identity_verify_cert_recognized_by(h, a, &recognizes, &ctx).is_ok()
        })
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
    pub(crate) fn resource_path(
        &self,
        ctx: &HandlerContext,
        what: &str,
    ) -> Result<String, HandlerResult> {
        entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            what,
        )
    }

    /// ⛔ **§6.8 ROW 1 for a path IDENTITY binds in service of its caller**
    /// (companion DRAFT 14 item 45; core §6.8, *"derivation is not the
    /// discriminator"*). Every IDENTITY write bound with no caller check: the
    /// tier path a `create_attestation` with no resource derives, the
    /// supersede, revoke and publish paths, and — worst — `create_quorum`'s
    /// quorum, which a grant on `system/identity` `create_quorum` alone
    /// created, a second grant of quorum creation QUORUM's own grants cannot
    /// see. **The CALL SITE names the frame**: the extension that owns the
    /// namespace the binding lands in, with its operation that makes the
    /// binding — `system/identity` and the operation invoked for IDENTITY's
    /// own paths, `system/quorum` `create` for a quorum. The ceiling is
    /// `max_scope`'s entry in the same frame. A peer-root dispatch takes no
    /// check (§6.8 row 3).
    // A refusal is a response, carried as the `Err` arm on a cold path.
    #[allow(clippy::result_large_err)]
    pub(crate) fn check_derived_path(
        &self,
        ctx: &HandlerContext,
        frame: &str,
        operation: &str,
        path: &str,
    ) -> Result<(), HandlerResult> {
        if ctx.peer_root {
            return Ok(());
        }
        ctx.check_caller_path(operation, path, frame, &self.local_peer_id)
            .map_err(|denial| {
                tracing::debug!(path, frame, operation, refusal = ?denial, "identity derived path refused");
                error(STATUS_FORBIDDEN, "capability_denied", denial.message())
            })
    }

    /// ⛔ **Retain, keep, bind** for a LOCAL create, supersede or revoke:
    /// the entitled signers' carried signatures are kept before `att` binds
    /// at `path` (item 22, [`Self::keep_entitled_carried`]). Returns the
    /// attestation's hash, or the refusal: `400 invalid_request` for an
    /// attestation that does not encode or persist, and ⛔ **`500
    /// storage_error` / `507` when an entitled signer's identity could not be
    /// READ** — never answered as *no identity*, which bound the attestation
    /// with its signature silently not kept.
    pub(crate) async fn persist_kept(
        &self,
        ctx: &HandlerContext,
        path: &str,
        att: AttestationData,
    ) -> Result<Hash, Box<HandlerResult>> {
        let invalid = |e: entity_attestation::AttestationError| {
            Box::new(error(STATUS_BAD_REQUEST, "invalid_request", &e.to_string()))
        };
        let hash = att.to_entity().map_err(invalid)?.content_hash;
        let window = entity_store::Retentions::new();
        let mut identities = Vec::new();
        let entitled = match self
            .entitled_with_carried_signatures(
                &hash,
                &att,
                &ctx.included,
                &std::collections::HashSet::new(),
            )
            .await
        {
            Ok(entitled) => entitled,
            Err(e) => {
                return Err(Box::new(entity_handler::store_refusal_result(
                    &e,
                    "identity: an entitled signer's statement",
                )))
            }
        };
        for signer in entitled {
            let identity = match ctx.included.get(&signer).cloned() {
                Some(i) => i,
                None => match self.content_store.load(&signer).await {
                    Ok(Some(i)) => i,
                    Ok(None) => continue,
                    Err(e) => {
                        return Err(Box::new(entity_handler::store_refusal_result(
                            &e,
                            "identity: an entitled signer's identity",
                        )))
                    }
                },
            };
            identities.push((signer, identity));
        }
        if let Err(e) = self
            .keep_entitled_carried_on(&hash, &identities, &ctx.included, &window)
            .await
        {
            return Err(Box::new(entity_handler::store_refusal_result(
                &e,
                "identity: keeping an entitled signer's signature",
            )));
        }
        // ⛔ **A bind that did not commit is the store's answer, never a
        // created attestation** (step 4).
        entity_attestation::persist_attestation_async(
            self.content_store.as_ref(),
            self.pipeline.as_ref(),
            &self.attestation_index,
            path,
            att,
        )
        .await
        .map_err(|e| match e {
            entity_attestation::PersistFailure::Store(e) => Box::new(
                entity_handler::store_refusal_result(&e, "identity: binding the attestation"),
            ),
            entity_attestation::PersistFailure::Attestation(e) => invalid(e),
        })
    }

    /// ⛔ **§6.3 phase 1 on a LOCAL create** — `create_attestation`,
    /// `supersede_attestation`, `revoke_attestation` (companion DRAFT 15 item
    /// 52; landed phase 2a: *"MUST return the validation error to the caller
    /// without unbinding the entity"*). [`Self::judge_bound`] — the one phase
    /// 1 every road calls: `400 attestation_not_verified`, or
    /// `404 attestation_not_found` for an absent lifecycle target. **The
    /// binding stays**; the caller re-submits with its signatures carried, or
    /// rolls back. Judged over what was KEPT, never over what was only
    /// carried: carrying persists nothing. None of the three ran phase 1, so
    /// each answered `200` whatever its signatures.
    ///
    /// ⛔ **A read the verdict needed and could not make is `500
    /// storage_error` / `507`** (step 5 (d1)), never `400
    /// attestation_not_verified`.
    pub(crate) async fn local_create_refused(
        &self,
        hash: &Hash,
        att: &AttestationData,
    ) -> Option<HandlerResult> {
        let kept_only = HashMap::new();
        match self
            .judged(&kept_only, |c| self.judge_bound(hash, att, c).err())
            .await
        {
            Ok(refused) => refused,
            Err(e) => Some(crate::ops::process_attestation::store_failure(&e)),
        }
    }

    /// ⛔ **A local create runs §6.3's phase 2 too** (IDENTITY §6: *"local
    /// create_attestation, local supersede_attestation"* are roads
    /// `process_attestation` converges; go `-09-k` §4, G-R09k-2). Phase 1
    /// only, and the arrival pass runs on a merge alone, so a controller cert
    /// of the anchor created or superseded HERE minted no cap until the next
    /// `configure` — under §7.10 a lockout: the renewal left the controller
    /// holding a cap that ends at the first cert's expiry. Refused → the
    /// refusal; accepted → the handle move and the cap effects.
    ///
    /// ⛔ **A side effect that could not read what it acts on is `500
    /// storage_error` / `507`** (step 4), after every cap it could read was
    /// marked; the attestation stays bound, as a refusal leaves it.
    pub(crate) async fn local_create_processed(
        &self,
        hash: &Hash,
        att: &AttestationData,
        author: Option<Hash>,
    ) -> Option<HandlerResult> {
        let kept_only = HashMap::new();
        // The anchor first, with a read that fails (see `process_bound_on`).
        if let Err(e) = self.read_peer_config_on().await {
            return Some(crate::ops::process_attestation::store_failure(&e));
        }
        if let Some(r) = self.local_create_refused(hash, att).await {
            return Some(r);
        }
        let effects = match self
            .follow_handle_if_rotation_on(hash, att, &kept_only)
            .await
        {
            Ok(()) => {
                self.apply_cap_effects_on(hash, att, &kept_only, author)
                    .await
            }
            Err(e) => Err(e),
        };
        effects
            .err()
            .map(|e| crate::ops::process_attestation::store_failure(&e))
    }

    /// Same derivation, for the three identity ops whose `resource` is
    /// **optional** (`process_attestation`, `create_attestation` in embedded
    /// mode). Absent stays absent; present is still `effective[0]` and still
    /// refuses more than one or a lone pattern.
    pub(crate) fn optional_resource_path(
        &self,
        ctx: &HandlerContext,
        what: &str,
    ) -> Result<Option<String>, HandlerResult> {
        entity_handler::optional_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            what,
        )
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for IdentityHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // V7 v7.37 §6.5: signature ingestion runs at the dispatcher's
        // envelope-unwrap step (in core/peer::ingest), not here. By the
        // time the handler body runs, signatures from envelope.included
        // are already persisted + bound at canonical V7 paths.
        // Substrate find_signature_by_signer reads them via tree lookup.
        match ctx.operation.as_str() {
            "configure" => self.handle_configure(ctx).await,
            "create_quorum" => self.handle_create_quorum(ctx).await,
            "create_attestation" => self.handle_create_attestation(ctx).await,
            "supersede_attestation" => self.handle_supersede_attestation(ctx).await,
            "revoke_attestation" => self.handle_revoke_attestation(ctx).await,
            "publish_attestation" => self.handle_publish_attestation(ctx).await,
            "process_attestation" => self.handle_process_attestation(ctx).await,
            other => Ok(error(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown identity op: {}", other),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "identity"
    }

    fn operations(&self) -> &[&str] {
        &[
            "configure",
            "create_quorum",
            "create_attestation",
            "supersede_attestation",
            "revoke_attestation",
            "publish_attestation",
            "process_attestation",
        ]
    }

    /// ⛔ **IDENTITY serves paths its CALLER causes** (item 45), so it declares
    /// a serve bound — without one the bound is the empty own grant and every
    /// `check_derived_path` refuses (go's `06dc70d`; QUORUM's `max_scope`
    /// here, 2026-11-03). Two frames: its own derived paths under the
    /// operations that bind them, and `system/quorum/*` under `system/quorum`
    /// `create` for `create_quorum`. A ceiling, not authority.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        let mut scope = entity_capability::serve_bound_scope(
            &["system/identity"],
            &[
                "create_attestation",
                "supersede_attestation",
                "revoke_attestation",
                "publish_attestation",
            ],
        );
        scope.extend(entity_capability::serve_bound_scope(
            &["system/quorum"],
            &["create"],
        ));
        Some(scope)
    }
}

// §6 — configure — moved to ops/configure.rs

// §6 — create_quorum — moved to ops/create_quorum.rs

// ===========================================================================
// §6 — create_attestation
// ===========================================================================

impl IdentityHandler {
    /// Compute canonical storage path per §5.3 from the attestation's own
    /// properties. Returns `None` for `mode="embedded"`.
    pub(crate) fn compute_storage_path(
        &self,
        att: &AttestationData,
        kind: &str,
        mode_str: Option<&str>,
        contact_id: Option<&Hash>,
    ) -> Result<Option<String>, HandlerError> {
        // Provisional: hash needed for path. Compute by encoding once.
        let entity = att
            .to_entity()
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let att_hash = entity.content_hash;

        match kind {
            KIND_IDENTITY_CERT => {
                let mode = Mode::parse(mode_str.unwrap_or("internal"))
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                // function-mode constraints.
                let function = read_function(att).and_then(Function::parse_optional);
                let sub_controller = matches!(function, Some(Function::Controller))
                    && att.attesting != att.attested
                    && self.attestation_index.get(&att.attesting).is_some();
                if !is_valid_mode_for_function(function, mode, sub_controller) {
                    return Err(HandlerError::Internal(format!(
                        "mode {} not valid for function {:?}",
                        mode.as_str(),
                        function
                    )));
                }
                Ok(
                    canonical_cert_path(mode, contact_id, &att_hash)
                        .map(|bare| self.qualify(&bare)),
                )
            }
            KIND_IDENTITY_ROTATION_HANDOFF
            | KIND_IDENTITY_ROTATION_RECOVERY
            | KIND_IDENTITY_RETIREMENT => {
                // Same audience tier as target cert.
                let target_hash = att
                    .properties
                    .iter()
                    .find_map(|(k, v)| {
                        if k.as_text() == Some("target_cert") {
                            v.as_bytes()
                        } else {
                            None
                        }
                    })
                    .and_then(|b| Hash::from_bytes(b).ok())
                    .ok_or_else(|| HandlerError::Internal("missing target_cert".into()))?;
                let mut target = self
                    .attestation_index
                    .get(&target_hash)
                    .ok_or_else(|| HandlerError::Internal("target_cert not indexed".into()))?;
                // ⛔ **A rotation has no `mode`; its tier is its cert's** —
                // follow `target_cert` through handoffs and recoveries to the
                // cert (go `-11-05-d` §2 shape 3, its reading of a §5.3 that is
                // silent; `SPEC-AMBIGUITIES.md`). This read the handoff's own
                // `mode`, so a recovery or retirement OF A HANDOFF — the shape
                // items 55 and 60 bind — failed here as an internal error.
                for _ in 0..entity_attestation::DEFAULT_MAX_DEPTH {
                    if !matches!(
                        target.kind(),
                        Some(KIND_IDENTITY_ROTATION_HANDOFF | KIND_IDENTITY_ROTATION_RECOVERY)
                    ) {
                        break;
                    }
                    let Some(next) = target
                        .properties
                        .iter()
                        .find_map(|(k, v)| {
                            (k.as_text() == Some("target_cert")).then(|| v.as_bytes())
                        })
                        .flatten()
                        .and_then(|b| Hash::from_bytes(b).ok())
                        .and_then(|h| self.attestation_index.get(&h))
                    else {
                        break;
                    };
                    target = next;
                }
                let target_mode = read_mode(&target)
                    .ok_or_else(|| HandlerError::Internal("target cert missing mode".into()))?;
                let target_mode_enum =
                    Mode::parse(target_mode).map_err(|e| HandlerError::Internal(e.to_string()))?;
                let target_contact_id = target
                    .properties
                    .iter()
                    .find_map(|(k, v)| {
                        if k.as_text() == Some("contact_id") {
                            v.as_bytes()
                        } else {
                            None
                        }
                    })
                    .and_then(|b| Hash::from_bytes(b).ok());
                Ok(crate::paths::same_tier_path(
                    target_mode_enum,
                    target_contact_id.as_ref(),
                    &att_hash,
                )
                .map(|bare| self.qualify(&bare)))
            }
            _ => Ok(None),
        }
    }
}

// §6 — supersede_attestation — moved to ops/supersede_attestation.rs

// §6 — revoke_attestation — moved to ops/revoke_attestation.rs

// §6 — publish_attestation — moved to ops/publish_attestation.rs

// §6 — process_attestation — moved to ops/process_attestation.rs

// PI-13 cap-revocation helper (used by revoke_attestation + retirement processing).
impl IdentityHandler {
    /// PI-13 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-13, Rev 3):
    /// cascade-by-default cap cleanup on controller revocation — **writes a
    /// revocation marker** (S-7) for every controller cap whose `grantee` is
    /// the revoked controller's `attested`.
    ///
    /// ⛔ **Every cap this peer GRANTED, through rule 1's index, not only the
    /// one a slot binds** (repair set §7.9 rule 2, cut E E-2). This walked
    /// `peer-to-controller/*`, so two configures that each minted for C left
    /// K1 unbound and unmarked, and revoking C's cert marked K1′ only
    /// (`r79_revoking_the_controller_marks_every_cap_it_was_granted`). The
    /// slots are still walked, for a cap bound there and never indexed, and a
    /// slot whose cap is marked is unbound. The markers written here can end
    /// a record minted under one of these caps, so §7.6 item 4's cascade runs
    /// after.
    ///
    /// Convergence framing: this is the local-peer ideal-state cleanup.
    /// Other peers cascade when the revocation arrives via sync.
    ///
    /// ⛔ **A cap this sweep cannot read is reported, never passed by**
    /// (§6.7.6 item 3; PLAN-2026-11-18-a step 4). The grantee was read with
    /// `get`, so an unreadable cap was *not the revoked key's*: left unmarked,
    /// live, and the sweep answered as complete. Now every cap that CAN be
    /// read is judged and marked, and the `Err` names the rest — a handler
    /// answers it `500 storage_error` / `507`, a consumer halts with it.
    pub(crate) async fn revoke_peer_to_controller_cap_on(
        &self,
        controller_attested: &Hash,
    ) -> Result<(), entity_store::StoreError> {
        let mut unfinished = Unfinished::default();
        match self.granted_controller_caps_on().await {
            Ok(granted) => {
                for g in granted {
                    match self.granted_cap_grantee_on(&g.cap).await {
                        Ok(Some(k)) if k == *controller_attested => {
                            if let Err(e) = self.retire_granted_cap_on(&g).await {
                                unfinished.note(format!("the marker for cap {}", g.cap), e);
                            }
                        }
                        Ok(_) => {}
                        Err(e) => unfinished.note(format!("granted cap {}", g.cap), e),
                    }
                }
            }
            Err(e) => unfinished.note("the granted-controller-cap index", e),
        }
        let prefix = self.qualify("system/capability/grants/identity/peer-to-controller/");
        match self.listing_on(&prefix).await {
            Ok(slots) => {
                for entry in slots {
                    let token = match self.body_on(&entry.hash).await {
                        Ok(Some(e)) => entity_capability::CapabilityToken::from_entity(&e).ok(),
                        Ok(None) => None,
                        Err(e) => {
                            unfinished.note(format!("the cap bound at {}", entry.path), e);
                            continue;
                        }
                    };
                    let Some(token) = token else { continue };
                    if token.grantee != *controller_attested {
                        continue;
                    }
                    // ⛔ **S-7: the cascade writes a MARKER `[MUST]`.**
                    // Unbinding the path alone revokes nothing
                    // (`entity-core-go` `-06-g` §2.1) — so the slot is unbound
                    // only once the marker landed.
                    let done = match self.mark_controller_cap_on(&entry.hash).await {
                        Ok(()) => self.unbind_on(&entry.path).await,
                        Err(e) => Err(e),
                    };
                    if let Err(e) = done {
                        unfinished.note(format!("the cap bound at {}", entry.path), e);
                    }
                    // ⚠ **The signature is NOT unbound** (S-7's `unregister`
                    // ruling: a signature is not authority, and an orphaned
                    // one is harmless).
                }
            }
            Err(e) => unfinished.note("the peer-to-controller slots", e),
        }
        unfinished.absorb(self.cascade_peer_config_link_on().await);
        unfinished.finish("identity: the §6.4 controller-cap cascade")
    }
}

// ===========================================================================
// PI-5 — Controller-events stream
// ===========================================================================

impl IdentityHandler {
    /// PI-5 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-5, Rev 3): emit a
    /// controller-event entity at
    /// `system/identity/events/{ts_ms}/{handler_id}/{att_hash}/{event_hash}`.
    /// `event_subkind` discriminates retention: `"recovery_signal"` events
    /// MUST NOT be pruned until cleared; `"failure_observation"` events
    /// have impl-defined retention.
    ///
    /// Best-effort: emission failures (encode/store/bind) are logged and
    /// silently ignored — the event stream is observability/recovery, not
    /// load-bearing for the dispatching op's success.
    #[allow(clippy::too_many_arguments)] // the event's six fields, and its road
    pub(crate) async fn emit_controller_event_on(
        &self,
        event_subkind: &str,
        handler_id: &str,
        attestation_hash: &Hash,
        attestation_kind: &str,
        error_code: &str,
        error_detail: &str,
    ) {
        let timestamp_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let data = to_ecf(&Value::Map(vec![
            (
                text("attestation_hash"),
                Value::Bytes(attestation_hash.to_bytes().to_vec()),
            ),
            (text("attestation_kind"), text(attestation_kind)),
            (text("error_code"), text(error_code)),
            (text("error_detail"), text(error_detail)),
            (text("event_subkind"), text(event_subkind)),
            (text("handler_id"), text(handler_id)),
            (
                text("timestamp_ms"),
                entity_ecf::integer(timestamp_ms as i64),
            ),
        ]));
        let entity = match Entity::new(entity_types::TYPE_IDENTITY_EVENT, data) {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("emit_controller_event: encode failed: {}", e);
                return;
            }
        };
        let event_hash = entity.content_hash;
        if let Err(e) = self.content_store.put(entity) {
            tracing::warn!("emit_controller_event: store failed: {}", e);
            return;
        }
        let path = self.qualify(&path_identity_event(
            timestamp_ms,
            handler_id,
            attestation_hash,
            &event_hash,
        ));
        if let Err(e) = self.bind_on(&path, event_hash).await {
            tracing::warn!("emit_controller_event: bind failed: {}", e);
        }
    }
}

// ===========================================================================
// Cap issuance helper
// ===========================================================================

impl IdentityHandler {
    /// ⛔ **A ROOT, so §7 rev 10's seam clause reaches it** — and this one is
    /// not on go's list of five doors, because go's identity cascade does not
    /// take its grants from the caller. Ours does: `configure`'s
    /// `controller_grants` is a params field, and `process_attestation` reads
    /// back what `configure` stored. A root this peer signs, granting
    /// caller-written grants to a third party, is the shape the clause is
    /// about however well-attested the grantee is.
    ///
    /// `author` is the party whose authority wrote these grants. Absent — a
    /// cascade with nobody to attribute — fails closed.
    ///
    /// ⛔ **This peer's grant to its controller: no `parent`, no `minted_under`,
    /// and `expires_at` no later than `peer_config`'s** (repair set §7.6 rule 2).
    /// A cap carrying either link is refused at every presentation (§5.2 step 3,
    /// B C-10), and the controller presents it; the caller's authority bounds it
    /// through the record instead, which every mint checks.
    ///
    /// ⛔ **Every write here waits and every read fails as an error**
    /// (PLAN-2026-11-18-a step 4): the mint loop's index and marker reads, the
    /// issuance record, the keep of its signature and the two binds. A read
    /// that failed was *no cap under another link* / *not marked*, which
    /// could re-mint a cap this peer marked (the lockout §7.9 rule 4 closes).
    pub(crate) async fn issue_peer_to_controller_cap_on(
        &self,
        controller_peer: &Hash,
        grants: &[GrantEntry],
        author: Option<Hash>,
        expires_at: Option<u64>,
        link: Option<Hash>,
    ) -> Result<Hash, IssueFailure> {
        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        // ⛔ **No seam strip (revision 11 withdrew the rule).** This was the
        // fifth door — a root whose grants arrive as a **params field**
        // (`controller_grants`), which go turned out to have as well.
        //
        // ⚠ **The door is still a door; only the rule fencing it is gone.**
        // S-15 names this exact mint — revision 14 §3, *"`EXTENSION-IDENTITY`
        // §6.0a (`controller_grants` ⊆ the caller's capability)"* — so what
        // bounds it now is the **caller's presented capability**, which is
        // built below rather than here.
        let grants = grants.to_vec();
        let _ = &author;
        let mut cap_token = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(self.identity_hash),
            grantee: *controller_peer,
            parent: None,
            created_at: now_ms,
            expires_at,
            not_before: None,
            delegation_caveats: None,
            // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
            nonce: Some(entity_capability::Nonce::fresh()),
        };
        // ⛔ **A cap this peer binds carries no marker, and one cap belongs to
        // one link** (repair set §7.9 rule 4; go `-09-g` §3). `created_at` is
        // the mint time in ms, so a same-terms mint inside one millisecond
        // reproduces bytes: a cap this peer MARKED (the re-mint lockout, live
        // here) or one indexed under ANOTHER link (one cap under two records,
        // so revoking either ends both — 26 of 40 back-to-back pairs here).
        // Either takes a later `created_at`. The same link's own cap is
        // reused: those bytes ARE that grant.
        let granted = self
            .granted_controller_caps_on()
            .await
            .map_err(IssueFailure::Store)?;
        let cap_entity = loop {
            let e = cap_token
                .to_entity()
                .map_err(|e| IssueFailure::Refused(e.to_string()))?;
            let taken = self
                .cap_marked_on(&e.content_hash)
                .await
                .map_err(IssueFailure::Store)?
                || granted
                    .iter()
                    .any(|g| g.cap == e.content_hash && g.link != link);
            if !taken {
                break e;
            }
            cap_token.created_at += 1;
        };
        // ⛔ -K §5.1 (companion: IDENTITY §6.0a): the controller cap is a root
        // this peer signs and the controller presents back here, so its
        // issuance record is written before it is bound where the controller
        // reads it. The record holds the token in the content store too.
        let pipeline = self.pipeline.clone();
        entity_handler::record_issuance_async(
            &self.local_peer_id,
            &cap_entity,
            self.content_store.as_ref(),
            pipeline.as_ref(),
        )
        .await
        .map_err(IssueFailure::Store)?;
        let cap_hash = cap_entity.content_hash;
        let sig_bytes = self.keypair.sign(&cap_entity.content_hash.to_bytes());
        let sig_data = to_ecf(&Value::Map(vec![
            (text("signature"), Value::Bytes(sig_bytes)),
            (
                text("signer"),
                Value::Bytes(self.identity_hash.to_bytes().to_vec()),
            ),
            (
                text("target"),
                Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
            ),
        ]));
        let sig_entity = Entity::new(TYPE_SIGNATURE, sig_data)
            .map_err(|e| IssueFailure::Refused(e.to_string()))?;
        // R-13 (cross-impl spec, Round 7): bind at the
        // controller-keyed canonical path per Go's
        // `ext/identity/paths.go::localPeerToControllerCapPath`. Pre-R-13
        // Rust used `system/capability/grants/controller/{hex}` — a
        // divergent prefix that broke the Acme test driver's lookup
        // and the multi-controller addressability story (§11.6 deps on
        // per-controller cap-keyed-by-controller-hash for assign-under-cap
        // chains). One cap per live controller, keyed by the controller's
        // identity content_hash (= cert.attested).
        let cap_path = self.qualify(&format!(
            "system/capability/grants/identity/peer-to-controller/{}",
            entity_attestation::hex_segment(controller_peer)
        ));
        // EXTENSION-IDENTITY v3.6 (I-7): the granter's self-signature at the
        // V7 invariant pointer `/{granter_peer_id}/system/signature/{hex}` —
        // ⛔ **through `keep`** (post-`0.8.3.30` C §2 item 3c; companion item
        // 6: an extension stores a signature at a pointer only through `keep`,
        // its own included). This was a raw `location_index.set` at a
        // `format!`-built path, which `signature_bind_sites.rs`'s detector
        // could not see.
        //
        // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6): kept
        // BEFORE the cap binds, the cap held until then by `window`; the
        // binding below then holds it. Bound first, the cap was reachable at
        // its path before its signature was.
        let identity = self
            .keypair
            .peer_entity()
            .map_err(|e| IssueFailure::Refused(e.to_string()))?;
        let window = entity_store::Retentions::new();
        let (kept, _effect) = entity_handler::keep_ahead_async(
            &sig_entity,
            &identity,
            self.content_store.as_ref(),
            pipeline.as_ref(),
            &window,
            entity_store::EmitContext::default(),
        )
        .await;
        kept.map_err(|r| {
            let message = format!(
                "peer-to-controller cap signature was not kept: {}",
                r.message()
            );
            // A keep the STORE could not do is the store's failure, not a
            // refusal of the cap (its pair is `500` / `507`).
            match r {
                entity_handler::KeepRefusal::Storage { status, .. } => {
                    IssueFailure::Store(if status == entity_handler::STATUS_INSUFFICIENT_STORAGE {
                        entity_store::StoreError::Full(message)
                    } else {
                        entity_store::StoreError::Internal(message)
                    })
                }
                _ => IssueFailure::Refused(message),
            }
        })?;
        // Rule 1 names the cap BEFORE the slot binds it: a cap reachable at
        // its slot and absent from the index is one no cascade can find.
        self.bind_on(&self.granted_cap_path(link.as_ref(), &cap_hash), cap_hash)
            .await
            .map_err(IssueFailure::Store)?;
        self.bind_on(&cap_path, cap_hash)
            .await
            .map_err(IssueFailure::Store)?;
        Ok(cap_hash)
    }
}

/// Why a controller cap was not issued: the store could not do a read or a
/// write (`500` / `507` where a handler answers it), or the mint itself was
/// refused.
#[derive(Debug)]
pub(crate) enum IssueFailure {
    Store(entity_store::StoreError),
    Refused(String),
}

impl std::fmt::Display for IssueFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IssueFailure::Store(e) => write!(f, "{e}"),
            IssueFailure::Refused(m) => f.write_str(m),
        }
    }
}

// ===========================================================================
// Result + error helpers
// ===========================================================================

pub(crate) fn error(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, error_entity(code, message))
}

/// Empty-payload result with the spec-pinned `system/protocol/status` envelope
/// type. Used for ops whose result schema is a bare status (e.g.,
/// `revoke_attestation` per EXTENSION-IDENTITY §6 — `revoke-attestation-result`
/// is defined as an empty payload, so the generic `system/protocol/status`
/// is the right envelope type for it).
pub(crate) fn status_ok() -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_PROTOCOL_STATUS,
        to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// Build a typed result entity carrying a single hash field. R-2
/// (cross-impl spec): result envelopes MUST use the
/// spec-pinned per-op result type per V7 §3.4, NOT the generic
/// `system/protocol/status`.
pub(crate) fn typed_single_hash_result(
    result_type: &str,
    field: &str,
    hash: Hash,
) -> HandlerResult {
    let result = Entity::new(
        result_type,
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

/// `system/identity/create-quorum-result` per V7 §3.4.
pub(crate) fn create_quorum_result(quorum_id: Hash) -> HandlerResult {
    typed_single_hash_result(
        entity_types::TYPE_IDENTITY_CREATE_QUORUM_RESULT,
        "quorum_id",
        quorum_id,
    )
}

/// `system/identity/create-attestation-result` per V7 §3.4. Regular shape:
/// `{attestation_hash, storage_path?}`.
pub(crate) fn create_attestation_result(
    att_hash: Hash,
    storage_path: Option<&str>,
) -> HandlerResult {
    let mut fields: Vec<(Value, Value)> = vec![(
        text("attestation_hash"),
        Value::Bytes(att_hash.to_bytes().to_vec()),
    )];
    if let Some(p) = storage_path {
        fields.push((text("storage_path"), text(p)));
    }
    let result = Entity::new(
        entity_types::TYPE_IDENTITY_CREATE_ATTESTATION_RESULT,
        to_ecf(&Value::Map(fields)),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// R-6 (cross-impl spec): embedded-mode result. Returns the
/// AttestationData inline under `embedded_attestation` so the caller can
/// embed it in a cap envelope or otherwise propagate it without
/// re-encoding. Per Go's reference shape (`IdentityCreateAttestationResultData`
/// with `cbor:"omitempty"` on the hash field): `attestation_hash` is omitted
/// in embedded mode — the hash field's presence is the wire signal for
/// "the handler bound this in the tree." `embedded_data` MUST be the bytes
/// produced by `AttestationData::to_entity().data` so the inline payload's
/// byte shape matches the substrate's canonical encoding.
pub(crate) fn create_attestation_result_embedded(embedded_data: &[u8]) -> HandlerResult {
    // Decode the canonical AttestationData ECF bytes into a CBOR Value so
    // the result envelope's `embedded_attestation` field is a sub-map (not
    // a bytes blob). Decoding is faithful to the original encoding because
    // ECF + ciborium round-trip is value-preserving.
    let inline: ciborium::Value =
        ciborium::from_reader(embedded_data).expect("AttestationData ECF must decode");
    let result = Entity::new(
        entity_types::TYPE_IDENTITY_CREATE_ATTESTATION_RESULT,
        to_ecf(&Value::Map(vec![(text("embedded_attestation"), inline)])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// `system/identity/supersede-attestation-result` per V7 §3.4. Same payload
/// shape as create-attestation-result; distinct type tag for SDK dispatch.
pub(crate) fn supersede_attestation_result(
    att_hash: Hash,
    storage_path: Option<&str>,
) -> HandlerResult {
    let mut fields: Vec<(Value, Value)> = vec![(
        text("attestation_hash"),
        Value::Bytes(att_hash.to_bytes().to_vec()),
    )];
    if let Some(p) = storage_path {
        fields.push((text("storage_path"), text(p)));
    }
    let result = Entity::new(
        entity_types::TYPE_IDENTITY_SUPERSEDE_ATTESTATION_RESULT,
        to_ecf(&Value::Map(fields)),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// `system/identity/publish-attestation-result` per V7 §3.4.
///
/// R-9 (cross-impl spec): the destination-path field is
/// `new_path` (not `storage_path`). Pre-R-9 Rust emitted `storage_path`,
/// causing Go's `IdentityPublishAttestationResultData.NewPath` to decode
/// to empty. The publish op is the path-move primitive; `new_path` is the
/// post-move canonical destination and is the entire return-value point.
pub(crate) fn publish_attestation_result(att_hash: Hash, new_path: &str) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_IDENTITY_PUBLISH_ATTESTATION_RESULT,
        to_ecf(&Value::Map(vec![
            (
                text("attestation_hash"),
                Value::Bytes(att_hash.to_bytes().to_vec()),
            ),
            (text("new_path"), text(new_path)),
        ])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// `system/identity/revoke-attestation-result` per V7 §3.4 + Go's
/// `core/types/identity.go::IdentityRevokeAttestationResultData`. Carries
/// `revocation_hash` — the content_hash of the newly-minted revocation
/// attestation entity. R-12' (cross-impl spec, Round 8):
/// pre-R-12' Rust returned an empty map `{}`, which broke Go's test
/// (`revResult.RevocationHash.IsZero()`).
pub(crate) fn revoke_attestation_result(revocation_hash: Hash) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_IDENTITY_REVOKE_ATTESTATION_RESULT,
        to_ecf(&Value::Map(vec![(
            text("revocation_hash"),
            Value::Bytes(revocation_hash.to_bytes().to_vec()),
        )])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

pub(crate) fn configure_result(peer_config_path: &str, issued: &[Hash]) -> HandlerResult {
    let result = Entity::new(
        entity_types::TYPE_IDENTITY_CONFIGURE_RESULT,
        to_ecf(&Value::Map(vec![
            (
                text("local_peer_to_controller_caps"),
                Value::Array(
                    issued
                        .iter()
                        .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                        .collect(),
                ),
            ),
            (text("peer_config_path"), text(peer_config_path)),
        ])),
    )
    .unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: HashMap::new(),
    }
}

/// §3.2 path-as-resource, for the ops whose resource target is a FIXED path the
/// handler computes itself: the caller must name exactly that path.
///
/// The subject is drawn from `effective_targets` (§5.2, 0.8.2.20) rather than
/// `targets.first()`, so `targets:[expected] exclude:[expected]` is the absent
/// case (`path_required`) and not a match — which is the `F68`/`CP-12a` shape:
/// the dispatch check skipped the target, and an equality against
/// `targets[0]` would have said yes.
pub(crate) fn require_resource(
    ctx: &HandlerContext,
    local_peer_id: &str,
    expected: &str,
) -> Result<(), HandlerResult> {
    // `effective_targets` returns the RAW survivor (§5.2, 0.8.2.21) — the
    // target as the caller spelled it. `expected` is a canonical path computed
    // by this peer, so the comparison below canonicalizes the survivor first;
    // without it a peer-relative target that names exactly the right path reads
    // as a `resource_target_mismatch`. The arity above is unaffected: the skip
    // inside `effective_targets` is decided canonically either way.
    let effective: Vec<String> =
        entity_capability::effective_targets(ctx.resource_target.as_ref(), local_peer_id)
            .iter()
            .map(|t| entity_capability::canonicalize(t, local_peer_id))
            .collect();
    if effective.len() > 1 {
        return Err(error(
            STATUS_BAD_REQUEST,
            "ambiguous_resource",
            &format!(
                "expected exactly one resource target ({}), got {}",
                expected,
                effective.len()
            ),
        ));
    }
    match effective.into_iter().next() {
        Some(p) if p == expected => Ok(()),
        Some(p) => Err(error(
            STATUS_BAD_REQUEST,
            "invalid_request",
            &format!("expected {}, got {}", expected, p),
        )),
        None => Err(error(
            STATUS_BAD_REQUEST,
            "path_required",
            "resource.targets[0] required",
        )),
    }
}

// Silence unused-warning until process_attestation full convergence in Phase 7.
#[allow(dead_code)]
const _: fn(&AttestationData) -> Option<&str> = lookup_target_cert_kind;
pub(crate) fn lookup_target_cert_kind(att: &AttestationData) -> Option<&str> {
    let _ = lookup_target_cert as fn(_, _) -> _;
    att.kind()
}

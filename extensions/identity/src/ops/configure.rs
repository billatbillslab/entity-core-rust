//! `system/identity:configure` — installs per-agent local state (peer-config
//! at `system/identity/peer-config`) and issues local-peer→controller caps
//! per the live controller set under `trusts_quorum`. Per EXTENSION-IDENTITY
//! §6 + PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-2 (5-phase ordering).

use std::collections::HashMap;
use std::sync::Arc;

use entity_entity::Entity;
use entity_handler::{
    HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_FORBIDDEN,
    STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
};
use entity_hash::Hash;
use entity_quorum::path_quorum;

use crate::data::{
    decode_bindings, decode_grants, decode_map, field_hash, get_field, PeerConfigData,
};
use crate::handler::{configure_result, error, require_resource, IdentityHandler};
use crate::kinds::KIND_IDENTITY_CERT;
use crate::paths::PATH_PEER_CONFIG;
use crate::validation;
use crate::validation::{identity_verify_cert, read_function, IdentityCtx};

impl IdentityHandler {
    pub(crate) async fn handle_configure(
        &self,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, HandlerError> {
        // PI-2 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-2, Rev 3):
        // 5-phase ordered pseudocode. Phase 1 is purely structural; the
        // binding-controller-liveness check moved from phase 1 to phase 2
        // post-enumeration (Rev 3 phase-ordering fix). Phases execute in
        // order; failure at phase N short-circuits subsequent phases.
        // Empty bindings is a valid configure shape — phase 1 passes;
        // phases 2-4 still execute; phase 5 persists with bindings: [].

        // Resource MUST be system/identity/peer-config (§6).
        let expected = self.qualify(PATH_PEER_CONFIG);
        if let Err(e) = require_resource(ctx, &self.local_peer_id, &expected) {
            return Ok(e);
        }

        // ---------- Phase 1: validate_inputs (structural only) ----------
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let trusts_quorum = match field_hash(&map, "trusts_quorum") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let controller_grants = match decode_grants(get_field(&map, "controller_grants")) {
            Ok(g) => g,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let bindings = match decode_bindings(get_field(&map, "bindings")) {
            Ok(b) => b,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };

        // Quorum existence (structural). ⛔ A binding this peer could not
        // READ is `500`/`507`, never *not in tree* (`404`).
        let quorum_path = self.qualify(&path_quorum(&trusts_quorum));
        match self.location_index.probe(&quorum_path).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(error(
                    STATUS_NOT_FOUND,
                    "quorum_not_found",
                    "trusts_quorum entity not in tree",
                ))
            }
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "identity:configure: the trusted quorum's binding",
                ))
            }
        }

        // Per §6.1 / §10.1, register `identity-resolved` resolver against
        // the quorum hook on configure.
        self.register_identity_resolved_resolver();

        // ⛔ **Phases 1 and 2 are one verdict, read ahead** (step 5 (d1)): a
        // read it needed and could not make is `500 storage_error` / `507`,
        // never a binding that does not verify or a controller that is not
        // live.
        let judged = self
            .judged(&ctx.included, |actx| {
                // Phase 1: per-binding STRUCTURAL validation only — zero-hash,
                // entity-resolves, kind/function shape, signature/topology. Rev 3:
                // does NOT check binding controller liveness here (phase 2).
                for binding in &bindings {
                    self.validate_binding_structural(binding, actx)?;
                }

                // ---------- Phase 2: enumerate_live_controller_certs ----------
                // ⛔ **The holders of `controller` under `trusts_quorum`, defined once**
                // (repair set §7.12 rules 1–2, cut G): the heads of the quorum's
                // rotation roads, found from its roots with `find_attestations_by` and
                // forward through counted handoffs. This was `attesting ==
                // trusts_quorum`, which never sees a handoff, so `configure` after a
                // graceful roll minted for the old key and not the new one.
                let holders = crate::holders::controller_holders(&trusts_quorum, actx);
                // ⛔ **No live controller is not an error** (companion DRAFT 10 item
                // 28; IDENTITY §6.0a). Phase 2's output may be empty; phases 3 and 4
                // then do nothing, and `configure` answers `200` with no caps and
                // persists `peer_config`. With bindings, phase 2's
                // `400 binding_controller_not_live` (below) still applies. This was
                // `404 no_live_controller`, a code no specification defines — so a
                // quorum that revoked its sole controller could not reconfigure.

                // Phase 2 (Rev 3): binding-controller-liveness check FIRST, then
                // binding-cert topology verification. Liveness is the more specific
                // check — if the agent_cert's issuing controller isn't in the live
                // set, surface `binding_controller_not_live` rather than the
                // generic `cert_invalid` topology error.
                for binding in &bindings {
                    self.check_binding_controller_liveness(binding, &holders)?;
                    self.verify_binding_topology(binding, actx)?;
                }
                Ok::<_, HandlerResult>(holders)
            })
            .await;
        let holders = match judged {
            Ok(Ok(holders)) => holders,
            Ok(Err(result)) => return Ok(result),
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "identity:configure: a binding's or a controller's statement",
                ))
            }
        };

        // Phase 3 (`verify_each_controller_cert`, `403 controller_invalid`) is
        // removed: its check is phase 2's filter (companion DRAFT 12 item 36).

        // ⛔ **S-15 RULE 1 — `controller_grants` ⊆ THE CALLER'S PRESENTED
        // CAPABILITY `[MUST]`** (revision 14's S-15, *Extension mints*:
        // *"`EXTENSION-IDENTITY` §6.0a (`controller_grants` ⊆ the caller's
        // capability)"*).
        //
        // ⚠ **This is the mint go cannot have, and we reported that go had it
        // anyway** — in the other shape. Its grants arrive as a **params
        // field**, and the only condition on the controller is that its
        // certificate verifies under a quorum the *caller names*. So on an
        // open-access peer the caller chooses the grants, the grantee, and the
        // quorum that vouches for the grantee. The old seam strip fenced the
        // handler-name axis of that; S-15 fences the authority axis, which is
        // the one that was always the problem.
        //
        // ⛔ **RULES 2 AND 3 REACH THIS MINT THROUGH THE RECORD** (IDENTITY
        // repair set §7.6, ruled 2026-11-07, arch `ROUTING-2026-11-07-b` Q1).
        // `peer_config` is the stored authority: at a caller's request it
        // records `minted_under` and an `expires_at` no later than the
        // presented capability's; the controller cap carries NEITHER `parent`
        // nor `minted_under` (either is refused at its presentation) and
        // expires no later than the record; and every mint that reads the
        // record checks its link (`apply_cap_effects`). The bound sits here, at
        // §6.0a phase 3 — after phase 1's `404 quorum_not_found`, which is the
        // text's order.
        if let Some(presented) = ctx.principal_capability.as_ref() {
            let probe = entity_capability::CapabilityToken {
                minted_under: None,
                grants: controller_grants.clone(),
                granter: entity_capability::Granter::Single(self.identity_hash),
                grantee: ctx.author.unwrap_or(self.identity_hash),
                parent: None,
                created_at: 0,
                // Rule 1 only, so the probe matches the presented capability's
                // expiry rather than asserting one: otherwise landed §5.6's
                // nil-vs-finite rule answers this check instead of scope.
                expires_at: presented.expires_at,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            // §5.5a surface 4 (X-12): this peer's frame against the granter's.
            if !entity_capability::mint_within_presented(
                &probe,
                presented,
                &self.local_peer_id,
                &self.identity_hash,
                |h| ctx.included.get(h),
            ) {
                return Ok(error(
                    STATUS_FORBIDDEN,
                    "scope_exceeds_authority",
                    "S-15 rule 1: `controller_grants` may not exceed the configurer's \
                     presented capability. The grants, the grantee and the quorum that \
                     vouches for the grantee are all the caller's choice, so the caller's \
                     own authority is the only thing bounding this mint",
                ));
            }
        }

        // §7.6 rule 1 and §6.0f: a caller's `configure` records the link; the
        // peer's own act records neither; and a dispatch with neither a
        // principal nor the peer's own authority is refused, never silently
        // treated as the peer's (S-15's last paragraph, as at capability
        // `configure`).
        let (record_expires_at, record_minted_under) = match ctx.principal_capability.as_ref() {
            Some(presented) => match ctx.capability_hash {
                Some(h) => (presented.expires_at, Some(h)),
                None => {
                    return Ok(error(
                        STATUS_FORBIDDEN,
                        "capability_denied",
                        "IDENTITY repair set §7.6 rule 1: a `configure` at a caller's request \
                         records the presented capability as `peer_config.minted_under`, and \
                         this dispatch names none",
                    ))
                }
            },
            None if ctx.peer_root => (None, None),
            None => {
                return Ok(error(
                    STATUS_FORBIDDEN,
                    "capability_denied",
                    "S-15: a `configure` at a caller's request is bounded by the caller's \
                     presented capability, and this dispatch carries no principal and is not \
                     the peer's own act (§6.0f)",
                ))
            }
        };

        // ⛔ **A record that would be born dead is `403 capability_expired`,
        // and nothing is written** (repair set §7.6, ruled 2026-11-09; core
        // §6.2 rule 2). Dispatch judges the presented capability with clock
        // skew, so one inside the skew window reaches here; this issued its
        // caps and answered 200 over a record no mint could read.
        if let Some(exp) = record_expires_at {
            let now_ms = web_time::SystemTime::now()
                .duration_since(web_time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            if exp <= now_ms {
                return Ok(error(
                    STATUS_FORBIDDEN,
                    "capability_expired",
                    "IDENTITY repair set §7.6: `peer_config.expires_at` would be no later than \
                     its creation — the presented capability has expired",
                ));
            }
        }

        // ---------- Phase 4: issue_local_caps ----------
        // EXTENSION-IDENTITY v3.7 (A.4): MUST issue one local-peer→
        // controller capability per **distinct verified controller**, not
        // per controller-cert / attestation. Multiple controller-certs may
        // attest the same controller identity; without dedupe, N-1 caps
        // orphan at the same canonical path on every ceremony re-run
        // (PERSISTENCE-FEEDBACK Finding 1 Q1). The dedupe key is
        // `cert.attested` (the controller's identity hash) — the same
        // value used as the per-controller cap-path segment.
        let mut issued: Vec<Hash> = Vec::new();
        let mut seen_controllers: std::collections::HashSet<Hash> =
            std::collections::HashSet::new();
        for holder in &holders.heads {
            let cert = &holder.head.1;
            if !seen_controllers.insert(cert.attested) {
                continue;
            }
            // ⛔ **§7.10 amended: no later than the holder's road** — the
            // earliest `expires_at` on each of this key's roads, the latest of
            // those, and a road with none imposes none — as well as no later
            // than the record. A handoff's road includes the cert it rotated.
            let expires_at = holders.cap_expiry(&cert.attested, record_expires_at);
            match self
                .issue_peer_to_controller_cap_on(
                    &cert.attested,
                    &controller_grants,
                    ctx.author,
                    expires_at,
                    record_minted_under,
                )
                .await
            {
                Ok(h) => issued.push(h),
                Err(crate::handler::IssueFailure::Refused(e)) => {
                    return Ok(error(STATUS_BAD_REQUEST, "invalid_request", &e));
                }
                // ⛔ The store could not read or write what the mint needs:
                // `500`/`507`, never `400 invalid_request` (step 4).
                Err(crate::handler::IssueFailure::Store(e)) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "identity:configure: minting the controller cap",
                    ));
                }
            }
        }

        // ---------- Phase 5: register_bindings (persist peer-config) ----------
        let pc = PeerConfigData {
            trusts_quorum,
            controller_grants: controller_grants.clone(),
            bindings: bindings.clone(),
            expires_at: record_expires_at,
            minted_under: record_minted_under,
        };
        let pc_entity = match pc.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_request", &e.to_string())),
        };
        let pc_hash = pc_entity.content_hash;
        if let Err(e) = self.content_store.put(pc_entity.clone()) {
            return Ok(error(STATUS_BAD_REQUEST, "invalid_request", &e.to_string()));
        }
        // ⛔ **Retain, keep, bind, release** for the record's link (§7.6 rule 3
        // reads `minted_under` from DURABLE state, so the caller's chain is
        // kept under the record's retention): the binding's removal or
        // replacement ends it at the commit. The peer's own record keeps none.
        let generation = match record_minted_under {
            Some(leaf) => {
                // The walk's resolver is synchronous, so a link not carried is
                // read with `load` where the walk first misses it, and the walk
                // re-run: the same order (carried, then held). ⛔ A link this
                // peer could not READ is `500`/`507`, never *the chain does not
                // resolve* (`403`).
                let mut held: HashMap<Hash, Entity> = HashMap::new();
                let walked = loop {
                    let missed = std::cell::Cell::new(None);
                    let walk = entity_protocol::collect_authority_chain(&leaf, |h| {
                        let found = ctx.included.get(h).or_else(|| held.get(h)).cloned();
                        if found.is_none() {
                            missed.set(Some(*h));
                        }
                        found
                    });
                    let Some(h) = missed.get().filter(|_| walk.is_err()) else {
                        break walk;
                    };
                    match self.content_store.load(&h).await {
                        Ok(Some(e)) => {
                            held.insert(h, e);
                        }
                        Ok(None) => break walk,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "identity:configure: the presented capability's chain",
                            ))
                        }
                    }
                };
                let chain = match walked {
                    Ok(c) => c.into_iter().map(|(e, _)| e).collect::<Vec<_>>(),
                    Err(e) => {
                        return Ok(error(
                            STATUS_FORBIDDEN,
                            "capability_denied",
                            &format!(
                                "the presented capability's chain does not resolve, so \
                                 peer_config cannot record it (§7.6 rule 1): {e:?}"
                            ),
                        ))
                    }
                };
                let g = self
                    .retentions
                    .begin_bound(&expected, &pc_entity.content_hash.to_string());
                let kept = entity_handler::keep_chain_async(
                    &chain,
                    &ctx.included,
                    g.effect(),
                    self.content_store.as_ref(),
                    self.pipeline.as_ref(),
                    &self.retentions,
                )
                .await;
                let refused = match kept {
                    Err(entity_handler::KeepRefusal::Internal(e)) => Some(error(
                        STATUS_INTERNAL_ERROR,
                        "internal_error",
                        &format!("keep peer_config's chain: {e}"),
                    )),
                    // ⛔ A keep the store could not do is the store's pair,
                    // never a record bound with its link not kept (step 4).
                    Err(r @ entity_handler::KeepRefusal::Storage { .. }) => {
                        let (status, code) = r.status_code();
                        Some(error(
                            status,
                            code,
                            &format!("keep peer_config's chain: {}", r.message()),
                        ))
                    }
                    _ => None,
                };
                if let Some(refused) = refused {
                    if let Err(e) = g
                        .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                        .await
                    {
                        tracing::warn!(error = %e, "configure: the record's retention is left held");
                    }
                    return Ok(refused);
                }
                Some(g)
            }
            None => None,
        };
        // ⛔ **The record binds through the awaited write, and a bind that did
        // not commit is the store's answer** (step 4): `200` with the record
        // unbound left the minted caps' link unrecorded. The retention settles
        // by what the path binds NOW, read with reads that fail (a failed
        // read ends nothing: `settle_loaded`).
        let cascade = self
            .pipeline
            .set_async(&expected, pc_hash, entity_store::EmitContext::default())
            .await;
        let settled = match generation {
            Some(g) => {
                g.settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                    .await
            }
            None => {
                if cascade.binding_committed {
                    self.retentions.settle_bound(&expected, Some(&pc_entity));
                }
                Ok(())
            }
        };
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, "identity:configure: the peer_config")
        {
            return Ok(refused);
        }
        if let Err(e) = settled {
            return Ok(entity_handler::store_refusal_result(
                &e,
                "identity:configure: settling the record's retention",
            ));
        }

        Ok(configure_result(&expected, &issued))
    }

    /// PI-2 phase 1: PURELY STRUCTURAL binding validation. Checks shape
    /// only (zero-hash, entity-resolves, kind/function). No topology
    /// check — that requires the enumerated live controller set and runs
    /// in phase 2 (Rev 3 phase-ordering fix).
    ///
    /// Errors:
    /// - 400 binding_missing_handle_cert / _agent_cert (zero hash)
    /// - 404 binding_cert_not_found (non-zero hash, no entity)
    /// - 400 binding_cert_wrong_kind (kind/function mismatch)
    fn validate_binding_structural(
        &self,
        binding: &crate::data::IdentityBindingData,
        _actx: &validation::IdentityCtx,
    ) -> Result<(), HandlerResult> {
        if binding.handle_cert == Hash::zero() {
            return Err(error(
                STATUS_BAD_REQUEST,
                "binding_missing_handle_cert",
                "binding.handle_cert is required",
            ));
        }
        if binding.agent_cert == Hash::zero() {
            return Err(error(
                STATUS_BAD_REQUEST,
                "binding_missing_agent_cert",
                "binding.agent_cert is required",
            ));
        }
        // Three-key default: handle_cert.function ∈ {controller, identifier};
        // agent_cert.function == agent. Both kind == identity-cert.
        for (label, cert_hash, expected_functions) in [
            (
                "handle_cert",
                &binding.handle_cert,
                &["controller", "identifier"][..],
            ),
            ("agent_cert", &binding.agent_cert, &["agent"][..]),
        ] {
            let cert = match self.attestation_index.get(cert_hash) {
                Some(c) => c,
                None => {
                    return Err(error(
                        STATUS_NOT_FOUND,
                        "binding_cert_not_found",
                        &format!(
                            "{}: attestation entity not in local store or envelope.included",
                            label
                        ),
                    ));
                }
            };
            if cert.kind() != Some(KIND_IDENTITY_CERT) {
                return Err(error(
                    STATUS_BAD_REQUEST,
                    "binding_cert_wrong_kind",
                    &format!(
                        "{}: expected kind=identity-cert, got {:?}",
                        label,
                        cert.kind()
                    ),
                ));
            }
            let function = read_function(&cert);
            if !expected_functions.iter().any(|f| function == Some(f)) {
                return Err(error(
                    STATUS_BAD_REQUEST,
                    "binding_cert_wrong_kind",
                    &format!(
                        "{}: expected function ∈ {:?}, got {:?}",
                        label, expected_functions, function
                    ),
                ));
            }
        }
        Ok(())
    }

    /// PI-2 phase 2 (Rev 3): binding-cert topology + controller-liveness
    /// verification. Runs AFTER `enumerate_live_controller_certs` so we
    /// can verify each binding cert's authority chain AND check that the
    /// agent_cert chains under a live controller. Phase 1 stays purely
    /// structural; phase 2 does the authority work that needs the live set.
    fn verify_binding_topology(
        &self,
        binding: &crate::data::IdentityBindingData,
        actx: &validation::IdentityCtx,
    ) -> Result<(), HandlerResult> {
        for (label, cert_hash) in [
            ("handle_cert", &binding.handle_cert),
            ("agent_cert", &binding.agent_cert),
        ] {
            let cert = match self.attestation_index.get(cert_hash) {
                Some(c) => c,
                None => {
                    return Err(error(
                        STATUS_BAD_REQUEST,
                        "binding_controller_not_live",
                        &format!("{} disappeared during configure", label),
                    ));
                }
            };
            if let Err(e) = identity_verify_cert(cert_hash, &cert, actx) {
                return Err(error(
                    STATUS_FORBIDDEN,
                    "capability_denied",
                    &format!("{}: {}", label, e),
                ));
            }
        }
        Ok(())
    }

    /// PI-2 phase 2 (Rev 3): binding-controller-liveness check. The agent
    /// cert's `attesting` is its issuing controller's key, and that key MUST
    /// be on one of `trusts_quorum`'s rotation roads (`binding_controller_not_live`
    /// otherwise). Prevents bindings to retired or non-existent controllers.
    ///
    /// ⚠ **A head OR a link** (repair set §7.12; §4.3): a handoff leaves the
    /// certs its old key signed verifying through the cert it rotated, so an
    /// agent cert that key issued is still bound to a live controller's road.
    ///
    /// Error: 400 binding_controller_not_live
    fn check_binding_controller_liveness(
        &self,
        binding: &crate::data::IdentityBindingData,
        holders: &crate::holders::Roads,
    ) -> Result<(), HandlerResult> {
        let agent_cert = match self.attestation_index.get(&binding.agent_cert) {
            Some(c) => c,
            // Phase 1 already 404'd this case; here we'd only reach this
            // if the index changed mid-flight. Fail-closed.
            None => {
                return Err(error(
                    STATUS_BAD_REQUEST,
                    "binding_controller_not_live",
                    "agent_cert disappeared from index during configure",
                ));
            }
        };
        let issuer_identity = agent_cert.attesting;
        if !holders.on_road(&issuer_identity) {
            return Err(error(
                STATUS_BAD_REQUEST,
                "binding_controller_not_live",
                &format!(
                    "binding.agent_cert.attesting ({:?}) does not resolve to the attested of any live controller cert",
                    issuer_identity
                ),
            ));
        }
        Ok(())
    }

    pub(crate) fn register_identity_resolved_resolver(&self) {
        let attestation_index = self.attestation_index.clone();
        let resolver_registry = self.resolver_registry.clone();
        let signer_set_cache = self.signer_set_cache.clone();
        let local_peer_id = self.local_peer_id.clone();
        let resolver: entity_quorum::ResolverFn = Arc::new(move |identity_ref, rctx| {
            // identity_ref is interpreted as a quorum_id (canonical handle
            // for an identity in `identity-resolved` mode per §6.1).
            // Per IDENTITY-2 (spec v1.1): track depth + cycle. The walk
            // here is single-hop (cert chain → controller), so we don't
            // recurse — but we still register entry to support callers
            // composing identity-resolved chains via multiple quorums.
            rctx.enter(*identity_ref)?;
            let included: HashMap<Hash, Entity> = HashMap::new();
            let ctx = IdentityCtx {
                attestation_index: &attestation_index,
                reads: rctx.reads,
                location_index: rctx.location_index,
                included: &included,
                resolver_registry: &resolver_registry,
                signer_set_cache: &signer_set_cache,
                local_peer_id: &local_peer_id,
            };
            crate::validation::walk_cert_chain_to_current_controller(identity_ref, &ctx)
                .map(|(_, cert)| cert.attested)
                .ok_or(entity_quorum::ResolverError::Unresolved)
        });
        // PR-6: register may return RegisterError::AlreadyRegistered if a
        // different resolver was previously registered for `identity-resolved`.
        // Idempotent re-registration of the same Arc is a no-op success.
        // For install-time registration, log+ignore — the only legitimate
        // collision is a second IdentityHandler instance with a fresh resolver
        // closure (in which case the first one stays bound, fail-closed).
        if let Err(e) = self
            .resolver_registry
            .register("identity-resolved", resolver)
        {
            tracing::warn!("identity-resolved resolver already registered: {}", e);
        }
    }
}

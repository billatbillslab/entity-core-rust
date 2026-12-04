//! `system/identity:process_attestation` — validates an attestation and
//! dispatches kind-keyed side effects (cap issuance, cap revocation,
//! handle-cache update). Per EXTENSION-IDENTITY §6.3.

use entity_attestation::AttestationData;
use entity_handler::{
    HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_NOT_FOUND,
};
use entity_hash::Hash;

use crate::data::PeerConfigData;
use crate::handler::{error, status_ok, IdentityHandler};
use crate::kinds::{
    KIND_IDENTITY_CERT, KIND_IDENTITY_RETIREMENT, KIND_IDENTITY_ROTATION_HANDOFF,
    KIND_IDENTITY_ROTATION_RECOVERY,
};
use crate::lifecycle::{self, LifecycleRefusal};
use crate::paths::{path_contact_quorum_publish, PATH_PEER_CONFIG};
use crate::validation::{identity_confers_function, identity_verify_cert, read_function};

impl IdentityHandler {
    pub(crate) async fn handle_process_attestation(
        &self,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, HandlerError> {
        // §6.3 algorithm (per spec v3.3 / SI-10):
        //   Phase 1 — validate via identity_verify_cert, then whether THIS
        //             reader applies it (companion DRAFT 15 item 55)
        //   Phase 2a — NOT here: an invoked op unbinds nothing (item 59)
        //   Phase 2b — on success, dispatch side effects in deterministic order
        //   Phase 3 — quorum-publish cache seeding (separate from kind dispatch)
        //
        // ⛔ **The request is the stored path, and params carry nothing**
        // (companion DRAFT 16 item 59; §6's table, *"attestation's stored
        // path"*). This required `params.attestation_hash`, which is not part
        // of the request — so every caller sending the path alone, go's rows
        // among them, was refused `400 invalid_params`. A params field naming
        // the attestation is ignored, as any unknown field is.
        let path =
            match self.resource_path(ctx, "process_attestation (the attestation's stored path)") {
                Ok(p) => p,
                Err(e) => return Ok(e),
            };
        let Some(attestation_hash) = self.location_index.get(&path) else {
            return Ok(error(
                STATUS_NOT_FOUND,
                CODE_ATTESTATION_NOT_FOUND,
                "nothing is bound at the path",
            ));
        };
        let actx = self.ctx(&ctx.included);
        let Some(att) = lifecycle::find_attestation(&attestation_hash, &actx) else {
            return Ok(error(
                STATUS_BAD_REQUEST,
                CODE_INVALID_REQUEST,
                "the entity bound at the path is not an attestation",
            ));
        };
        Ok(self.process_bound(&attestation_hash, &att, &actx, ctx.author))
    }

    /// ⛔ **§6.3 over a statement a caller names, on the INVOKED road.** Its
    /// parts — [`Self::judge_bound`], [`Self::follow_handle_if_rotation`],
    /// [`Self::apply_cap_effects`] — are the arrival pass's too
    /// ([`crate::arrival`]), so the rule is stated once; the arrival pass
    /// orders them to a fixed point over a whole merge (repair set §7.2) and
    /// alone unbinds (phase 2a).
    pub(crate) fn process_bound(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        actx: &crate::validation::IdentityCtx,
        author: Option<Hash>,
    ) -> HandlerResult {
        // ⛔ A quorum-publish seeds the contacts cache only as its handle's
        // quorum's head, signed by the handle (companion DRAFT 14 item 46,
        // DRAFT 15 item 54, `seed_contacts_cache`).
        let kind = att.kind().unwrap_or("");
        if kind == entity_quorum::KIND_QUORUM_PUBLISH {
            self.seed_contacts_cache(&att.attesting);
            return status_ok();
        }

        // Phase 1. ⛔ **A statement that does not verify is the request's
        // fault, not an authorization verdict: `400 attestation_not_verified`**
        // (companion DRAFT 15 item 52), one code for `identity_verify_cert`,
        // §9.4 and item 55 alike. This answered `400 invalid_request` with the
        // verifier's reason, and §9.4 a distinguishing message — which told a
        // caller whether this contact holds an anchor for the handle.
        //
        // ⛔ **Phase 2a's fail-closed unbind is for an ARRIVAL only**
        // (companion DRAFT 17 item 59, `SA-PY-112`; landed §6.3 *"applies to
        // attestations arriving via cross-peer sync"*). A path a caller names
        // is already bound — by an arrival, or by a local create item 52 keeps
        // — and removing it is a write the op's grant does not give. Both arms
        // below unbound on the invoked road, so any caller granted the op
        // deleted a kept create waiting for its signatures (item 49's window).
        if let Err(r) = self.judge_bound(attestation_hash, att, actx) {
            return r;
        }
        self.follow_handle_if_rotation(attestation_hash, att, actx);
        self.apply_cap_effects(attestation_hash, att, actx, author);
        status_ok()
    }

    /// ⛔ **§6.3 phase 1 — ONE statement of it, for every road**: a local
    /// create ([`Self::local_create_refused`]), an invoked
    /// `process_attestation`, and a sync arrival ([`crate::arrival`]).
    /// `identity_verify_cert`, then whether THIS reader applies it (item 55;
    /// §9.4), then §9.2's confinement. The refusal is the wire answer; nothing
    /// is written.
    pub(crate) fn judge_bound(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        actx: &crate::validation::IdentityCtx,
    ) -> Result<(), HandlerResult> {
        if let Err(e) = identity_verify_cert(attestation_hash, att, actx) {
            return Err(error(
                STATUS_BAD_REQUEST,
                CODE_ATTESTATION_NOT_VERIFIED,
                &e.to_string(),
            ));
        }
        // ⛔ **And it is applied only where this reader's own anchor is its
        // quorum** (item 55; §9.4 for a contact's recovery, items 46, 49, 50,
        // 58). Q′'s retirement of the victim's controller cert verified over
        // Q′'s own set, and the arm below revoked the victim's cap.
        if let Err(r) = lifecycle::lifecycle_applies(attestation_hash, att, actx) {
            return Err(lifecycle_refusal(&r));
        }
        // ⛔ **§9.2: a public statement no controller that is not the handle
        // signs** (repair set §7.1; `crate::confinement`).
        crate::confinement::confinement_applies(attestation_hash, att, actx)
            .map_err(|r| lifecycle_refusal(&r))
    }

    /// Phase 2b's ONE side effect another statement's verdict reads: a
    /// handoff's or recovery's contacts-entry move (item 54). Split from
    /// [`Self::apply_cap_effects`] so the arrival pass can run it as a
    /// statement is accepted and judge again (repair set §7.2).
    pub(crate) fn follow_handle_if_rotation(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        actx: &crate::validation::IdentityCtx,
    ) {
        if matches!(
            att.kind(),
            Some(KIND_IDENTITY_ROTATION_HANDOFF | KIND_IDENTITY_ROTATION_RECOVERY)
        ) {
            self.follow_handle(attestation_hash, att, actx);
        }
    }

    /// Phase 2b's cap side effects, which no identity verdict reads.
    pub(crate) fn apply_cap_effects(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        actx: &crate::validation::IdentityCtx,
        author: Option<Hash>,
    ) {
        let kind = att.kind().unwrap_or("");
        // PI-5 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-5, Rev 3):
        // Phase 2 — dispatch side-effect handlers per (kind, function).
        // Each handler runs independently; failures MUST NOT propagate
        // or affect other handlers' execution. Phase-3 emits a
        // failure-observation event for each handler error (v2 scope:
        // failure-only emission — no informational success events).
        match kind {
            KIND_IDENTITY_CERT => {
                // ⛔ **Only a controller of THIS agent's quorum gets this
                // agent's cap** (§5's `resolve_controller_for_grants`:
                // *"trusted_quorum = peer_config.trusts_quorum; return the cert
                // that terminates at the quorum"*). Phase 1 verifies a cert over
                // its OWN quorum, so Q′'s controller cert verified here and was
                // minted this agent's peer→controller cap — item 55's door on
                // the grant side, and the arrival road would have opened it to
                // every sync.
                if read_function(att) == Some("controller")
                    && lifecycle::agent_anchor(actx) == Some(att.attesting)
                {
                    let handler_id = "maybe_issue_local_controller_cap";
                    // ⛔ **Repair set §7.6 rule 3: this mint reads the record, so
                    // it checks the record's link.** A `peer_config` a caller
                    // wrote outlives the caller's authority; minting from it as
                    // the peer's own act after that authority ended is the road
                    // py named. A dead record still matches and mints nothing.
                    if let Some(pc) = self.read_peer_config() {
                        if !self.peer_config_live(&pc) {
                            self.emit_controller_event(
                                "failure_observation",
                                handler_id,
                                attestation_hash,
                                kind,
                                "peer_config_not_live",
                                "peer_config's minted_under is revoked or unresolvable, or its \
                                 expires_at has passed: it mints nothing (IDENTITY repair set \
                                 §7.6 rule 3)",
                            );
                        } else if let Err(e) = self.issue_peer_to_controller_cap(
                            &att.attested,
                            &pc.controller_grants,
                            author,
                            pc.expires_at,
                        ) {
                            self.emit_controller_event(
                                "failure_observation",
                                handler_id,
                                attestation_hash,
                                kind,
                                "cap_issuance_failed",
                                &e,
                            );
                        }
                    }
                }
            }
            KIND_IDENTITY_RETIREMENT => {
                // `revoke_local_caps_for_attested`: phase 1 found the target
                // (item 55: an absent one is `404`), and judged the
                // retirement by this reader's anchor for it.
                if let Ok(Some((_, target))) = lifecycle::lifecycle_target(att, actx) {
                    if identity_confers_function(&target, "controller", actx) {
                        self.revoke_peer_to_controller_cap(&target.attested);
                    }
                }
            }
            // KIND_IDENTITY_ROTATION_{HANDOFF,RECOVERY}: `update_handle_cache_to`
            // (item 54) is `follow_handle_if_rotation`.
            _ => {}
        }
    }

    /// ⛔ **The contacts entry follows its handle, only where the NEW handle
    /// signed** (companion DRAFT 15 item 54). After an applied handoff of h's
    /// cert (its dual signature already carries h′'s), or an applied recovery
    /// that also carries a signature by its `attested` key over the recovery,
    /// the entry for h′ is set to the entry for h — the same publish, so a
    /// dead entry stays dead (item 50) — replacing any entry h′ had, because
    /// h′ consented. The entry for h is kept (§5.1's cache-lifetime rule).
    /// Without h′'s signature a recovery moves nothing: Q′ would otherwise
    /// recover a cert of its own onto the victim's key v and seed the
    /// victim's empty `contacts/{hex(v)}`. Returns whether an entry moved.
    pub(crate) fn follow_handle(
        &self,
        ev_hash: &Hash,
        ev: &AttestationData,
        actx: &crate::validation::IdentityCtx,
    ) -> bool {
        let old = match ev.kind() {
            Some(KIND_IDENTITY_ROTATION_HANDOFF) => ev.attesting,
            Some(KIND_IDENTITY_ROTATION_RECOVERY) => {
                let Some(old) = lifecycle::old_handle(ev) else {
                    return false;
                };
                if !entity_attestation::verify_specific_signer(
                    ev_hash,
                    ev,
                    &ev.attested,
                    &actx.attestation_ctx(),
                ) {
                    return false;
                }
                old
            }
            _ => return false,
        };
        if old == ev.attested {
            return false;
        }
        let Some(entry) = lifecycle::contacts_entry(&old, actx) else {
            return false;
        };
        self.location_index.set(
            &self.qualify(&path_contact_quorum_publish(&ev.attested)),
            entry,
        );
        true
    }

    fn read_peer_config(&self) -> Option<PeerConfigData> {
        let path = self.qualify(PATH_PEER_CONFIG);
        let pc_hash = self.location_index.get(&path)?;
        let pc_entity = self.content_store.get(&pc_hash)?;
        PeerConfigData::from_entity(&pc_entity).ok()
    }

    /// ⛔ **`seed_contacts_cache` for `quorum_id`** (IDENTITY §6.3 and
    /// §9.4; companion DRAFT 14 item 46, DRAFT 15 items 50 and 54). With h the
    /// `published_handle` of the head of Q's publish chain (items 41, 50):
    ///
    /// - **no entry for h:** the head seeds it only when **h itself signed
    ///   it** — a `system/signature` by h over the head's content hash, core
    ///   §3.5's read recipe (item 54). DRAFT 14 asked instead for a live
    ///   handle cert verified as Q's, which proved only Q's claim: Q′
    ///   certifies the victim's handle as its own controller and seeds every
    ///   contact with no entry for it; and in the four-key shape the
    ///   identifier cert is internal, so no contact ever held it.
    /// - **a live entry:** the head replaces it only if its `supersedes`
    ///   chain runs back to the cached publish, every link verifying over its
    ///   predecessor's keys as written (item 46). Agreement with this peer's
    ///   current set never replaces an entry.
    /// - **a dead entry** (item 50): a successor that links back to it, or a
    ///   head of the **same quorum's** chain that h has signed — h's signature
    ///   over THAT head. A dead entry that read as empty would reopen the
    ///   first-seed race item 54 closes.
    ///
    /// A fork, or a chain whose only candidate is revoked, seeds nothing.
    /// Returns the hash seeded.
    pub(crate) fn seed_contacts_cache(&self, quorum_id: &Hash) -> Option<Hash> {
        let included = std::collections::HashMap::new();
        let actx = self.ctx(&included);
        let qctx = actx.quorum_ctx();
        if !entity_quorum::is_quorum_id(quorum_id, &qctx) {
            return None;
        }
        let entity_quorum::PublishHead::Head(head, publish) =
            entity_quorum::publish_head(quorum_id, None, &qctx)
        else {
            return None;
        };
        let handle = entity_quorum::published_handle(&publish)?;
        let handle_signed = || {
            entity_attestation::verify_specific_signer(
                &head,
                &publish,
                &handle,
                &actx.attestation_ctx(),
            )
        };
        if let Some(cached) = lifecycle::contacts_entry(&handle, &actx) {
            if cached == head {
                return None;
            }
            let linked = entity_quorum::publish_links_back(&head, &publish, &cached, &qctx);
            let revived = !linked
                && lifecycle::entry_dead(&cached, &actx)
                && lifecycle::cached_publish(&cached, &actx)
                    .is_some_and(|p| p.attesting == *quorum_id)
                && handle_signed();
            if !linked && !revived {
                return None;
            }
        } else if !handle_signed() {
            return None;
        }
        self.location_index
            .set(&self.qualify(&path_contact_quorum_publish(&handle)), head);
        Some(head)
    }
}

/// A lifecycle refusal on the wire: `404 attestation_not_found` for a target
/// that is not found, else `400 attestation_not_verified` (items 52, 55).
pub(crate) fn lifecycle_refusal(r: &LifecycleRefusal) -> HandlerResult {
    match r {
        LifecycleRefusal::TargetNotFound(m) => {
            error(STATUS_NOT_FOUND, CODE_ATTESTATION_NOT_FOUND, m)
        }
        LifecycleRefusal::NotVerified(m) => {
            error(STATUS_BAD_REQUEST, CODE_ATTESTATION_NOT_VERIFIED, m)
        }
    }
}

/// IDENTITY's 400 slot outside its table is core §3.3's default (item 47).
const CODE_INVALID_REQUEST: &str = "invalid_request";

/// IDENTITY §6's `400` row for a statement that does not verify (companion
/// DRAFT 15 item 52).
pub(crate) const CODE_ATTESTATION_NOT_VERIFIED: &str = "attestation_not_verified";

/// IDENTITY §6's `404` row for an absent attestation (item 47).
const CODE_ATTESTATION_NOT_FOUND: &str = "attestation_not_found";

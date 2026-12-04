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
use crate::road::Unfinished;
use crate::validation::{identity_confers_function, identity_verify_cert};
use entity_store::StoreError;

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
        // ⛔ A binding or a body this peer could not READ is `500
        // storage_error` / `507`, never *nothing bound* (`404`) or *not an
        // attestation* (`400`).
        let attestation_hash = match self.location_index.lookup(&path).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                return Ok(error(
                    STATUS_NOT_FOUND,
                    CODE_ATTESTATION_NOT_FOUND,
                    "nothing is bound at the path",
                ))
            }
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "identity:process_attestation: the binding",
                ))
            }
        };
        let att = match lifecycle::load_attestation(
            &attestation_hash,
            &self.attestation_index,
            &ctx.included,
            self.content_store.as_ref(),
        )
        .await
        {
            Ok(Some(att)) => att,
            Ok(None) => {
                return Ok(error(
                    STATUS_BAD_REQUEST,
                    CODE_INVALID_REQUEST,
                    "the entity bound at the path is not an attestation",
                ))
            }
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "identity:process_attestation: the attestation",
                ))
            }
        };
        Ok(self
            .process_bound_on(&attestation_hash, &att, &ctx.included, ctx.author)
            .await)
    }

    /// ⛔ **§6.3 over a statement a caller names, on the INVOKED road.** Its
    /// parts — [`Self::judge_bound`], [`Self::follow_handle_if_rotation`],
    /// [`Self::apply_cap_effects`] — are the arrival pass's too
    /// ([`crate::arrival`]), so the rule is stated once; the arrival pass
    /// orders them to a fixed point over a whole merge (repair set §7.2) and
    /// alone unbinds (phase 2a).
    pub(crate) async fn process_bound_on(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        included: &std::collections::HashMap<Hash, entity_entity::Entity>,
        author: Option<Hash>,
    ) -> HandlerResult {
        // ⛔ A quorum-publish seeds the contacts cache only as its handle's
        // quorum's head, signed by the handle (companion DRAFT 14 item 46,
        // DRAFT 15 item 54, `seed_contacts_cache`).
        // ⛔ **This reader's anchor is `peer-config`, and the verdict reads it
        // synchronously** (`agent_anchor`, inside phase 1): a failed read
        // there is *no anchor*, which refuses `400 attestation_not_verified`
        // and skips every cap effect. Read it first, with a read that fails
        // (step 4): `500`, nothing judged.
        if let Err(e) = self.read_peer_config_on().await {
            return store_failure(&e);
        }
        let kind = att.kind().unwrap_or("");
        if kind == entity_quorum::KIND_QUORUM_PUBLISH {
            if let Err(e) = self.seed_contacts_cache_on(&att.attesting).await {
                return store_failure(&e);
            }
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
        //
        // ⛔ **A read the verdict needed and could not make is `500
        // storage_error` / `507`** (step 5 (d1)), never `400
        // attestation_not_verified`.
        match self
            .judged(included, |c| self.judge_bound(attestation_hash, att, c))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(r)) => return r,
            Err(e) => return store_failure(&e),
        }
        // ⛔ **A side effect that could not read what it acts on is `500
        // storage_error` / `507`, never `200`** (§6.7.6 item 3): the cascade
        // marks every cap it can read first, and the answer names the rest.
        let effects = match self
            .follow_handle_if_rotation_on(attestation_hash, att, included)
            .await
        {
            Ok(()) => {
                self.apply_cap_effects_on(attestation_hash, att, included, author)
                    .await
            }
            Err(e) => Err(e),
        };
        match effects {
            Ok(()) => status_ok(),
            Err(e) => store_failure(&e),
        }
    }

    /// ⛔ **§6.3 phase 1 — ONE statement of it, for every road**: a local
    /// create ([`Self::local_create_refused`]), an invoked
    /// `process_attestation`, and a sync arrival ([`crate::arrival`]).
    /// `identity_verify_cert` (whose step 4a is §9.2's confinement), then
    /// whether THIS reader applies it (item 55; §9.4). The refusal is the wire
    /// answer; nothing is written.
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
        // ⛔ **§9.2 is no longer judged here: it is step 4a of the verdict**
        // (repair set §7.7, cut E E-1), so a link gets it too. Judged here, a
        // confined statement was refused on its own and accepted as a link.
        lifecycle::lifecycle_applies(attestation_hash, att, actx).map_err(|r| lifecycle_refusal(&r))
    }

    /// Phase 2b's ONE side effect another statement's verdict reads: a
    /// handoff's or recovery's contacts-entry move (item 54). Split from
    /// [`Self::apply_cap_effects`] so the arrival pass can run it as a
    /// statement is accepted and judge again (repair set §7.2).
    pub(crate) async fn follow_handle_if_rotation_on(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        included: &std::collections::HashMap<Hash, entity_entity::Entity>,
    ) -> Result<(), StoreError> {
        if matches!(
            att.kind(),
            Some(KIND_IDENTITY_ROTATION_HANDOFF | KIND_IDENTITY_ROTATION_RECOVERY)
        ) {
            self.follow_handle_on(attestation_hash, att, included)
                .await?;
        }
        Ok(())
    }

    /// Phase 2b's cap side effects, which no identity verdict reads. `Err`
    /// is a cascade that could not read every cap it sweeps (it marked every
    /// one it could); an issuance that fails is an observation event, as
    /// PI-5 has it, and not an `Err`.
    pub(crate) async fn apply_cap_effects_on(
        &self,
        attestation_hash: &Hash,
        att: &AttestationData,
        included: &std::collections::HashMap<Hash, entity_entity::Entity>,
        author: Option<Hash>,
    ) -> Result<(), StoreError> {
        // ⛔ **The anchor is read from `peer-config`, and one that cannot be
        // read is an `Err` here, never *no anchor*** (step 4): the walks below
        // read it synchronously (`agent_anchor`), where a failed read is no
        // anchor and every cap effect — the revocation cascades included —
        // silently does not run.
        self.read_peer_config_on().await?;
        let kind = att.kind().unwrap_or("");
        // PI-5 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-5, Rev 3):
        // Phase 2 — dispatch side-effect handlers per (kind, function).
        // Each handler runs independently; failures MUST NOT propagate
        // or affect other handlers' execution. Phase-3 emits a
        // failure-observation event for each handler error (v2 scope:
        // failure-only emission — no informational success events).
        match kind {
            KIND_IDENTITY_CERT
            | KIND_IDENTITY_ROTATION_RECOVERY
            | KIND_IDENTITY_ROTATION_HANDOFF => {
                // ⛔ **Only a holder under THIS agent's quorum gets this
                // agent's cap** (§5's `resolve_controller_for_grants`;
                // repair set §7.11 rule 1, §7.12). Phase 1 verifies a cert over
                // its OWN quorum, so Q′'s controller cert verified here and was
                // minted this agent's peer→controller cap — item 55's door on
                // the grant side. A contact's handoff is on no road of ours,
                // so it mints nothing and marks nothing.
                //
                // The verdict, read ahead; the effects below run once, over it.
                let judged = self
                    .judged(included, |c| {
                        let anchor = lifecycle::agent_anchor(c)?;
                        if !identity_confers_function(att, "controller", c) {
                            return None;
                        }
                        let target = (kind == KIND_IDENTITY_ROTATION_RECOVERY
                            && att.attesting == anchor)
                            .then(|| lifecycle::lifecycle_target(att, c));
                        Some((
                            anchor,
                            crate::holders::controller_holders(&anchor, c),
                            target,
                        ))
                    })
                    .await?;
                let Some((anchor, holders, recovery_target)) = judged else {
                    return Ok(());
                };
                match kind {
                    // ⛔ **A recovery ends the key it supersedes, and every key
                    // handed off from it** (§7.11 rule 2 amended): it is the
                    // claim that the old key is compromised. It only moved the
                    // handle cache, and K_C kept its cap.
                    KIND_IDENTITY_ROTATION_RECOVERY if att.attesting == anchor => {
                        // ⛔ A target that cannot be re-established here is a
                        // failure, never a recovery that ends nothing (K-60):
                        // the recovery was verified against it, so a miss now
                        // is a store that could not answer, and skipping left
                        // the compromised key's controller cap live.
                        match recovery_target.unwrap_or(Ok(None)) {
                            Ok(Some(target)) => {
                                self.end_holders_of_on(&target, &anchor, &holders, included)
                                    .await?
                            }
                            Ok(None) => {}
                            Err(refusal) => {
                                return Err(StoreError::Internal(format!(
                                    "a recovery's target could not be re-established to end \
                                     the holders it supersedes: {refusal:?}"
                                )))
                            }
                        }
                    }
                    // ⛔ **A handoff moves the function** (§7.12 rule 3): its
                    // `attesting` key stops holding unless it holds
                    // `controller` by another holder statement here. Counted
                    // on our road, or it is not ours to judge.
                    KIND_IDENTITY_ROTATION_HANDOFF => {
                        if holders.is_counted(attestation_hash) && !holders.holds(&att.attesting) {
                            self.revoke_peer_to_controller_cap_on(&att.attesting)
                                .await?;
                        }
                    }
                    _ => {}
                }
                // ⛔ **The mint set is the holders, on every road** (§7.11 rule
                // 1 amended, §7.12): this statement is a head of the anchor's
                // roads. This minted for `attesting == anchor` only, so neither
                // a recovered key (cut F) nor a handed-off key (cut G) got the
                // cap the statement exists to move.
                if holders.head(attestation_hash).is_none() {
                    return Ok(());
                }
                let handler_id = "maybe_issue_local_controller_cap";
                // ⛔ **Repair set §7.6 rule 3: this mint reads the record, so
                // it checks the record's link.** A `peer_config` a caller
                // wrote outlives the caller's authority; minting from it as
                // the peer's own act after that authority ended is the road
                // py named. A dead record still matches and mints nothing.
                if let Some(pc) = self.read_peer_config_on().await? {
                    if !self.peer_config_live(&pc).await? {
                        self.emit_controller_event_on(
                            "failure_observation",
                            handler_id,
                            attestation_hash,
                            kind,
                            "peer_config_not_live",
                            "peer_config's minted_under is revoked or unresolvable, or its \
                             expires_at has passed: it mints nothing (IDENTITY repair set \
                             §7.6 rule 3)",
                        )
                        .await;
                    } else if let Err(e) = self
                        .issue_peer_to_controller_cap_on(
                            &att.attested,
                            &pc.controller_grants,
                            author,
                            // §7.10 amended: no later than the road, nor the record.
                            holders.cap_expiry(&att.attested, pc.expires_at),
                            pc.minted_under,
                        )
                        .await
                    {
                        self.emit_controller_event_on(
                            "failure_observation",
                            handler_id,
                            attestation_hash,
                            kind,
                            "cap_issuance_failed",
                            &e.to_string(),
                        )
                        .await;
                    }
                }
            }
            KIND_IDENTITY_RETIREMENT => {
                // `revoke_local_caps_for_attested`: phase 1 found the target
                // (item 55: an absent one is `404`), and judged the
                // retirement by this reader's anchor for it. ⛔ **The cap
                // cascade is the anchor's alone** (§7.11 amended): a contact's
                // retirement ends no capability here.
                let judged = self
                    .judged(included, |c| {
                        let anchor = lifecycle::agent_anchor(c)?;
                        if att.attesting != anchor {
                            return None;
                        }
                        let Ok(Some(target)) = lifecycle::lifecycle_target(att, c) else {
                            return None;
                        };
                        Some((
                            anchor,
                            target,
                            crate::holders::controller_holders(&anchor, c),
                        ))
                    })
                    .await?;
                if let Some((anchor, target, holders)) = judged {
                    self.end_holders_of_on(&target, &anchor, &holders, included)
                        .await?;
                }
            }
            // §6.3's `(revocation, *)` row (repair set §7.14 item 3).
            entity_attestation::KIND_REVOCATION => {
                self.end_caps_on_revoked_roads_on(included).await?
            }
            _ => {}
        }
        Ok(())
    }

    /// ⛔ **`(revocation, *) → revoke_local_caps_for_attested`, on every road,
    /// only for a revocation that COUNTS** (repair set §7.14 item 3, §7.11 rule
    /// 2's reach). Read from the outcome, not from one arriving revocation: the
    /// cap stops being presentable no later than the fixed point of the write
    /// at which a revocation of its road first counts — its own arrival, or a
    /// later quorum update that lets it verify. So every cap this peer granted
    /// is asked: its key no longer holds `controller` under the anchor, and a
    /// statement naming it lies on a road rooted at the anchor that carries a
    /// counting revocation (§3.6 step 3, or the issuer's own). A key that still
    /// holds is spared; a revocation that does not count marks nothing, since
    /// a marker is never undone. ⛔ **The cascade ran only inside
    /// `revoke_attestation`**, so the quorum's revocation of the controller
    /// cert, made at another of its agents, ended the cert and left the cap
    /// presentable (`identity_r82_a_revocation_arriving_by_sync_*`).
    ///
    /// ⛔ **A granted cap whose grantee cannot be read is reported** (step 4):
    /// it was *no key*, so a revoked controller's cap that failed to read was
    /// never asked about. Every key that can be read is still swept.
    pub(crate) async fn end_caps_on_revoked_roads_on(
        &self,
        included: &std::collections::HashMap<Hash, entity_entity::Entity>,
    ) -> Result<(), StoreError> {
        // As `apply_cap_effects_on`: an anchor that cannot be read is an `Err`.
        self.read_peer_config_on().await?;
        let judged = self
            .judged(included, |c| {
                let anchor = lifecycle::agent_anchor(c)?;
                Some((anchor, crate::holders::controller_holders(&anchor, c)))
            })
            .await?;
        let Some((anchor, holders)) = judged else {
            return Ok(());
        };
        let mut unfinished = Unfinished::default();
        let mut keys: Vec<Hash> = Vec::new();
        match self.granted_controller_caps_on().await {
            Ok(granted) => {
                for g in granted {
                    match self.granted_cap_grantee_on(&g.cap).await {
                        Ok(Some(k)) => {
                            if !keys.contains(&k) && !holders.holds(&k) {
                                keys.push(k);
                            }
                        }
                        Ok(None) => {}
                        Err(e) => unfinished.note(format!("granted cap {}", g.cap), e),
                    }
                }
            }
            Err(e) => unfinished.note("the granted-controller-cap index", e),
        }
        // Which keys a counting revocation ends: one verdict over every key,
        // read ahead; the marks run after, once.
        let revoked = self
            .judged(included, |c| {
                let attx = c.attestation_ctx();
                keys.iter()
                    .copied()
                    .filter(|key| {
                        let named = entity_attestation::find_attestations_targeting(
                            key,
                            |a| {
                                matches!(
                                    a.kind(),
                                    Some(
                                        KIND_IDENTITY_CERT
                                            | crate::kinds::KIND_IDENTITY_ROTATION_RECOVERY
                                            | crate::kinds::KIND_IDENTITY_ROTATION_HANDOFF
                                    )
                                ) && identity_confers_function(a, "controller", c)
                            },
                            &attx,
                        );
                        named.iter().any(|s| {
                            crate::holders::road_of(s, c).is_some_and(|road| {
                                road.last().map(|(_, r)| r.attesting) == Some(anchor)
                                    && road.iter().any(|x| revocation_counts_on(x, c))
                            })
                        })
                    })
                    .collect::<Vec<Hash>>()
            })
            .await;
        match revoked {
            Ok(revoked) => {
                for key in revoked {
                    unfinished.absorb(self.revoke_peer_to_controller_cap_on(&key).await);
                }
            }
            Err(e) => unfinished.note("the roads of the granted caps' keys", e),
        }
        unfinished.finish("identity: the (revocation, *) cap cascade")
    }

    /// ⛔ **An ending reaches every holder it ends** (repair set §7.11 rule 2
    /// amended; §3.6 `identity_is_ended`): a recovery, retirement or
    /// revocation of `target` marks the caps of `target`'s key and of every
    /// key a handoff descending from it names — **except a key that still
    /// holds `controller` by another holder statement under the anchor**
    /// (`holders`, read after the ending), since the cap is per key. Runs only
    /// where `target`'s road is rooted at the anchor: a contact's quorum must
    /// not end a cap this peer granted, wherever two identities share a key.
    /// Each of the three marked `target.attested` alone, so a key handed off
    /// from the ended cert kept its cap.
    pub(crate) async fn end_holders_of_on(
        &self,
        target: &(Hash, AttestationData),
        anchor: &Hash,
        holders: &crate::holders::Roads,
        included: &std::collections::HashMap<Hash, entity_entity::Entity>,
    ) -> Result<(), StoreError> {
        let keys = self
            .judged(included, |c| {
                if !identity_confers_function(&target.1, "controller", c) {
                    return Vec::new();
                }
                if crate::holders::road_root(target, c).map(|(_, r)| r.attesting) != Some(*anchor) {
                    return Vec::new();
                }
                crate::holders::descendant_keys(target, c)
            })
            .await?;
        // Every key is swept even when one could not be: the first sweep's
        // failure does not leave the second key's cap live.
        let mut unfinished = Unfinished::default();
        for key in keys {
            if !holders.holds(&key) {
                unfinished.absorb(self.revoke_peer_to_controller_cap_on(&key).await);
            }
        }
        unfinished.finish("identity: an ending's cap cascade")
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
    pub(crate) async fn follow_handle_on(
        &self,
        ev_hash: &Hash,
        ev: &AttestationData,
        included: &std::collections::HashMap<Hash, entity_entity::Entity>,
    ) -> Result<bool, StoreError> {
        // The entry that moves, read ahead; the bind runs after, once.
        let entry = self
            .judged(included, |c| {
                let old = match ev.kind() {
                    Some(KIND_IDENTITY_ROTATION_HANDOFF) => ev.attesting,
                    Some(KIND_IDENTITY_ROTATION_RECOVERY) => {
                        let old = lifecycle::old_handle(ev)?;
                        if !entity_attestation::verify_specific_signer(
                            ev_hash,
                            ev,
                            &ev.attested,
                            &c.attestation_ctx(),
                        ) {
                            return None;
                        }
                        old
                    }
                    _ => return None,
                };
                if old == ev.attested {
                    return None;
                }
                lifecycle::contacts_entry(&old, c)
            })
            .await?;
        let Some(entry) = entry else {
            return Ok(false);
        };
        self.bind_on(
            &self.qualify(&path_contact_quorum_publish(&ev.attested)),
            entry,
        )
        .await?;
        Ok(true)
    }

    /// The bound `peer-config`. ⛔ **A failed read is an `Err`, not *no
    /// record*** (step 4): read as no record, the cap effects minted nothing
    /// and answered `200`.
    pub(crate) async fn read_peer_config_on(&self) -> Result<Option<PeerConfigData>, StoreError> {
        let path = self.qualify(PATH_PEER_CONFIG);
        let Some(pc_hash) = self.binding_on(&path).await? else {
            return Ok(None);
        };
        let Some(pc_entity) = self.body_on(&pc_hash).await? else {
            return Ok(None);
        };
        Ok(PeerConfigData::from_entity(&pc_entity).ok())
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
    /// Returns the hash seeded. `Err` for a read the decision needed and
    /// could not make (never *no entry*, which would seed as for a first
    /// contact), or a bind that did not commit.
    pub(crate) async fn seed_contacts_cache_on(
        &self,
        quorum_id: &Hash,
    ) -> Result<Option<Hash>, StoreError> {
        let included = std::collections::HashMap::new();
        let seed = self
            .judged(&included, |c| self.contacts_seed(quorum_id, c))
            .await?;
        let Some((path, head)) = seed else {
            return Ok(None);
        };
        self.bind_on(&path, head).await?;
        Ok(Some(head))
    }

    /// The decision of [`Self::seed_contacts_cache_on`]: where `head` is
    /// seeded, if it is.
    fn contacts_seed(
        &self,
        quorum_id: &Hash,
        actx: &crate::validation::IdentityCtx,
    ) -> Option<(String, Hash)> {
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
        if let Some(cached) = lifecycle::contacts_entry(&handle, actx) {
            if cached == head {
                return None;
            }
            let linked = entity_quorum::publish_links_back(&head, &publish, &cached, &qctx);
            let revived = !linked
                && lifecycle::entry_dead(&cached, actx)
                && lifecycle::cached_publish(&cached, actx)
                    .is_some_and(|p| p.attesting == *quorum_id)
                && handle_signed();
            if !linked && !revived {
                return None;
            }
        } else if !handle_signed() {
            return None;
        }
        Some((self.qualify(&path_contact_quorum_publish(&handle)), head))
    }
}

/// A side effect that could not read what it acts on, as the op's answer.
pub(crate) fn store_failure(e: &StoreError) -> HandlerResult {
    entity_handler::store_refusal_result(e, "identity: a §6.3 side effect")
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

/// Some revocation of `x` counts (§3.6 step 3): verified as its party's
/// statement and live, by `x`'s own issuer or an authorized revoker.
fn revocation_counts_on(
    x: &(Hash, AttestationData),
    actx: &crate::validation::IdentityCtx,
) -> bool {
    entity_attestation::find_revocations_for(&x.0, &actx.attestation_ctx())
        .iter()
        .any(|(rh, r)| {
            (r.attesting == x.1.attesting
                || crate::validation::identity_is_authorized_revoker(
                    &r.attesting,
                    &x.0,
                    &x.1,
                    actx,
                ))
                && crate::validation::identity_statement_verified(rh, r, actx)
                && crate::validation::identity_is_live(rh, r, actx)
        })
}

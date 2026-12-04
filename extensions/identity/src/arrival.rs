//! ⛔ **IDENTITY §6.3 on the sync road** — the arrival pass. *"`process_attestation`
//! is the convergence point for any identity-context attestation entering the
//! local tree … regardless of source (sync, …)"*; and companion DRAFT 15 item 54
//! seeds a contacts entry *"when the publish arrives"*. Before this, a
//! `tree:merge` ran only the keeper ([`crate::sync_keeper`]): a synced cert that
//! did not verify stayed bound, a synced publish seeded nothing, and a synced
//! lifecycle event applied nothing, so a contact could be measured only by
//! someone invoking `process_attestation` over each path afterwards.
//!
//! The parts are the invoked op's own ([`IdentityHandler::judge_bound`] and
//! its two side-effect halves); this is the one road phase 2a's fail-closed
//! unbind is for (item 59). It runs once over the whole merge ([`entity_store::PostMergeHook`]),
//! never per binding: a merge binds `system/identity/…` before `system/quorum/…`.
//!
//! **Order:** every publish seeds first, so a recovery or handoff in the same
//! merge is judged against the entry its publish seeds (§9.4); then the
//! identity statements, judged again until no verdict changes (repair set
//! §7.2), so the merge's bind order decides nothing.

use std::collections::HashMap;

use entity_attestation::AttestationData;
use entity_hash::Hash;

use crate::handler::IdentityHandler;
use crate::road::Unfinished;
use crate::sync_keeper::is_identity_kind;

/// `system/identity/{public,internal}/cert/{h}` or
/// `system/identity/relationships/{id}/cert/{h}` — where §5.3 binds an
/// identity statement.
fn is_identity_cert_path(bare: &str) -> bool {
    let Some(rest) = bare.strip_prefix("system/identity/") else {
        return false;
    };
    rest.starts_with("public/cert/")
        || rest.starts_with("internal/cert/")
        || (rest.starts_with("relationships/") && rest.contains("/cert/"))
}

/// `system/quorum/{q}/event/{h}` — where QUORUM binds a quorum's events.
fn is_quorum_event_path(bare: &str) -> bool {
    bare.strip_prefix("system/quorum/")
        .is_some_and(|rest| rest.contains("/event/"))
}

impl entity_store::PostMergeHook for IdentityHandler {
    fn name(&self) -> &str {
        "identity/arrival"
    }

    /// ⛔ **The awaited form reads through `load` / `lookup` and writes through
    /// the awaited writes**; a statement whose body cannot be read is not
    /// skipped as *not an attestation* (step 4).
    fn after_merge_async<'a>(
        &'a self,
        applied: &'a [(String, Hash)],
    ) -> entity_store::PipelineFuture<'a, ()> {
        Box::pin(async move {
            if let Err(e) = self.arrive_on(applied).await {
                arrival_unfinished(&e);
            }
        })
    }
}

/// ⚠ **A `PostMergeHook` has no channel to report on** (`after_merge` returns
/// nothing; the merge it follows has already answered). So a pass that could
/// not read what it judges is logged at `error`, after doing everything it
/// could: every readable statement judged, every readable cap marked. The
/// statement it could not read stays bound and unjudged — and its effects
/// unapplied — until the next arrival or invoked `process_attestation`.
fn arrival_unfinished(e: &entity_store::StoreError) {
    tracing::error!(error = %e, "identity arrival pass did not complete");
}

impl IdentityHandler {
    /// The arrival pass, once, for both forms of the hook (step 4, rule 2).
    async fn arrive_on(&self, applied: &[(String, Hash)]) -> Result<(), entity_store::StoreError> {
        let own = self.qualify("");
        // ⛔ **No verdict on an anchor that cannot be read** (step 4; §6.7.6
        // item 3): the verdicts read `peer-config` synchronously, where a
        // failed read is *no anchor* — and the pass UNBINDS what it refuses.
        // A destructive pass whose precondition read failed does not run.
        self.read_peer_config_on().await?;
        let mut unfinished = Unfinished::default();
        let mut publishes: Vec<Hash> = Vec::new();
        let mut statements: Vec<(&str, Hash, AttestationData)> = Vec::new();
        let mut touched = false;
        for (path, hash) in applied {
            let Some(bare) = path.strip_prefix(own.as_str()) else {
                continue;
            };
            let cert_path = is_identity_cert_path(bare);
            if !cert_path && !is_quorum_event_path(bare) {
                continue;
            }
            touched = true;
            let entity = match self.body_on(hash).await {
                Ok(Some(e)) => e,
                Ok(None) => continue,
                Err(e) => {
                    unfinished.note(format!("the statement bound at {path}"), e);
                    continue;
                }
            };
            if entity.entity_type != entity_types::TYPE_ATTESTATION {
                continue;
            }
            let Ok(att) = AttestationData::from_entity(&entity) else {
                continue;
            };
            if att.kind() == Some(entity_quorum::KIND_QUORUM_PUBLISH) {
                if !publishes.contains(&att.attesting) {
                    publishes.push(att.attesting);
                }
            } else if cert_path && is_identity_kind(&att) {
                // ⚠ **A revocation is not judged here.** Unbinding one that
                // does not verify would UN-revoke its target — the fail-open
                // direction. Its readers judge it (`identity_verify_cert`
                // step 3), as before.
                statements.push((path.as_str(), *hash, att));
            }
        }
        for quorum_id in &publishes {
            unfinished.absorb(self.seed_contacts_cache_on(quorum_id).await.map(|_| ()));
        }
        // Judged over what was KEPT: the keeper ran before each binding, and
        // carrying persists nothing.
        let kept_only = HashMap::new();
        // ⛔ **To a FIXED POINT, accepted statements too** (repair set §7.2:
        // *"the order in which the write binds them MUST NOT change any verdict
        // or any side effect"*; go R-G-05h-1). Judged once in bind order, a
        // recovery naming `old_handle = k1` passed against k1's entry and was
        // never judged again after another recovery in the same merge moved
        // that entry (item 54). So: every statement is judged every pass; the
        // entry move — the one side effect a verdict reads — runs on a
        // statement's first acceptance; a refusal unbinds only at the fixed
        // point, and the pass runs again if one did (an unbound target can
        // change a dependent's verdict). The cap effects, which no verdict
        // reads, run once at the end, for what is still accepted — never for
        // a statement a later pass refused.
        //
        // ⛔ **A statement whose binding cannot be read is not judged, and is
        // never unbound** (step 4): *is it still bound* answered *no* on a
        // failed read and the statement dropped out of the pass silently.
        let mut moved = vec![false; statements.len()];
        let mut verdict: Vec<Option<bool>> = vec![None; statements.len()];
        let mut unreadable = vec![false; statements.len()];
        loop {
            // Bounded: a pass that changes nothing ends it, and each statement
            // can flip only so often; this is a backstop, not the rule.
            for _ in 0..=statements.len() + 1 {
                let mut changed = false;
                for (i, (path, hash, att)) in statements.iter().enumerate() {
                    if unreadable[i] {
                        continue;
                    }
                    match self.binding_on(path).await {
                        Ok(b) if b == Some(*hash) => {}
                        Ok(_) => continue,
                        Err(e) => {
                            unreadable[i] = true;
                            unfinished.note(format!("the binding at {path}"), e);
                            continue;
                        }
                    }
                    // ⛔ A verdict whose reads failed is not a refusal (which
                    // would unbind): the statement is left bound, unjudged.
                    let ok = match self
                        .judged(&kept_only, |c| self.judge_bound(hash, att, c).is_ok())
                        .await
                    {
                        Ok(ok) => ok,
                        Err(e) => {
                            unreadable[i] = true;
                            unfinished.note(format!("the verdict on {path}"), e);
                            continue;
                        }
                    };
                    if verdict[i] != Some(ok) {
                        changed = true;
                        verdict[i] = Some(ok);
                    }
                    if ok && !moved[i] {
                        moved[i] = true;
                        unfinished.absorb(
                            self.follow_handle_if_rotation_on(hash, att, &kept_only)
                                .await,
                        );
                    }
                }
                if !changed {
                    break;
                }
            }
            let mut unbound = false;
            for (i, (path, hash, _)) in statements.iter().enumerate() {
                if unreadable[i] || verdict[i] != Some(false) {
                    continue;
                }
                match self.binding_on(path).await {
                    Ok(b) if b == Some(*hash) => {}
                    Ok(_) => continue,
                    Err(e) => {
                        unreadable[i] = true;
                        unfinished.note(format!("the binding at {path}"), e);
                        continue;
                    }
                }
                tracing::debug!(path, "identity arrival refused: unbound");
                match self.unbind_on(path).await {
                    Ok(()) => unbound = true,
                    Err(e) => unfinished.note(format!("unbinding the refused {path}"), e),
                }
            }
            if !unbound {
                break;
            }
        }
        for (i, (path, hash, att)) in statements.iter().enumerate() {
            if unreadable[i] || verdict[i] != Some(true) {
                continue;
            }
            match self.binding_on(path).await {
                Ok(b) if b == Some(*hash) => {
                    unfinished.absorb(self.apply_cap_effects_on(hash, att, &kept_only, None).await)
                }
                Ok(_) => {}
                Err(e) => unfinished.note(format!("the binding at {path}"), e),
            }
        }
        // §6.3's `(revocation, *)` arm, at this write's fixed point (repair
        // set §7.14 item 3): a revocation this merge bound, or one a quorum
        // event in it lets count, ends the caps on its road.
        if touched {
            unfinished.absorb(self.end_caps_on_revoked_roads_on(&kept_only).await);
        }
        unfinished.finish("identity: the arrival pass")
    }
}

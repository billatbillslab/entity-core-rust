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

    // step 4: a `PostMergeHook` runs inside the synchronous merge and cannot
    // wait. A statement whose body fails to read is skipped by this pass.
    #[allow(clippy::disallowed_methods)]
    fn after_merge(&self, applied: &[(String, Hash)]) {
        let own = self.qualify("");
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
            let Some(entity) = self.content_store.get(hash) else {
                continue;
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
            self.seed_contacts_cache(quorum_id);
        }
        // Judged over what was KEPT: the keeper ran before each binding, and
        // carrying persists nothing.
        let kept_only = HashMap::new();
        let actx = self.ctx(&kept_only);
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
        let mut moved = vec![false; statements.len()];
        let mut verdict: Vec<Option<bool>> = vec![None; statements.len()];
        loop {
            // Bounded: a pass that changes nothing ends it, and each statement
            // can flip only so often; this is a backstop, not the rule.
            for _ in 0..=statements.len() + 1 {
                let mut changed = false;
                for (i, (path, hash, att)) in statements.iter().enumerate() {
                    if self.location_index.get(path) != Some(*hash) {
                        continue;
                    }
                    let ok = self.judge_bound(hash, att, &actx).is_ok();
                    if verdict[i] != Some(ok) {
                        changed = true;
                        verdict[i] = Some(ok);
                    }
                    if ok && !moved[i] {
                        moved[i] = true;
                        self.follow_handle_if_rotation(hash, att, &actx);
                    }
                }
                if !changed {
                    break;
                }
            }
            let mut unbound = false;
            for (i, (path, hash, _)) in statements.iter().enumerate() {
                if verdict[i] == Some(false) && self.location_index.get(path) == Some(*hash) {
                    tracing::debug!(path, "identity arrival refused: unbound");
                    self.location_index.remove(path);
                    unbound = true;
                }
            }
            if !unbound {
                break;
            }
        }
        for (i, (path, hash, att)) in statements.iter().enumerate() {
            if verdict[i] == Some(true) && self.location_index.get(path) == Some(*hash) {
                self.apply_cap_effects(hash, att, &actx, None);
            }
        }
        // §6.3's `(revocation, *)` arm, at this write's fixed point (repair
        // set §7.14 item 3): a revocation this merge bound, or one a quorum
        // event in it lets count, ends the caps on its road.
        if touched {
            self.end_caps_on_revoked_roads(&actx);
        }
    }
}

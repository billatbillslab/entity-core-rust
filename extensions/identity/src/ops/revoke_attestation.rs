//! `system/identity:revoke_attestation` — creates a `kind=revocation`
//! attestation entity (attesting=quorum, attested=target_hash) bound at the
//! target's same-tier path, per EXTENSION-IDENTITY §6 + EXTENSION-ATTESTATION
//! §6.3.

use entity_attestation::{AttestationData, KIND_REVOCATION};
use entity_ecf::text;
use entity_handler::{
    HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_NOT_FOUND,
};
use entity_hash::Hash;

use crate::data::{decode_map, field_hash, field_string_opt};
use crate::handler::{error, revoke_attestation_result, IdentityHandler};
use crate::kinds::Mode;
use crate::validation::read_mode;

impl IdentityHandler {
    pub(crate) async fn handle_revoke_attestation(
        &self,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, HandlerError> {
        // R-12 (cross-impl spec, Round 7): per
        // EXTENSION-IDENTITY §6 + EXTENSION-ATTESTATION §6.3, revoke
        // CREATES a `kind=revocation` attestation entity (attesting=quorum,
        // attested=target_hash) bound at the target's same-tier path.
        // Pre-R-12 Rust just removed a tree binding — that's neither the
        // wire shape nor the spec semantics.
        //
        // Wire shape: `{target_hash: hash, reason?: string}`. NO resource
        // target (Go SDK doesn't supply path-as-resource on revoke; the
        // canonical revocation path is derived from the target cert's
        // mode + contact_id).
        //
        // Algorithm (matches Go's `handleRevokeAttestation`
        // ext/identity/ops.go:147–...):
        //   1. Decode target_hash + optional reason from request.
        //   2. Load target attestation from index.
        //   3. Validate target is identity-context kind.
        //   4. The revoking quorum: this reader's anchor for the target (item 56).
        //   5. Build revocation AttestationData with attesting=quorum_id.
        //   6. Persist at the target's same-tier path.
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let target_hash = match field_hash(&map, "target_hash") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let reason = field_string_opt(&map, "reason").ok().flatten();

        let target = match self.attestation_index.get(&target_hash) {
            Some(t) => t,
            None => {
                return Ok(error(
                    STATUS_NOT_FOUND,
                    "attestation_not_found",
                    &format!("attestation {:?} not in index", target_hash),
                ));
            }
        };

        // ⛔ **The revoking quorum is this reader's anchor for the target's
        // identity, never the root of the target's chain** (companion DRAFT
        // 16 item 56). A root is not an authority (item 55), and a revocation
        // authored by one would not count here — item 56 judges it by the
        // same anchor. This walked the chain and took its root.
        //
        // ⛔ An anchor that could not be READ is `500 storage_error`, never
        // *no anchor* (step 5 (d1)).
        let anchor = self
            .judged(&ctx.included, |c| {
                let named = crate::lifecycle::named_handle(&target_hash, &target, c);
                crate::lifecycle::reader_anchor_for(&named, c)
            })
            .await;
        let anchor = match anchor {
            Ok(anchor) => anchor,
            Err(e) => return Ok(crate::ops::process_attestation::store_failure(&e)),
        };
        let Some(quorum_id) = anchor else {
            return Ok(error(
                STATUS_BAD_REQUEST,
                "invalid_request",
                "this peer holds no anchor for the target's identity",
            ));
        };

        // Build revocation properties (kind=revocation + optional reason),
        // ECF-sorted.
        let mut props: Vec<(ciborium::Value, ciborium::Value)> = Vec::new();
        props.push((text("kind"), text(KIND_REVOCATION)));
        if let Some(r) = &reason {
            props.push((text("reason"), text(r)));
        }
        props.sort_by(|a, b| a.0.as_text().unwrap_or("").cmp(b.0.as_text().unwrap_or("")));
        let rev_att = AttestationData {
            attesting: quorum_id,
            attested: target_hash,
            properties: props,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let rev_entity = match rev_att.to_entity() {
            Ok(e) => e,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_request", &e.to_string())),
        };
        let rev_hash = rev_entity.content_hash;

        // Same-tier path: revocation co-locates with its target.
        // Determine target's mode + contact_id from target's properties.
        let target_mode_str = read_mode(&target);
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
        let path = match target_mode_str.and_then(|s| Mode::parse(s).ok()) {
            Some(target_mode) => {
                match crate::paths::same_tier_path(
                    target_mode,
                    target_contact_id.as_ref(),
                    &rev_hash,
                ) {
                    Some(bare) => self.qualify(&bare),
                    None => {
                        return Ok(error(
                            STATUS_BAD_REQUEST,
                            "invalid_request",
                            "cannot revoke an embedded-mode target (no tree path)",
                        ));
                    }
                }
            }
            None => {
                // Target without mode (e.g., quorum self-events): fall back
                // to a generic attestation tree path.
                self.qualify(&format!(
                    "system/attestation/{}",
                    entity_attestation::hex_segment(&rev_hash)
                ))
            }
        };

        // Item 45: the revocation's same-tier path is derived here. ATTESTATION
        // leaves paths to its consumers (§7), so the frame is IDENTITY's.
        if let Err(e) = self.check_derived_path(ctx, "system/identity", "revoke_attestation", &path)
        {
            return Ok(e);
        }
        // The anchor is `peer-config`'s, and phase 1 and the cascade read it
        // synchronously: one that cannot be read is reported before anything binds, never *no
        // anchor* (a refusal for the wrong reason, or a skipped cascade).
        if let Err(e) = self.read_peer_config_on().await {
            return Ok(crate::ops::process_attestation::store_failure(&e));
        }
        if let Err(refused) = self.persist_kept(ctx, &path, rev_att.clone()).await {
            return Ok(*refused);
        }
        // §6.3 phase 1 on a local create (companion DRAFT 15 item 52). A
        // revocation that does not verify revokes nothing, so no cascade.
        if let Some(refused) = self.local_create_refused(&rev_hash, &rev_att).await {
            return Ok(refused);
        }

        // Side effect (§6.4): revoking a statement that confers `controller`
        // marks the caps of every key it ends, under the anchor (repair set
        // §7.11 rule 2 amended, [`IdentityHandler::end_holders_of`]). This
        // marked `target.attested` for a controller cert alone: a key handed
        // off from it kept its cap, a key holding by a second cert lost one,
        // and revoking a handoff ended nothing.
        //
        // ⛔ **A cascade that could not read every cap it sweeps is `500
        // storage_error` / `507`** (step 4; §6.7.6 item 3): it marks every
        // cap it can read, both sweeps run, and the answer names the rest —
        // never `200` over a cap left live because it failed to read.
        let kept_only = std::collections::HashMap::new();
        let mut unfinished = crate::road::Unfinished::default();
        let judged = self
            .judged(&kept_only, |c| {
                let anchor = crate::lifecycle::agent_anchor(c)?;
                Some((anchor, crate::holders::controller_holders(&anchor, c)))
            })
            .await;
        match judged {
            Ok(Some((anchor, holders))) => unfinished.absorb(
                self.end_holders_of_on(
                    &(target_hash, target.clone()),
                    &anchor,
                    &holders,
                    &kept_only,
                )
                .await,
            ),
            Ok(None) => {}
            Err(e) => unfinished.note("the anchor and its holders", e),
        }
        unfinished.absorb(self.end_caps_on_revoked_roads_on(&kept_only).await);
        if let Err(e) = unfinished.finish("identity:revoke_attestation's §6.4 cascade") {
            return Ok(crate::ops::process_attestation::store_failure(&e));
        }

        Ok(revoke_attestation_result(rev_hash))
    }
}

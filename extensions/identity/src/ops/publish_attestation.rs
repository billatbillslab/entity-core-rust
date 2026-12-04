//! `system/identity:publish_attestation` — promotes/demotes a
//! `kind="identity-cert" function="agent"` cert to a different mode by
//! rebinding it at the new mode's canonical path. Per EXTENSION-IDENTITY §6
//! + PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-3 (path-MOVE semantics).

use entity_handler::{
    HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_NOT_FOUND,
};
use entity_hash::Hash;

use crate::data::{decode_map, field_hash, field_hash_opt, field_string};
use crate::handler::{error, publish_attestation_result, IdentityHandler};
use crate::kinds::{Function, Mode};
use crate::paths::{canonical_cert_path, path_internal_cert, path_public_cert};
use crate::road::Road;
use crate::validation::read_function;

impl IdentityHandler {
    pub(crate) async fn handle_publish_attestation(
        &self,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, HandlerError> {
        // Promote/demote a `kind="identity-cert" function="agent"` cert
        // to a different mode by writing the same logical cert at the new
        // mode's canonical path. Resource = new mode's canonical path.
        let map = match decode_map(&ctx.params.data) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let attestation_hash = match field_hash(&map, "attestation_hash") {
            Ok(h) => h,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let new_mode_str = match field_string(&map, "new_mode") {
            Ok(s) => s,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        let new_mode = match Mode::parse(&new_mode_str) {
            Ok(m) => m,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_request", &e.to_string())),
        };
        let contact_id = match field_hash_opt(&map, "contact_id") {
            Ok(v) => v,
            Err(e) => return Ok(error(STATUS_BAD_REQUEST, "invalid_params", &e.to_string())),
        };
        if matches!(new_mode, Mode::Embedded) {
            return Ok(error(
                STATUS_BAD_REQUEST,
                "invalid_target_mode",
                "embedded mode has no tree path; use envelope ingestion",
            ));
        }
        if matches!(new_mode, Mode::PerRelationship) && contact_id.is_none() {
            return Ok(error(
                STATUS_BAD_REQUEST,
                "invalid_request",
                "per-relationship mode requires contact_id",
            ));
        }
        let new_path = match canonical_cert_path(new_mode, contact_id.as_ref(), &attestation_hash) {
            Some(p) => self.qualify(&p),
            None => {
                return Ok(error(
                    STATUS_BAD_REQUEST,
                    "invalid_target_mode",
                    "embedded mode has no tree path; use envelope ingestion",
                ))
            }
        };
        // ⛔ **`new_path` is §6.8 row 1 BEFORE phase 1 answers** (companion
        // DRAFT 15 item 51): it is computable from the hash and the mode, so a
        // caller whose grant does not reach the target tier gets `403` whether
        // or not the attestation exists.
        if let Err(e) =
            self.check_derived_path(ctx, "system/identity", "publish_attestation", &new_path)
        {
            return Ok(e);
        }
        let cert = match self.attestation_index.get(&attestation_hash) {
            Some(c) => c,
            None => return Ok(error(STATUS_NOT_FOUND, "attestation_not_found", "")),
        };
        let function = read_function(&cert).and_then(Function::parse_optional);
        if !matches!(function, Some(Function::Agent)) {
            return Ok(error(
                STATUS_BAD_REQUEST,
                "not_publishable_kind",
                "only function=agent certs may be promoted across modes",
            ));
        }

        // PI-3 (PROPOSAL-IDENTITY-COMPOSITION-CLEANUP §PI-3, Rev 3):
        // publish is a path-MOVE per spec §4.2a + Go's reference
        // (`ext/identity/ops.go::handlePublishAttestation`). Tombstone-
        // style recovery via PI-5 events stream:
        //
        //   1. bind(new_path) — do this first
        //   2. unbind(old_path) (if old_path != new_path)
        //
        // If bind(new) fails: old path remains bound; surface error; no
        //   tombstone needed (no inconsistent state).
        // If unbind(old) fails after bind(new) succeeded: retry once;
        //   on retry failure emit `event_subkind="recovery_signal"` event
        //   at `system/identity/events/{ts}/publish_attestation/...`.
        //   Recovery signals MUST NOT be pruned until cleared (Rev 3).
        //
        // ⛔ **Both writes wait and report** (step 4): a bind that did not
        // commit is the store's answer (`500`/`507`) with the old binding
        // untouched; an unbind that did not commit, after the bind did, is
        // the `recovery_signal` branch below.
        //
        let old_path = match self.current_cert_path(&attestation_hash).await {
            Ok(p) => p,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "identity:publish_attestation: where the cert is bound now",
                ))
            }
        };

        // ⛔ **The same mode is a no-op** (item 51): `200`, nothing bound or
        // unbound. Phase 3 as written binds the path and then unbinds it.
        if old_path.as_deref() == Some(new_path.as_str()) {
            return Ok(publish_attestation_result(attestation_hash, &new_path));
        }
        // ⛔ **`unbind(old_path)` is the caller's write too** (item 51): row
        // 1, checked before phase 3 binds anything, so a refusal leaves both
        // paths as they were. Without it a caller granted only the target
        // tier removed a binding from a tier its grant does not reach.
        if let Some(op) = &old_path {
            if let Err(e) =
                self.check_derived_path(ctx, "system/identity", "publish_attestation", op)
            {
                return Ok(e);
            }
        }
        // (1) bind new — entity itself is unchanged; only its tree
        // binding moves.
        let bound = self
            .pipeline
            .set_async(
                &new_path,
                attestation_hash,
                entity_store::EmitContext::default(),
            )
            .await;
        if let Some(refused) = entity_handler::write_refusal_result(
            &bound,
            "identity:publish_attestation: the new path",
        ) {
            return Ok(refused);
        }

        // (2) unbind old (if different). Best-effort; retry once on a
        // removal that did not commit; emit recovery_signal on persistent
        // failure.
        if let Some(ref op) = old_path {
            if op != &new_path && !self.unbound(op).await && !self.unbound(op).await {
                // Persistent failure: emit recovery_signal so the
                // controller can investigate / re-issue.
                self.emit_controller_event_on(
                    Road::Awaited,
                    "recovery_signal",
                    "publish_attestation",
                    &attestation_hash,
                    cert.kind().unwrap_or(""),
                    "orphan_old_path_binding",
                    &format!(
                        "publish moved cert to {} but old binding at {} persists",
                        new_path, op
                    ),
                )
                .await;
            }
        }
        Ok(publish_attestation_result(attestation_hash, &new_path))
    }

    /// Remove `path` through the awaited write: whether it is unbound now.
    /// A removal that did not commit, or a binding that cannot be read back,
    /// is *not unbound*.
    async fn unbound(&self, path: &str) -> bool {
        let (_, cascade) = self
            .pipeline
            .remove_async(path, entity_store::EmitContext::default())
            .await;
        cascade.binding_committed && matches!(self.location_index.probe(path).await, Ok(false))
    }

    /// Where `h` is bound now among its tier paths — internal, public, or
    /// under any relationship — or `None` when it is bound at none of them.
    /// ⛔ `Err` when a binding cannot be read: *bound nowhere* would make
    /// the move bind the new path and leave the old one.
    async fn current_cert_path(
        &self,
        h: &Hash,
    ) -> Result<Option<String>, entity_store::StoreError> {
        for bare in [path_internal_cert(h), path_public_cert(h)] {
            let p = self.qualify(&bare);
            if self.location_index.lookup(&p).await? == Some(*h) {
                return Ok(Some(p));
            }
        }
        let suffix = format!("/cert/{}", entity_attestation::hex_segment(h));
        Ok(entity_store::scan_all(
            self.location_index.as_ref(),
            &self.qualify("system/identity/relationships/"),
        )
        .await?
        .into_iter()
        .find(|e| e.hash == *h && e.path.ends_with(&suffix))
        .map(|e| e.path))
    }
}

//! `system/handler` handler — register and unregister operations.
//!
//! Per V7 §3.12, §6.2, this is the dispatch entrance for installing and
//! removing handlers post-bootstrap. Bootstrap handlers (system/tree,
//! system/handler, system/protocol/connect) are pre-loaded during peer
//! initialization (V7 §6.9) without going through register.
//!
//! `register` atomically writes:
//!   1. `system/handler/{pattern}` — the interface entity (public contract).
//!   2. `system/capability/grants/{pattern}` — the new handler's capability grant.
//!   3. `system/signature/{grant_hash}` — Ed25519 signature over the grant
//!      entity's content hash, signed by the local peer, bound at the §3.5
//!      invariant-pointer path keyed by the grant hash (v7.74 §3.4 CONVERGENT
//!      ruling; V7 §6.2 / §S1: handlers handler MUST sign self-issued grants).
//!   4. `{pattern}` — the handler manifest entity (dispatch target).
//!   5. `system/type/{name}` — any type definitions provided in the request.
//!
//! `unregister` removes the manifest, the interface and the grant — **never
//! the signature** (S-7 rev 5; §6.2, §6.13(a)). Type definitions are left in
//! place too, since they may be shared by other handlers. The landed form
//! removed the signature over *whatever token `grants/{pattern}` named at the
//! time*, and that path is writable by anyone holding a capability on it: see
//! `handle_unregister`.
//!
//! `system/*` patterns are refused by register/unregister with `403
//! forbidden_pattern` — as **deployment policy**, not as a protocol MUST. See
//! [`is_reserved_system_pattern`] for the 0.8.2.13 withdrawal and why the
//! behaviour is kept.

use std::sync::Arc;

use async_trait::async_trait;
use ciborium::Value;
use entity_crypto::IdentityKeypair;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_FORBIDDEN,
    STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{ContentStore, EmitContext, LocationIndex, WritePipeline};

const STATUS_CONFLICT: u32 = 409;
const STATUS_INTERNAL: u32 = 500;

/// `system/handler` handler implementing register and unregister.
pub struct HandlersHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler binds through ([`Self::with_pipeline`]).
    /// ⚠ Until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` (a peer always does: `core/peer` builds this handler
    /// `.with_pipeline(..)`), so every write here is the awaited one.
    pipeline: Arc<dyn WritePipeline>,
    local_peer_id: String,
    qualified_pattern: String,
    /// Local peer identity hash — used as granter+grantee for self-grants
    /// derived from peer root (V7 §6.8 attenuation chain).
    identity_hash: Hash,
    /// Local peer keypair — needed to sign self-issued handler grants per
    /// V7 §6.2 / spec-gap §S1. Dispatch (`load_local_handler_grant`)
    /// verifies the signature against the local pubkey, so an unsigned
    /// grant would fail-close at the next dispatch. Polymorphic over
    /// key_type (v7.67 Phase 2) so an Ed448 peer signs its own grants.
    keypair: IdentityKeypair,
    /// The peer's declared retentions (post-`0.8.3.30` C DRAFT 10 item 3c):
    /// the chain a `register` at a caller's request stores is held while its
    /// grant is bound. Share the peer's set via [`Self::with_retentions`].
    retentions: Arc<entity_store::Retentions>,
}

/// The authority a handler grant binds at `system/capability/grants/{pattern}`:
/// the grant itself, so a re-`register` is a new generation and a plain
/// `tree:put` replacing or removing the grant ends the old one.
fn grant_authority(entity: &Entity) -> Option<String> {
    (entity.entity_type == entity_types::TYPE_CAP_TOKEN).then(|| entity.content_hash.to_string())
}

impl HandlersHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
        identity_hash: Hash,
        keypair: IdentityKeypair,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/handler", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            local_peer_id,
            qualified_pattern,
            identity_hash,
            keypair,
            retentions: Self::registered(Arc::new(entity_store::Retentions::new())),
        }
    }

    /// ⭐ Write through the awaited write pipeline (PLAN-2026-11-18-a step 4):
    /// the binds, the keeps, the issuance record and the unbinds. A write
    /// that does not land answers its refusal's own pair, never a
    /// registration. The pipeline is also the index this handler reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.location_index = pipeline.clone();
        self.pipeline = pipeline;
        self
    }

    /// Share the peer's declared retentions (see the field).
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        self.retentions = Self::registered(retentions);
        self
    }

    /// `retentions`, told which authority a handler grant binds — so the
    /// commit observer ends a registration's retention at a write this
    /// handler did not make.
    fn registered(retentions: Arc<entity_store::Retentions>) -> Arc<entity_store::Retentions> {
        retentions.register_authority("handler/register", Arc::new(grant_authority));
        retentions
    }

    async fn handle_register(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE §3.4, P-V7-1):
        // resource = `system/handler/{pattern}`. Pattern is derived from the
        // resource path; manifest.pattern (if present) MUST agree.
        // §6.13 + §3.3 + §5.2's subject rule (0.8.2.20). Both arms were
        // already the right way round here — absent → `path_required`, more
        // than one → `ambiguous_resource`, NOT inverted — which is what arch
        // asked every seat to check separately, because three of keystone's
        // five generator backends emit the `>1` code for the `=0` condition
        // and two of those *have* the count. What this call adds is the
        // EFFECTIVE set (a self-excluded lone target is the absent case) and
        // the `malformed_resource` arm for a lone pattern target.
        let qualified_resource = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "register (system/handler/{pattern})",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        let pattern = match parse_handler_resource_pattern(&qualified_resource) {
            Some(p) => p,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity(
                        "malformed_resource",
                        "resource must be system/handler/{pattern}",
                    ),
                ))
            }
        };

        let params_data = match decode_data(&ctx.params) {
            Some(d) => d,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_params", "cannot decode register-request data"),
                ))
            }
        };

        let manifest = match params_data.get("manifest") {
            Some(m) => m,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_manifest", "register-request missing 'manifest'"),
                ))
            }
        };

        // manifest.pattern policy (proposal §3.4 P-V7-1, normative):
        //   absent  → derive from resource (already done above)
        //   matches → use (no error)
        //   disagrees → 400 manifest_pattern_mismatch
        //
        // ⛔ **"Differs" is byte inequality, and `""` is present** (`-41-C` F4
        // DRAFT 2; `-41-A` Z6). This skipped an empty `pattern` and read a
        // non-text one as absent, so both installed at the resource's pattern
        // over a manifest naming something else. Null is absent (§1.3).
        if let Some(mp) = manifest.get("pattern").filter(|v| !v.is_null()) {
            if mp.as_text() != Some(pattern.as_str()) {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity(
                        "manifest_pattern_mismatch",
                        "manifest.pattern does not match resource-derived pattern",
                    ),
                ));
            }
        }

        // Deployment policy, not a protocol constraint — see
        // `is_reserved_system_pattern`. Ordering note: this sits AFTER the
        // manifest checks and before the clobber check, where the withdrawn MUST
        // used to sit. 0.8.2.13's complaint about the rule as a MUST was
        // precisely that it "was enforced by a hardcoded prefix match ahead of
        // authorization rather than by the capability system, so it overrode the
        // grant a deployment had deliberately issued" — which is what a
        // deployment policy is entitled to do, and is why the same code is
        // conformant under a different name.
        if is_reserved_system_pattern(&pattern) {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity(
                    "forbidden_pattern",
                    &format!(
                        "this peer does not accept handler registration at system/* \
                         paths (deployment policy; §6.2 places no protocol \
                         constraint on the prefix): {}",
                        pattern
                    ),
                ),
            ));
        }

        // Refuse to clobber an existing registration. Caller should unregister first.
        //
        // ⛔ A registration this peer cannot READ is not an absent one: reading
        // it as absent overwrote a handler that is bound here. `500`, nothing
        // written (K-41).
        let qualified_pattern = self.qualify(&pattern);
        let existing = match self.location_index.lookup(&qualified_pattern).await {
            Ok(existing) => existing,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/handler:register: the existing registration",
                ))
            }
        };
        if let Some(existing) = existing {
            let held = match self.content_store.load(&existing).await {
                Ok(held) => held,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "system/handler:register: the existing registration",
                    ))
                }
            };
            if let Some(ent) = held {
                if ent.entity_type == "system/handler" {
                    return Ok(HandlerResult::error(
                        STATUS_CONFLICT,
                        error_entity(
                            // §3.3's 409 row defines `path_exists` and it is
                            // exactly this condition — a handler is already
                            // bound at the resolved path. `already_registered`
                            // is defined in no specification (X-10), and the
                            // defined more-specific code is preferred over the
                            // 409 default `conflict`.
                            "path_exists",
                            &format!("handler already registered at pattern: {}", pattern),
                        ),
                    ));
                }
            }
        }

        // Build the grant scope, per §6.2's own pseudocode:
        //   grant_scope = requested_scope or internal_scope or []
        //
        // The trailing `or []` is normative and is why an absent scope is NOT a
        // 400 (CAP-1 / §S3). We used to reject it, reasoning that a handler with
        // no declared scope is a contract error and that defaulting would
        // "silently grant wildcard" — but the spec's default is the *empty*
        // grant, which is the opposite of wildcard: it is the zero-authority
        // ceiling under which every impure op fails its own per-op check. So the
        // rejection bought no safety and refused the pure-functional handler
        // §6.8 exists to bless.
        //
        // Absent and empty must land in the same place here, because on the wire
        // they ARE the same fact: `requested_scope` is an optional array, so a
        // peer sending `[]` omits the key (go encodes it `omitempty`). A register
        // carrying an explicitly empty scope therefore arrives as *absent* — the
        // old 400 fired on exactly the input the CAP-1 vector sends.
        let grant_scope = match decode_grant_entries(
            params_data
                .get("requested_scope")
                .or_else(|| manifest.get("internal_scope")),
        ) {
            Ok(Some(s)) => s,
            Ok(None) => Vec::new(),
            Err(msg) => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity("invalid_scope", &format!("decode grant scope: {}", msg)),
                ))
            }
        };

        // Build entities: interface, grant, manifest.
        let interface_path = format!("system/handler/{}", pattern);

        let interface_data = entity_ecf::cbor_map! {
            "name" => entity_ecf::text(data_str(manifest, "name").unwrap_or_default()),
            "operations" => clone_value(manifest.get("operations").unwrap_or(&Value::Map(vec![]))),
            "pattern" => entity_ecf::text(&pattern)
        };
        let interface_entity = match Entity::new(
            "system/handler/interface",
            entity_ecf::to_ecf(&interface_data),
        ) {
            Ok(e) => e,
            Err(err) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("build interface entity: {}", err),
                    ),
                ))
            }
        };

        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        // ⛔ **S-15 — WHAT THIS PEER CREATES BECAUSE A CALLER ASKED IS BOUNDED
        // BY THE CALLER'S TOKEN, IN SCOPE, TIME AND REVOCATION `[MUST]`**
        // (revision 14, §6.2's new paragraph *Mints at a caller's request*).
        //
        // > *"The confused deputy. An operator grants Alice
        // > `system/handler:register` on `app/foo` and nothing else. She
        // > registers a handler whose code she wrote, with any `requested_scope`
        // > or none; the peer mints the handler a grant — `requested_scope`
        // > copied and compared with nothing, or, when she declared nothing, the
        // > default self-grant, the whole local store — and runs her code under
        // > it. … **A one-hour token leaves a permanent handler, and revoking
        // > the token leaves the handler running.**"*
        //
        // ⚠ **The authority is `principal_capability`, NOT `caller_capability`**
        // — §6.8 row 1's authority versus attribution. They are equal on an
        // inbound wire dispatch and nowhere else, and reading the propagated one
        // as an authority is the defect §6.8 exists to prevent (see
        // `AGENTS.md`). A `register` with no principal is refused rather than
        // defaulted: an absent authority has no grants (`0.8.3.17`).
        // ⛔ **THE PEER'S OWN ACTS ARE EXEMPT, AND S-15 SAYS SO IN ONE
        // SENTENCE `[MUST]`**: *"The peer's own acts — startup, local
        // configuration, **the handlers it registers itself** — are not at a
        // caller's request, carry no `parent`, and are bounded by what they
        // declare."*
        //
        // ⚠ **`ctx.peer_root` is the discriminator, and getting this wrong
        // refuses the peer's own bootstrap.** A peer-root dispatch is
        // `Peer::execute` — the process that holds the keypair, acting as
        // itself — and it carries no principal **by construction**, not by
        // omission. Without this arm, eight `core/peer` rows failed at
        // `register` with *"this dispatch carries no principal"*, five of them
        // rows about *signature validation* that never reached their subject.
        //
        // ⚠ **Do NOT widen this to `!ctx.is_external`.** That is one bit over
        // three dispatch kinds, and `!is_external` answers *true* for an
        // in-process sub-dispatch too — which would exempt any deputy a caller
        // steered here. It is the same `RZ-2` shape the tree handler's
        // `authorize_path` records: `peer_root`, never `!is_external`.
        let presented = match ctx.principal_capability.as_ref() {
            Some(p) => Some(p),
            // The peer registering its own handler: the grant is what the
            // handler declares, with no `parent` and no inherited expiry.
            None if ctx.peer_root => None,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_FORBIDDEN,
                    error_entity(
                        "capability_denied",
                        "S-15: a `register` at a caller's request mints a grant bounded by \
                         the caller's presented capability, and this dispatch carries no \
                         principal and is not the peer's own act — an absent authority has \
                         no grants (§6.3, 0.8.3.17)",
                    ),
                ));
            }
        };

        // **Rule 1 — scope.** What it grants ⊆ what the presented capability
        // covers. ⚠ The probe carries rule 2's `expires_at` already, because
        // `is_attenuated` compares the two expiry fields: a probe with
        // `expires_at: None` under a presented capability that expires is an
        // infinite child under a finite parent, which landed §5.6 refuses — so
        // building the probe with the expiry the grant will actually get is the
        // difference between measuring scope and measuring §5.6. (The same trap
        // `request` documents at its own probe, and `EXTENSION-ROLE` v1.7 §5.3
        // names for the RL2 hypothetical.)
        //
        // **Rule 2 — time.** *"It carries `expires_at` no later than the
        // presented capability's; **the peer sets it, the caller does not**. A
        // presented capability with no `expires_at` imposes none."*
        let grant_expires_at = presented.and_then(|p| p.expires_at);
        let grant_token = entity_capability::CapabilityToken {
            grants: grant_scope,
            granter: entity_capability::Granter::Single(self.identity_hash),
            grantee: self.identity_hash,
            // ⛔ **Rule 3 — `minted_under` is the PRESENTED CAPABILITY'S hash,
            // not this handler's own grant.** It was `ctx.handler_grant_hash`,
            // which rooted the chain at the peer's own bootstrap grant and
            // therefore survived the caller's token being revoked — *"revoking
            // the token leaves the handler running"*, which is the half of the
            // confused deputy that outlives the request.
            //
            // ⛔ **The field is `minted_under`, and `parent` stays `None`
            // `[MUST]`** (B C-10, ruled 2026-10-15). It never was a §5.5 link
            // (keystone §3.3.1): this grant's granter is the local peer and its
            // parent's grantee is the caller, so linkage across it could never
            // hold — one word meant two things, and a stored grant presented as
            // a `deliver_token` was read as a chain link and failed. Dispatch
            // reads this field for validity and revocation only —
            // `load_local_handler_grant` in `core/peer`, where the K-38/F99 code
            // question is recorded.
            //
            // ⚠ **The rename alone would fail OPEN**, which is why C-10 is two
            // changes: with no chain link the walker sees a root token this peer
            // signed, so the same grant presented back verifies and the
            // registering token is never consulted. The refusal that closes it
            // is at every link of a presented chain
            // (`verify_capability_chain_structure`).
            parent: None,
            minted_under: if presented.is_some() {
                ctx.capability_hash
            } else {
                None
            },
            created_at: now_ms,
            expires_at: grant_expires_at,
            not_before: None,
            delegation_caveats: None,
            // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
            nonce: Some(entity_capability::Nonce::fresh()),
        };
        if let Some(presented) = presented {
            // §5.5a surface 4 (X-12): this peer's frame against the granter's.
            if !entity_capability::mint_within_presented(
                &grant_token,
                presented,
                &self.local_peer_id,
                &self.identity_hash,
                |h| ctx.included.get(h),
            ) {
                return Ok(HandlerResult::error(
                    STATUS_FORBIDDEN,
                    error_entity(
                        "scope_exceeds_authority",
                        "S-15 rule 1: a handler grant may not exceed the registrant's presented \
                     capability. §3.6's `requested_scope` is now *(bounded by the \
                     registrant's presented capability, §6.2)*, and it used to be \
                     *(attenuated from the peer root capability)* — which compared it with \
                     nothing a caller held",
                    ),
                ));
            }
        }
        let grant_entity = match grant_token.to_entity() {
            Ok(e) => e,
            Err(err) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity("internal_error", &format!("build grant entity: {}", err)),
                ))
            }
        };

        // ⛔ **S-10 — THE PRESENTED CHAIN IS PERSISTED, BECAUSE S-15 RULE 3
        // MAKES A LATER READER NEED IT `[MUST]`** (revision 14's S-10, second
        // bullet; go `-10-12-a` §2.2: *"The token's chain is persisted so the
        // reader can answer after the request (S-10)."*).
        //
        // > *"**a handler that stores authority for later** persists exactly
        // > what verifying it later needs — each link, each link's verified
        // > signature, and the `system/peer` of each granter and grantee — and
        // > nothing else from `included`, **decided against durable state, not
        // > the request's view** (`EXTENSION-CONTINUATION`'s `install` is the
        // > first …)."*
        //
        // ⚠ **Without this, rule 3 fails CLOSED on every register and the
        // symptom is not a capability error.** Dispatch reads the minted
        // grant's `parent` from durable state; carriage persists nothing
        // (S-10), so the caller's token is in `included` and nowhere else, and
        // the parent does not resolve — so `load_local_handler_grant` returns no
        // grant and **the handler is never dispatched at all** (`403
        // permission_denied`, §6.6 item 2). Measured: eight `core/peer` rows,
        // including four that are about *signature* validation and one about an
        // empty `internal_scope`, all of which stopped reaching their subject.
        //
        // ⚠ **This is the write S-15 adds, and it is the one the mint-authority
        // gate must classify** — `register` persists authority because a caller
        // asked, which is the same class the gate in
        // `core/handler/tests/mint_site_authority.rs` exists to catch.
        // The presented chain, leaf first — what C 3c's retention holds.
        let mut presented_chain: Vec<Entity> = Vec::new();
        {
            let mut to_persist: Vec<Entity> = Vec::new();
            if let Some(h) = ctx.capability_hash {
                // The leaf: prefer the request's view, fall back to anything
                // already durable (a re-register under the same token).
                //
                // ⛔ A durable leaf that cannot be READ is `500`, never
                // skipped: skipping persists a grant whose `parent` this peer
                // then cannot present, and rule 3 refuses its dispatch as
                // `403 permission_denied` — a refusal naming the wrong thing.
                let leaf = match ctx.included.get(&h) {
                    Some(e) => Some(e.clone()),
                    None => match self.content_store.load(&h).await {
                        Ok(held) => held,
                        Err(e) => {
                            return Ok(entity_handler::store_refusal_result(
                                &e,
                                "system/handler:register: the presented capability",
                            ))
                        }
                    },
                };
                if let Some(e) = leaf {
                    to_persist.push(e);
                }
            }
            // Each ancestor link, plus every `system/peer` and signature the
            // request carried for them. The chain walk is over `included`
            // because that is where a presented chain lives.
            let mut cursor = presented.and_then(|p| p.parent);
            let mut depth = 0usize;
            while let Some(h) = cursor {
                depth += 1;
                // The §5.5 depth ceiling, spelled locally rather than taking a
                // dependency on `core/protocol` from an extension: this is a
                // defensive loop bound, not the normative check (the chain was
                // already verified at dispatch).
                if depth > 32 {
                    break;
                }
                let Some(link) = ctx.included.get(&h).cloned() else {
                    break;
                };
                let next = entity_capability::CapabilityToken::from_entity(&link)
                    .ok()
                    .and_then(|t| t.parent);
                to_persist.push(link);
                cursor = next;
            }
            if presented.is_some() {
                presented_chain = to_persist.clone();
            }
            // ⚠ **Signatures and identities are taken by TYPE, not by name.** A
            // signature is keyed in `included` by its own content hash, which
            // nothing names, so it cannot be fetched by hash — the same reason
            // the deleted `chain_verifies_rooted_here` took a `carried` slice.
            for e in ctx.included.values() {
                if e.entity_type == "system/signature" || e.entity_type == entity_types::TYPE_PEER {
                    to_persist.push(e.clone());
                }
            }
            for e in to_persist {
                if !self.content_store.has(&e.content_hash) {
                    let _ = self.content_store.put(e);
                }
            }
        }

        let mut handler_fields: Vec<(Value, Value)> = vec![(
            Value::Text("interface".into()),
            entity_ecf::text(&interface_path),
        )];
        if let Some(max_scope) = manifest.get("max_scope") {
            handler_fields.push((Value::Text("max_scope".into()), clone_value(max_scope)));
        }
        if let Some(internal_scope) = manifest.get("internal_scope") {
            handler_fields.push((
                Value::Text("internal_scope".into()),
                clone_value(internal_scope),
            ));
        }
        if let Some(expression_path) = manifest.get("expression_path") {
            handler_fields.push((
                Value::Text("expression_path".into()),
                clone_value(expression_path),
            ));
        }
        // ECF canonical key ordering (length, then byte order).
        handler_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        let manifest_entity = match Entity::new(
            "system/handler",
            entity_ecf::to_ecf(&Value::Map(handler_fields)),
        ) {
            Ok(e) => e,
            Err(err) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("build handler manifest entity: {}", err),
                    ),
                ))
            }
        };

        // V7 §6.2 / spec-gap §S1: the handlers handler MUST sign the self-
        // issued grant. Dispatch verifies signatures at load time
        // (`load_local_handler_grant`) — without one, the grant fails closed
        // at the next dispatch and the just-registered handler is unreachable.
        let sig_bytes = self.keypair.sign(&grant_entity.content_hash.to_bytes());
        let sig_data = entity_types::SignatureData {
            target: grant_entity.content_hash,
            signer: self.identity_hash,
            signature: sig_bytes,
        };
        let sig_entity = match sig_data.to_entity() {
            Ok(e) => e,
            Err(err) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("build grant signature entity: {}", err),
                    ),
                ))
            }
        };

        // Atomic install: interface → grant → signature → handler entity.
        // Order matters so downstream lookups (handler.interface, dispatch,
        // capability check, signature verification) resolve in dependency
        // order. Signature must be in place before the manifest is published,
        // otherwise a concurrent dispatch could load the manifest, follow it
        // to the unsigned grant, and fail-close.
        let interface_qualified = self.qualify(&interface_path);
        let grant_qualified = self.qualify(&format!("system/capability/grants/{}", pattern));

        if let Err(refused) = self.put_at(&interface_qualified, interface_entity).await {
            return Ok(refused);
        }
        // v7.74 §3.4: the grant's signature at its §3.5 invariant pointer —
        // ⛔ **through `keep`** (post-`0.8.3.30` C §2 items 3a, 3c: the peer
        // keeps the signatures over its own handler grants, and a handler of
        // the peer's own keeps through `keep` as well). This was `put_at`, a raw
        // put + set that `signature_bind_sites.rs` could not see.
        //
        // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6): kept
        // BEFORE the grant binds, the grant held until then by `window`; the
        // grant's binding below then holds it.
        let window = entity_store::Retentions::new();
        let kept = match self.keypair.peer_entity() {
            Err(e) => Err(e.to_string()),
            Ok(identity) => self
                .keep_ahead(&sig_entity, &identity, &window)
                .await
                .map_err(|r| r.message()),
        };
        if let Err(e) = kept {
            return Ok(HandlerResult::error(
                STATUS_INTERNAL,
                error_entity(
                    "internal_error",
                    &format!("grant signature was not kept: {e}"),
                ),
            ));
        }
        // ⛔ **The authority `register` stores at a caller's request is HELD
        // while its grant is bound, and released when it is not** (post-
        // `0.8.3.30` C DRAFT 10 item 3c). The chain was persisted above (S-10)
        // and retained by nothing, so `keep` of a link's signature after a
        // `register` answered `404 target_not_held` — go's `46467aa` had the
        // same gap. One generation per grant at the grant's path: `unregister`
        // releases it, and a plain `tree:put` or a later `register` that
        // replaces the grant ends it at the commit (`RetentionEndHook`). Per
        // target: a replacement whose chain holds the same link keeps it held.
        // The peer's own act presents no chain and retains nothing here.
        let generation = (!presented_chain.is_empty()).then(|| {
            self.retentions.begin_bound(
                &grant_qualified,
                &grant_authority(&grant_entity).unwrap_or_default(),
            )
        });
        let kept = match generation.as_ref() {
            Some(g) => Some(
                self.keep_chain(&presented_chain, &ctx.included, g.effect())
                    .await,
            ),
            None => None,
        };
        if let Some(Err(entity_handler::KeepRefusal::Storage {
            status,
            code,
            message,
        })) = kept
        {
            if let Some(g) = generation {
                self.abandon(g).await;
            }
            return Ok(HandlerResult::error(
                status,
                error_entity(code, &format!("keep the registration's chain: {message}")),
            ));
        }
        if let Some(Err(entity_handler::KeepRefusal::Internal(e))) = kept {
            if let Some(g) = generation {
                self.abandon(g).await;
            }
            return Ok(HandlerResult::error(
                STATUS_INTERNAL,
                error_entity(
                    "internal_error",
                    &format!("keep the registration's chain: {e}"),
                ),
            ));
        }
        // ⛔ -K §5.1, by subject: a grant with no `minted_under` (the peer's
        // own `register`) is a root this peer signed that verifies if a handler
        // presents it (a continuation's `dispatch_capability`), so it is
        // recorded before it binds. A caller-requested grant carries
        // `minted_under` and is refused whenever presented (B C-10), so it is
        // never honored as a root and owes no record.
        if grant_token.minted_under.is_none() {
            if let Err(e) = self.note_issuance(&grant_entity).await {
                if let Some(g) = generation {
                    self.abandon(g).await;
                }
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "register: the grant's issuance record",
                ));
            }
        }
        if let Err(refused) = self.put_at(&grant_qualified, grant_entity.clone()).await {
            if let Some(g) = generation {
                self.abandon(g).await;
            }
            return Ok(refused);
        }
        if let Some(g) = generation {
            // ⛔ A failed read settles nothing: the generation stays held
            // (storage kept until the path's own end event), never released
            // on a read that could not establish what is bound.
            if let Err(e) = g
                .settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
                .await
            {
                tracing::warn!(path = %grant_qualified, error = %e, "register: the retention could not be settled; it stays held");
            }
        }
        if let Err(refused) = self.put_at(&qualified_pattern, manifest_entity).await {
            return Ok(refused);
        }

        // Optional: install type definitions provided in the request.
        if let Some(types_map) = params_data.get("types").and_then(|v| v.as_map()) {
            for (k, v) in types_map {
                let type_name = match k.as_text() {
                    Some(s) => s.to_string(),
                    None => continue,
                };
                let type_path = self.qualify(&format!("system/type/{}", type_name));
                let type_entity =
                    match Entity::new("system/type", entity_ecf::to_ecf(&clone_value(v))) {
                        Ok(e) => e,
                        Err(err) => {
                            return Ok(HandlerResult::error(
                                STATUS_INTERNAL,
                                error_entity(
                                    "internal_error",
                                    &format!("build type entity for {}: {}", type_name, err),
                                ),
                            ))
                        }
                    };
                if let Err(refused) = self.put_at(&type_path, type_entity).await {
                    return Ok(refused);
                }
            }
        }

        let result_data = entity_ecf::cbor_map! {
            "grant" => clone_grant_for_result(&grant_entity),
            "pattern" => entity_ecf::text(&pattern)
        };
        let result_entity = match Entity::new(
            "system/handler/register-result",
            entity_ecf::to_ecf(&result_data),
        ) {
            Ok(e) => e,
            Err(err) => {
                return Ok(HandlerResult::error(
                    STATUS_INTERNAL,
                    error_entity(
                        "internal_error",
                        &format!("build register-result entity: {}", err),
                    ),
                ))
            }
        };

        tracing::info!(
            pattern = %pattern,
            "handler registered"
        );

        Ok(HandlerResult::ok(result_entity))
    }

    async fn handle_unregister(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Path-as-resource (PROPOSAL-PATH-AS-RESOURCE-HYGIENE §3.4, P-V7-2):
        // resource = `system/handler/{pattern}`. The
        // `system/handler/unregister-request` wrapper is eliminated; params
        // is the empty-params shape (`primitive/any` with `a0` data) and is
        // ignored here.
        // §6.13 + §3.3 + §5.2's subject rule (0.8.2.20) — see `handle_register`.
        let qualified_resource = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "unregister (system/handler/{pattern})",
        ) {
            Ok(p) => p,
            Err(e) => return Ok(e),
        };
        let pattern = match parse_handler_resource_pattern(&qualified_resource) {
            Some(p) => p,
            None => {
                return Ok(HandlerResult::error(
                    STATUS_BAD_REQUEST,
                    error_entity(
                        "malformed_resource",
                        "resource must be system/handler/{pattern}",
                    ),
                ))
            }
        };

        if is_reserved_system_pattern(&pattern) {
            return Ok(HandlerResult::error(
                STATUS_FORBIDDEN,
                error_entity(
                    "forbidden_pattern",
                    &format!(
                        "this peer does not accept handler unregistration at \
                         system/* paths (deployment policy): {}",
                        pattern
                    ),
                ),
            ));
        }

        let qualified_pattern = self.qualify(&pattern);
        // ⛔ A registration this peer cannot READ is not an absent one: `500`,
        // never `404 not_registered` about a handler that is bound (K-41).
        let existing = match self.location_index.lookup(&qualified_pattern).await {
            Ok(Some(h)) => h,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/handler:unregister: the registration",
                ))
            }
            Ok(None) => {
                return Ok(HandlerResult::error(
                    STATUS_NOT_FOUND,
                    error_entity(
                        "not_registered",
                        &format!("no handler registered at pattern: {}", pattern),
                    ),
                ))
            }
        };
        let ent = match self.content_store.load(&existing).await {
            Ok(Some(e)) if e.entity_type == "system/handler" => e,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "system/handler:unregister: the registration",
                ))
            }
            Ok(_) => {
                return Ok(HandlerResult::error(
                    STATUS_NOT_FOUND,
                    error_entity(
                        "not_registered",
                        &format!("no handler entity at pattern: {}", pattern),
                    ),
                ))
            }
        };
        let _ = ent;

        let interface_qualified = self.qualify(&format!("system/handler/{}", pattern));
        let grant_qualified = self.qualify(&format!("system/capability/grants/{}", pattern));
        // ⛔ **`unregister` removes NO signature `[MUST]`** (S-7 rev 5; §6.2,
        // §6.13(a), ruling Q-33).
        //
        // *"`unregister` unbinds the manifest, the interface and the grant at
        // `system/capability/grants/{pattern}`. **It removes no signature**: a
        // signature is not authority (markers are, S-7), and a verified
        // signature binding is never displaced (S-10). An orphaned signature
        // is harmless."*
        //
        // ⛔ **What the removed code actually did.** It read whatever token
        // `grants/{pattern}` named *at the time* and deleted the signature at
        // that token's slot — and **that path is writable by anyone holding a
        // capability on it**. So: rebind `grants/{pattern}` to another token
        // this peer had signed, then `unregister`, and **that** token's
        // verified signature was deleted. The caller never named the token it
        // destroyed. Keystone's M1 found this class in itself (rev 5 §11.2,
        // keystone C-1/C-2), and K-23 now drives it:
        // *"`grants/{pattern}` rebound to another signed token, then
        // `unregister` → that token's signature still bound."*
        //
        // ⚠ **Not changed:** `unregister` at a `system/*` pattern stays
        // authorized by the capability check alone. Q-33's `system/*` half was
        // **not taken** — landed `0.8.2.13` withdrew the prefix rule on
        // purpose, and reinstating it here would be a seat acting on half a
        // finding arch declined.
        //
        // ⛔ An unbind the pipeline refused is answered with its pair, and
        // nothing after it runs: the grant's retention is released only once
        // the grant is no longer bound.
        for path in [&qualified_pattern, &interface_qualified, &grant_qualified] {
            if let Err(refused) = self.unbind(path).await {
                return Ok(refused);
            }
        }
        // C DRAFT 10 item 3c: the registration's authority is no longer bound,
        // so its retention ends — after the unbinding. A link another bound
        // authority relies on stays held.
        self.retentions.release_bound_at(&grant_qualified);

        tracing::info!(pattern = %pattern, "handler unregistered");

        let status_data = entity_ecf::cbor_map! {
            "status" => entity_ecf::integer(STATUS_OK as i64)
        };
        let status_entity = Entity::new("system/protocol/status", entity_ecf::to_ecf(&status_data))
            .expect("status entity");
        Ok(HandlerResult::ok(status_entity))
    }

    fn qualify(&self, path: &str) -> String {
        if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}/{}", self.local_peer_id, path)
        }
    }

    /// Store `entity` and bind it at `qualified_path`: `Err(refusal)` when
    /// either did not land. A halt (committed, a consumer stopped the chain)
    /// answers as before.
    async fn put_at(&self, qualified_path: &str, entity: Entity) -> Result<(), HandlerResult> {
        let h = self.content_store.put(entity).map_err(|e| {
            HandlerResult::error(
                STATUS_INTERNAL,
                error_entity("internal_error", &format!("content store put: {}", e)),
            )
        })?;
        let cascade = self
            .pipeline
            .set_async(qualified_path, h, EmitContext::default())
            .await;
        match entity_handler::write_refusal_result(&cascade, qualified_path) {
            Some(refused) => Err(refused),
            None => Ok(()),
        }
    }

    /// Unbind `qualified_path`: `Err(refusal)` when the removal did not land.
    async fn unbind(&self, qualified_path: &str) -> Result<(), HandlerResult> {
        let (_, cascade) = self
            .pipeline
            .remove_async(qualified_path, EmitContext::default())
            .await;
        match entity_handler::write_refusal_result(&cascade, qualified_path) {
            Some(refused) => Err(refused),
            None => Ok(()),
        }
    }

    /// `keep_ahead`, awaited, on the handler's pipeline.
    async fn keep_ahead(
        &self,
        signature: &Entity,
        identity: &Entity,
        window: &entity_store::Retentions,
    ) -> Result<entity_handler::Kept, entity_handler::KeepRefusal> {
        entity_handler::keep_ahead_async(
            signature,
            identity,
            self.content_store.as_ref(),
            self.pipeline.as_ref(),
            window,
            EmitContext::default(),
        )
        .await
        .0
    }

    /// `keep_chain`, awaited, on the handler's pipeline.
    async fn keep_chain(
        &self,
        chain: &[Entity],
        included: &std::collections::HashMap<Hash, Entity>,
        effect: &str,
    ) -> Result<(), entity_handler::KeepRefusal> {
        entity_handler::keep_chain_async(
            chain,
            included,
            effect,
            self.content_store.as_ref(),
            self.pipeline.as_ref(),
            &self.retentions,
        )
        .await
    }

    /// The grant's issuance record (`record_issuance_async`), on the handler's pipeline.
    async fn note_issuance(&self, root: &Entity) -> Result<(), entity_store::StoreError> {
        entity_handler::record_issuance_async(
            &self.local_peer_id,
            root,
            self.content_store.as_ref(),
            self.pipeline.as_ref(),
        )
        .await
    }

    /// The binding did not happen: end the generation through reads that wait
    /// and fail. A failed read ends nothing (the generation stays held).
    async fn abandon(&self, g: entity_store::BoundRetention<'_>) {
        if let Err(e) = g
            .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await
        {
            tracing::warn!(error = %e, "register: the retention could not be abandoned; it stays held");
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for HandlersHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "register" => self.handle_register(ctx).await,
            "unregister" => self.handle_unregister(ctx).await,
            other => Ok(HandlerResult::error(
                STATUS_NOT_SUPPORTED,
                error_entity(
                    "unsupported_operation",
                    &format!("system/handler does not support operation: {}", other),
                ),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "handler"
    }

    fn operations(&self) -> &[&str] {
        &["register", "unregister"]
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn decode_data(entity: &Entity) -> Option<Value> {
    ciborium::from_reader(entity.data.as_slice()).ok()
}

fn data_str(data: &Value, key: &str) -> Option<String> {
    data.get(key).and_then(|v| v.as_text()).map(String::from)
}

fn clone_value(v: &Value) -> Value {
    v.clone()
}

/// Decode an optional grant-entries array. Returns:
///   Ok(None) — the field is absent (no `requested_scope` and no `internal_scope`)
///   Ok(Some(vec![])) — present but empty (§S3: pure-functional handler)
///   Ok(Some(_)) — present and well-formed
///   Err(msg) — present but malformed
///
/// Distinguishes "missing scope" (rejected by caller) from "empty scope"
/// (valid pure-functional handler per spec-gap §S3). An earlier version
/// collapsed the latter into the former.
fn decode_grant_entries(
    value: Option<&Value>,
) -> Result<Option<Vec<entity_capability::GrantEntry>>, String> {
    let arr = match value {
        Some(v) => match v.as_array() {
            Some(a) => a,
            None => return Err("expected array".into()),
        },
        None => return Ok(None),
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let parsed = entity_capability::decode_grant_entry(entry)
            .map_err(|e| format!("decode grant entry: {}", e))?;
        out.push(parsed);
    }
    Ok(Some(out))
}

/// Inline a grant entity for the register-result. The result type expects a
/// `system/capability/token` value; we pass through the grant entity's data
/// as a CBOR map preserving the wire-canonical bytes.
fn clone_grant_for_result(grant_entity: &Entity) -> Value {
    ciborium::from_reader(grant_entity.data.as_slice()).unwrap_or(Value::Null)
}

fn error_entity(code: &str, message: &str) -> Entity {
    let data = entity_ecf::cbor_map! {
        "code" => entity_ecf::text(code),
        "message" => entity_ecf::text(message)
    };
    Entity::new(entity_types::TYPE_ERROR, entity_ecf::to_ecf(&data)).expect("error entity")
}

/// Does this peer decline to (un)register a handler at `pattern`?
///
/// **The protocol rule this implemented is WITHDRAWN (0.8.2.13), and the
/// behaviour is kept deliberately.** §6.2 carried *"Implementations MUST NOT
/// allow user-installed handlers to register at `system/*` paths"* and §9.1
/// carried the matching conformance row; both are gone. Install authorization at
/// any path — `system/*` included — is now the standard dispatch capability
/// check on `resource` (§6.2, §6.13), which this handler already runs one layer
/// up. The withdrawal names the defect precisely: the rule *"named a party —
/// 'user' — that this specification does not define"*, and our refusal message
/// quoted that undefined word back to the caller, which is why the wording
/// changed with it.
///
/// **Keeping the refusal is conformant, and so is dropping it.** §6.2's
/// informative paragraph is explicit: *"Many deployments will therefore choose
/// not to issue grants covering `system/*` install paths, or to refuse such
/// registrations outright once the peer is composed and running. Whether to do
/// so is a deployment decision, not a protocol constraint"*, and §9.1 says a
/// peer that refuses *"is applying deployment policy and remains conformant; so
/// does one that permits them."* A handler bound over `system/tree` replaces the
/// peer's own store operations for every subsequent dispatch, so refusing is the
/// posture this peer takes.
///
/// **Two live cross-impl facts, recorded so the next reader does not re-derive
/// them.** core-go's harness still *requires* the refusal —
/// `core_register_reserved_refused` (`cmd/internal/validate/core_register_gate.go`)
/// declares it a MUST citing *"V7 §6.6"*, and §6.6 no longer says anything about
/// the prefix. That check is a tolerance keyed on the pre-ruling answer, exactly
/// the shape `AGENTS.md` warns about, and it is why removing this refusal would
/// turn a green cross-impl row red for a conformant reason. Second: `403
/// forbidden_pattern` is not a §3.3 core code, and with the rule withdrawn there
/// is no longer a core sentence behind it — it stands as this extension's domain
/// code for a domain refusal, which is what 0.8.2.9 permits. Both are routed;
/// neither is a reason to change behaviour ahead of a ruling.
fn is_reserved_system_pattern(pattern: &str) -> bool {
    pattern == "system" || pattern.starts_with("system/")
}

/// Strip the peer prefix and `system/handler/` to derive the bare pattern from
/// a peer-qualified resource path (`/{peer_id}/system/handler/{pattern}`).
/// Tolerates a leading slash on inputs that don't match the 46-char Base58
/// peer-id heuristic (so synthetic test peer IDs still work).
fn parse_handler_resource_pattern(qualified_resource: &str) -> Option<String> {
    let bare = entity_entity::EntityUri::strip_peer_prefix(qualified_resource);
    let trimmed = bare.trim_start_matches('/');
    // If strip_peer_prefix didn't recognize the leading segment as a peer id,
    // we may still see "{anything}/system/handler/{pattern}" — try to find
    // the marker anywhere from the start.
    let after = match trimmed.strip_prefix("system/handler/") {
        Some(p) => p,
        None => {
            // Scan for "/system/handler/" inside the path.
            let needle = "/system/handler/";
            trimmed.find(needle).map(|i| &trimmed[i + needle.len()..])?
        }
    };
    if after.is_empty() {
        return None;
    }
    Some(after.to_string())
}

#[cfg(test)]
mod tests {
    // Rows plant and read fixtures through the index's synchronous primitives
    // (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_capability::{GrantEntry, IdScope, PathScope};
    use entity_store::{MemoryContentStore, MemoryLocationIndex};
    use std::collections::HashMap;

    // ⚠ **MUST decode as a peer-id, not merely look Base58** — 0.8.2.29 /
    // 0.8.3.20 canonicalize both operands of the `peers` match (§3.6 rule 4), and
    // a value that does not decode is unresolvable, which DENIES. The previous
    // literal here was readable and decoded to nothing; it reddened 13 rows for a
    // reason none of them was about. This is
    // `PeerId::from_public_key(&[0x11; 32])` — re-derive, never hand-edit.
    const TEST_PID: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";

    /// The test peer's own identity. A presented capability THIS peer granted
    /// is read in this peer's frame (§5.5a surface 4, §1.3 item 4); a granter
    /// hash with no `system/peer` behind it is unresolvable and refuses (X-12).
    fn test_identity_hash() -> Hash {
        entity_crypto::Keypair::from_seed([7u8; 32])
            .peer_entity()
            .unwrap()
            .content_hash
    }

    /// [`test_handler`] over a store whose bodies a test can make unreadable.
    fn cold_handler(store: Arc<entity_store::testing::ColdBodiesStore>) -> HandlersHandler {
        let kp = entity_crypto::Keypair::from_seed([7u8; 32]);
        let identity_hash = kp.peer_entity().unwrap().content_hash;
        HandlersHandler::new(
            store,
            Arc::new(MemoryLocationIndex::new()),
            TEST_PID.to_string(),
            identity_hash,
            IdentityKeypair::Ed25519(kp),
        )
    }

    fn test_handler() -> HandlersHandler {
        // The identity hash IS the keypair's identity: the grant signature
        // now goes through `keep`, which refuses a signature whose `signer`
        // is not the identity it is kept with (this fixture used an arbitrary
        // hash, which no reader could ever have verified).
        let kp = entity_crypto::Keypair::from_seed([7u8; 32]);
        let identity_hash = kp.peer_entity().unwrap().content_hash;
        HandlersHandler::new(
            Arc::new(MemoryContentStore::new()),
            Arc::new(MemoryLocationIndex::new()),
            TEST_PID.to_string(),
            identity_hash,
            IdentityKeypair::Ed25519(kp),
        )
    }

    fn build_register_request(
        pattern: &str,
        with_scope: bool,
        expression_path: Option<&str>,
    ) -> Entity {
        let mut manifest_fields = vec![
            (Value::Text("name".into()), entity_ecf::text("testhandler")),
            (
                Value::Text("operations".into()),
                Value::Map(vec![(
                    entity_ecf::text("run"),
                    Value::Map(vec![(
                        entity_ecf::text("input_type"),
                        entity_ecf::text("primitive/any"),
                    )]),
                )]),
            ),
            (Value::Text("pattern".into()), entity_ecf::text(pattern)),
        ];
        if with_scope {
            // internal_scope: minimal grant covering the pattern itself
            let scope_entry = Value::Map(vec![
                (
                    entity_ecf::text("handlers"),
                    Value::Map(vec![(
                        entity_ecf::text("include"),
                        Value::Array(vec![entity_ecf::text(pattern)]),
                    )]),
                ),
                (
                    entity_ecf::text("operations"),
                    Value::Map(vec![(
                        entity_ecf::text("include"),
                        Value::Array(vec![entity_ecf::text("run")]),
                    )]),
                ),
                (
                    entity_ecf::text("resources"),
                    Value::Map(vec![(
                        entity_ecf::text("include"),
                        Value::Array(vec![entity_ecf::text(format!("{}/*", pattern))]),
                    )]),
                ),
            ]);
            manifest_fields.push((
                Value::Text("internal_scope".into()),
                Value::Array(vec![scope_entry]),
            ));
        }
        if let Some(p) = expression_path {
            manifest_fields.push((Value::Text("expression_path".into()), entity_ecf::text(p)));
        }
        manifest_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });

        let req_data = entity_ecf::cbor_map! {
            "manifest" => Value::Map(manifest_fields)
        };
        Entity::new(
            "system/handler/register-request",
            entity_ecf::to_ecf(&req_data),
        )
        .unwrap()
    }

    /// PROPOSAL-PATH-AS-RESOURCE-HYGIENE empty-params shape: a `primitive/any`
    /// entity whose data is the canonical CBOR encoding of an empty map (`a0`).
    fn empty_params() -> Entity {
        Entity::new("primitive/any", vec![0xa0]).unwrap()
    }

    fn ctx_with_params(params: Entity, op: &str, target_pattern: &str) -> HandlerContext {
        // Path-as-resource: resource = system/handler/{pattern}, peer-qualified
        // (mirrors what dispatch does for real EXECUTEs).
        let resource_path = format!("/{}/system/handler/{}", TEST_PID, target_pattern);
        // ⛔ **S-15 FORCED EVERY REGISTER FIXTURE TO CARRY AN AUTHORITY, and
        // that change to the fixtures IS part of the finding** (revision 14).
        // `register` now mints a grant bounded by the caller's **presented
        // capability**, so a context with no principal is refused — which is
        // correct, and which no fixture here had to supply before, because the
        // mint was compared with nothing a caller held.
        //
        // The authority is deliberately WIDE (`/*/*`, every handler and
        // operation) so the rows below keep measuring what they were written
        // for — pattern derivation, codes, idempotency — and not S-15's bound.
        // The bound has its own rows.
        let presented = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: entity_capability::Granter::Single(test_identity_hash()),
            grantee: Hash::compute("test", b"author"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let presented_hash = presented.to_entity().unwrap().content_hash;
        HandlerContext {
            handler_grant: None,
            caller_capability: Some(presented.clone()),
            // §6.8 row 1's authority is the PRINCIPAL; `caller_capability` is
            // attribution and the two are equal only on an inbound wire
            // dispatch, which is what this fixture models.
            principal_capability: Some(presented),
            serve_bound: Some(entity_capability::ServeBound::for_handler(
                Some(entity_capability::unrestricted_handler_scope()),
                &entity_capability::CapabilityToken {
                    minted_under: None,
                    grants: Vec::new(),
                    granter: entity_capability::Granter::Single(Hash::zero()),
                    grantee: Hash::zero(),
                    parent: None,
                    created_at: 0,
                    expires_at: None,
                    not_before: None,
                    delegation_caveats: None,
                    nonce: None,
                },
            )),
            peer_root: false,
            execute: Entity::new(
                "system/protocol/execute",
                entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "operation" => entity_ecf::text(op),
                    "uri" => entity_ecf::text("entity://test/system/handler")
                }),
            )
            .unwrap(),
            params,
            pattern: format!("/{}/system/handler", TEST_PID),
            suffix: String::new(),
            resource_target: Some(entity_capability::ResourceTarget {
                targets: vec![resource_path],
                exclude: vec![],
            }),
            author: Some(Hash::compute("test", b"author")),
            request_id: "test-req".to_string(),
            operation: op.to_string(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            // S-15 rule 3: `parent` on the minted grant is THIS value.
            capability_hash: Some(presented_hash),
            handler_grant_hash: Some(Hash::compute("test", b"hgrant")),
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            session_peer_id: None,
            admit_carried: None,
        }
    }

    /// **ENTITY-CORE-PROTOCOL §3.3 (0.8.2.18), and this one is core's own row.**
    /// §6.13's `register`/`unregister` derive the pattern from
    /// `EXECUTE.resource.targets[0]`, so both require a resource: ABSENT answers
    /// `path_required`, MORE THAN ONE answers `ambiguous_resource`. The two
    /// inputs have different remedies — *supply a resource* is not *pick one* —
    /// and the code is what selects between them. Both were `ambiguous_resource`
    /// here.
    ///
    /// Driven as one table over both operations and both wrong shapes, with the
    /// **discriminating pair kept adjacent**: the absent rows and the
    /// more-than-one rows must answer DIFFERENT codes, which is the only thing
    /// that separates this fix from deleting one of the two codes.
    ///
    /// **Mutation RUN, not predicted** — see the two entries recorded below the
    /// test body.
    #[tokio::test(flavor = "multi_thread")]
    async fn absent_resource_is_path_required_and_two_targets_is_ambiguous() {
        let handler = test_handler();
        let one = format!("/{}/system/handler/app/echo", TEST_PID);
        let two = format!("/{}/system/handler/app/other", TEST_PID);

        for op in ["register", "unregister"] {
            let cases: Vec<(&str, Option<entity_capability::ResourceTarget>, &str)> = vec![
                ("absent", None, "path_required"),
                (
                    "empty targets",
                    Some(entity_capability::ResourceTarget {
                        targets: vec![],
                        exclude: vec![],
                    }),
                    "path_required",
                ),
                (
                    "two targets",
                    Some(entity_capability::ResourceTarget {
                        targets: vec![one.clone(), two.clone()],
                        exclude: vec![],
                    }),
                    "ambiguous_resource",
                ),
                // --- 0.8.2.20: the arity answers from the EFFECTIVE list ---
                // One target the caller excluded IS the absent case. This row is
                // the §6.13 half of `F68`/`CP-12a`: the dispatch-level check
                // SKIPS a self-excluded target, so `register` used to install a
                // handler at a path no authorization covered.
                (
                    "self-excluded lone target",
                    Some(entity_capability::ResourceTarget {
                        targets: vec![one.clone()],
                        exclude: vec![one.clone()],
                    }),
                    "path_required",
                ),
                // Two targets, one excluded → effective arity ONE, so this must
                // NOT be `ambiguous_resource`. It is the row that separates
                // *reduce* from *reject*, and it is what the seven
                // `rt.exclude.is_empty()` guards in this tree all failed: they
                // answered `ambiguous_resource` to any request carrying an
                // exclusion. It proceeds, so it is driven below rather than here.
                (
                    "lone PATTERN target",
                    Some(entity_capability::ResourceTarget {
                        targets: vec![format!("/{}/system/handler/app/*", TEST_PID)],
                        exclude: vec![],
                    }),
                    "malformed_resource",
                ),
            ];
            for (label, rt, want) in cases {
                let params = build_register_request("app/echo", true, None);
                let mut ctx = ctx_with_params(params, op, "app/echo");
                ctx.resource_target = rt;
                let r = handler.handle(&ctx).await.unwrap();
                assert_eq!(r.status, 400, "{op} / {label}");
                let got = entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .unwrap_or_default();
                assert_eq!(got, want, "{op} / {label}");
            }
        }
    }

    /// The row that separates **reduce** from **reject** (0.8.2.20), and the one
    /// every `rt.exclude.is_empty()` guard in this tree got wrong in the strict
    /// direction: `targets:[P,Q] exclude:[P]` has an effective list of exactly
    /// one and MUST **proceed on Q**, not answer `ambiguous_resource`.
    ///
    /// Driven separately from the table above because its outcome is a success,
    /// and asserted on a WITNESS — the registered pattern — rather than on the
    /// status, because `register` answers 200 whichever of the two targets was
    /// selected. Status alone cannot tell `effective[0]` from `targets[0]` here;
    /// that is `GUIDE-CONFORMANCE` §2.4c's rule and the reason core-go's
    /// `resource_effective` case-D arm scores on the returned entity type.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_mixed_target_with_a_self_exclusion_registers_the_survivor() {
        let handler = test_handler();
        let excluded = format!("/{}/system/handler/app/excluded", TEST_PID);
        let survivor = format!("/{}/system/handler/app/echo", TEST_PID);

        let params = build_register_request("app/echo", true, None);
        let mut ctx = ctx_with_params(params, "register", "app/echo");
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec![excluded.clone(), survivor.clone()],
            exclude: vec![excluded.clone()],
        });
        let r = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            r.status, 200,
            "effective arity is one — an exclusion is applied, not rejected"
        );
        let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let got = v
            .as_map()
            .and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("pattern"))
                    .and_then(|(_, x)| x.as_text())
            })
            .unwrap_or_default()
            .to_string();
        assert_eq!(
            got, "app/echo",
            "the subject is effective[0] — `targets[0]` is the EXCLUDED path, and              a handler that counts the effective list and then indexes targets[0]              installs at a path nothing authorized while still answering 200"
        );
    }

    // **Mutation 1** — collapse the two new `path_required` arms back into the
    // catch-all (delete the `None` and `targets.is_empty()` arms from both
    // `handle_register` and `handle_unregister`): `absent_resource_is_path_
    // required_and_two_targets_is_ambiguous` reddens on its first absent row and
    // every other test in this file stays green.
    //
    // **Mutation 2** — relabel the catch-all `path_required` (the
    // relabel-instead-of-discriminate edit): the same row reddens, on the
    // **two targets** case rather than the absent one. Both mutations are named
    // because a single "it went red" would not say which half bit, and this test
    // short-circuits at its first failing assertion — the failure MESSAGE
    // (`{op} / {label}`) is what makes the two distinguishable, which is why it
    // carries the label rather than just the codes.

    #[tokio::test(flavor = "multi_thread")]
    async fn test_register_succeeds_for_app_pattern() {
        let handler = test_handler();
        let pattern = "app/echo";
        let req = build_register_request(pattern, true, Some("app/echo/expr"));
        let ctx = ctx_with_params(req, "register", pattern);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, "system/handler/register-result");

        // All three locations populated
        let pid = TEST_PID;
        assert!(
            handler
                .location_index
                .get(&format!("/{}/{}", pid, pattern))
                .is_some(),
            "manifest at pattern path"
        );
        assert!(
            handler
                .location_index
                .get(&format!("/{}/system/handler/{}", pid, pattern))
                .is_some(),
            "interface at /system/handler/{pattern}"
        );
        assert!(
            handler
                .location_index
                .get(&format!("/{}/system/capability/grants/{}", pid, pattern))
                .is_some(),
            "grant at /system/capability/grants/{pattern}"
        );

        // Manifest entity is system/handler with expression_path preserved
        let manifest_h = handler
            .location_index
            .get(&format!("/{}/{}", pid, pattern))
            .unwrap();
        let manifest_ent = handler
            .content_store
            .load(&manifest_h)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(manifest_ent.entity_type, "system/handler");
        let manifest_data = decode_data(&manifest_ent).unwrap();
        assert_eq!(
            data_str(&manifest_data, "expression_path"),
            Some("app/echo/expr".to_string())
        );
        assert_eq!(
            data_str(&manifest_data, "interface"),
            Some(format!("system/handler/{}", pattern))
        );
    }

    /// ⛔ **`-41-C` F4: a present `manifest.pattern` that differs from the
    /// resource's `{pattern}` by a single byte is `400
    /// manifest_pattern_mismatch`, and nothing is installed** — F4-a's
    /// `"system/tree"`, and the two this skipped: `""` (present, `-41-A` Z6)
    /// and a non-text value. **Controls:** `pattern: null` and no `pattern`
    /// are absent and install at the resource's pattern (F4-a arm (b)).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_present_manifest_pattern_that_differs_by_a_byte_is_refused() {
        let with_pattern = |value: Option<Value>| -> Entity {
            let req = build_register_request("app/echo", true, None);
            let mut data = decode_data(&req).unwrap();
            let Value::Map(top) = &mut data else {
                panic!("a map")
            };
            let Value::Map(manifest) = &mut top[0].1 else {
                panic!("a manifest map")
            };
            manifest.retain(|(k, _)| k.as_text() != Some("pattern"));
            if let Some(v) = value {
                manifest.push((Value::Text("pattern".into()), v));
            }
            Entity::new("system/handler/register-request", entity_ecf::to_ecf(&data)).unwrap()
        };
        for (label, value) in [
            ("F4-a \"system/tree\"", entity_ecf::text("system/tree")),
            ("\"\"", entity_ecf::text("")),
            ("a non-text pattern", Value::Integer(5.into())),
        ] {
            let handler = test_handler();
            let ctx = ctx_with_params(with_pattern(Some(value)), "register", "app/echo");
            let result = handler.handle(&ctx).await.unwrap();
            let data = decode_data(&result.result).unwrap();
            assert_eq!(
                (result.status, data_str(&data, "code")),
                (STATUS_BAD_REQUEST, Some("manifest_pattern_mismatch".into())),
                "{label}"
            );
            assert!(
                handler
                    .location_index
                    .get(&format!("/{}/system/handler/app/echo", TEST_PID))
                    .is_none(),
                "{label}: nothing is installed"
            );
        }
        for (label, value) in [("null", Some(Value::Null)), ("absent", None)] {
            let handler = test_handler();
            let ctx = ctx_with_params(with_pattern(value), "register", "app/echo");
            let result = handler.handle(&ctx).await.unwrap();
            assert_eq!(result.status, 200, "CONTROL: `pattern` {label} installs");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_register_rejects_system_patterns() {
        let handler = test_handler();
        let req = build_register_request("system/foo", true, None);
        let ctx = ctx_with_params(req, "register", "system/foo");

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_FORBIDDEN);
        let data = decode_data(&result.result).unwrap();
        assert_eq!(data_str(&data, "code"), Some("forbidden_pattern".into()));
    }

    /// CAP-1 / §6.2 step 3: `grant_scope = requested_scope or internal_scope or []`.
    /// An absent scope is the **pure-functional** handler, not a contract error —
    /// it registers 200 and installs a signed grant whose `grants` array is empty
    /// (the zero-authority ceiling), never a wildcard.
    ///
    /// Teeth: this is the in-process half of go's `empty_handler_grant_dispatches`,
    /// which failed here with `register returned status 400` while go and py both
    /// passed. Restoring the old `Ok(None) => 400 missing_scope` arm turns the
    /// status assertion red.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_register_absent_scope_installs_empty_grant() {
        let handler = test_handler();
        let req = build_register_request("app/no-scope", false, None);
        let ctx = ctx_with_params(req, "register", "app/no-scope");

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, 200,
            "an absent scope is §6.2's `or []`, not a 400"
        );

        // The grant must exist and must be empty — proving we defaulted to the
        // zero-authority ceiling rather than fabricating any authority at all.
        let pid = TEST_PID;
        let grant_h = handler
            .location_index
            .get(&format!("/{}/system/capability/grants/app/no-scope", pid))
            .expect("grant installed at /system/capability/grants/{pattern}");
        let grant_ent = handler.content_store.load(&grant_h).await.unwrap().unwrap();
        let token = entity_capability::CapabilityToken::from_entity(&grant_ent)
            .expect("grant decodes as a capability token");
        assert!(
            token.grants.is_empty(),
            "absent scope must yield the empty (zero-authority) grant, got {:?}",
            token.grants
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_register_409_when_already_registered() {
        let handler = test_handler();
        let pattern = "app/twice";

        let req1 = build_register_request(pattern, true, None);
        let ctx1 = ctx_with_params(req1, "register", pattern);
        let r1 = handler.handle(&ctx1).await.unwrap();
        assert_eq!(r1.status, 200);

        let req2 = build_register_request(pattern, true, None);
        let ctx2 = ctx_with_params(req2, "register", pattern);
        let r2 = handler.handle(&ctx2).await.unwrap();
        assert_eq!(r2.status, STATUS_CONFLICT);
        let data = decode_data(&r2.result).unwrap();
        assert_eq!(data_str(&data, "code"), Some("path_exists".into()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_unregister_round_trip() {
        let handler = test_handler();
        let pattern = "app/round-trip";

        let req = build_register_request(pattern, true, None);
        let ctx = ctx_with_params(req, "register", pattern);
        handler.handle(&ctx).await.unwrap();

        let pid = TEST_PID;
        assert!(handler
            .location_index
            .get(&format!("/{}/{}", pid, pattern))
            .is_some());

        // Empty-params for unregister per PROPOSAL-PATH-AS-RESOURCE-HYGIENE.
        let unreg = empty_params();
        let unreg_ctx = ctx_with_params(unreg, "unregister", pattern);
        let result = handler.handle(&unreg_ctx).await.unwrap();
        assert_eq!(result.status, 200);

        // All three locations gone
        assert!(handler
            .location_index
            .get(&format!("/{}/{}", pid, pattern))
            .is_none());
        assert!(handler
            .location_index
            .get(&format!("/{}/system/handler/{}", pid, pattern))
            .is_none());
        assert!(handler
            .location_index
            .get(&format!("/{}/system/capability/grants/{}", pid, pattern))
            .is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_unregister_404_when_not_registered() {
        let handler = test_handler();
        let unreg = empty_params();
        let ctx = ctx_with_params(unreg, "unregister", "app/missing");
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
        let data = decode_data(&result.result).unwrap();
        assert_eq!(data_str(&data, "code"), Some("not_registered".into()));
    }

    /// ⛔ **A registration this peer holds and cannot read is not an absent
    /// one** (PLAN-2026-11-18-a step 3, K-41). Read with `get`, the clobber
    /// check saw no handler and the second `register` overwrote the bound one
    /// (`200`). Now `(500, storage_error)`, and the bound manifest is still the
    /// one at the pattern.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_registration_that_cannot_be_read_is_a_storage_error_not_overwritten() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let handler = cold_handler(store.clone());
        let pattern = "app/unreadable";
        let r1 = handler
            .handle(&ctx_with_params(
                build_register_request(pattern, true, None),
                "register",
                pattern,
            ))
            .await
            .unwrap();
        assert_eq!(r1.status, 200);
        let bound = handler
            .location_index
            .get(&format!("/{TEST_PID}/{pattern}"))
            .expect("the first register bound the manifest");
        store.make_unreadable(bound);

        let r2 = handler
            .handle(&ctx_with_params(
                build_register_request(pattern, true, None),
                "register",
                pattern,
            ))
            .await
            .unwrap();
        let data = decode_data(&r2.result).unwrap();
        assert_eq!(
            (r2.status, data_str(&data, "code").as_deref()),
            (500, Some("storage_error")),
            "an unreadable registration was read as absent and overwritten"
        );
        assert_eq!(
            handler
                .location_index
                .get(&format!("/{TEST_PID}/{pattern}")),
            Some(bound),
            "nothing is written on a failed read"
        );

        // And `unregister` of it is not `404 not_registered`.
        let r3 = handler
            .handle(&ctx_with_params(empty_params(), "unregister", pattern))
            .await
            .unwrap();
        let data = decode_data(&r3.result).unwrap();
        assert_eq!(
            (r3.status, data_str(&data, "code").as_deref()),
            (500, Some("storage_error")),
            "an unreadable registration was answered as not registered"
        );
    }

    /// ⛔ **S-15 RULE 3 MOVED THIS GRANT'S `parent` FROM THE HANDLERS HANDLER'S
    /// OWN GRANT TO THE CALLER'S PRESENTED CAPABILITY** (revision 14).
    ///
    /// The row used to assert `parent == ctx.handler_grant_hash` — *"V7 §6.8
    /// attenuation chain: new grant.parent = handlers handler grant hash"* —
    /// which rooted the chain at the peer's own bootstrap grant. That is exactly
    /// why *"a one-hour token leaves a permanent handler, and **revoking the
    /// token leaves the handler running**"*: nothing on the chain was the
    /// caller's, so nothing the caller lost could reach it.
    ///
    /// `handler_grant_hash` is still set on the context and is still read — by
    /// §6.8's own-behalf row — it is just no longer this grant's parent.
    #[tokio::test(flavor = "multi_thread")]
    async fn register_chains_the_grant_to_the_callers_presented_capability() {
        let handler = test_handler();
        let req = build_register_request("app/chain", true, None);
        let mut ctx = ctx_with_params(req, "register", "app/chain");
        // The handlers-handler grant hash is deliberately set to something
        // DIFFERENT from the presented capability's, so the assertion below
        // cannot pass by the two being equal.
        let old_parent = Hash::compute("test", b"parent-grant");
        ctx.handler_grant_hash = Some(old_parent);
        let presented_hash = ctx.capability_hash.expect("fixture arms row 1");
        assert_ne!(
            presented_hash, old_parent,
            "the fixture must distinguish the two, or this row is vacuous"
        );

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200);

        let pid = TEST_PID;
        let grant_h = handler
            .location_index
            .get(&format!("/{}/system/capability/grants/app/chain", pid))
            .unwrap();
        let grant_ent = handler.content_store.load(&grant_h).await.unwrap().unwrap();
        let token = entity_capability::CapabilityToken::from_entity(&grant_ent).unwrap();
        assert_eq!(
            token.minted_under,
            Some(presented_hash),
            "S-15 rule 3: the minted grant records the PRESENTED capability's content \
             hash as `minted_under`, so revoking the caller's token revokes what it \
             minted (B C-10 renamed the field; `parent` is §5.5's link only)"
        );
        // ⛔ **And NO `parent`** — go's `s15_register_within_caller_is_that_grant`
        // asserts both halves, and the second is the one that matters: a grant
        // carrying rule 3's link in §5.5's field is a grant a verifier walks as
        // a chain, which is the two meanings C-10 split.
        assert!(
            token.parent.is_none(),
            "B C-10: the minted grant carries no `parent`. Linkage across it could never \
             hold anyway — this grant's granter is the local peer and its parent's \
             grantee is the caller — so one field holding both meanings is what made a \
             stored grant presentable"
        );
    }

    /// A capability link from `granter` (seed) to the test author, over every
    /// handler, with `parent`, signed by the granter: `(link, its signature,
    /// the granter's identity)`.
    fn signed_link(seed: u8, parent: Option<Hash>, created_at: u64) -> (Entity, Entity, Entity) {
        let kp = entity_crypto::Keypair::from_seed([seed; 32]);
        let identity = kp.peer_entity().unwrap();
        let link = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: entity_capability::Granter::Single(identity.content_hash),
            grantee: Hash::compute("test", b"author"),
            parent,
            created_at,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let sig = entity_types::SignatureData {
            target: link.content_hash,
            signer: identity.content_hash,
            signature: kp.sign(&link.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        (link, sig, identity)
    }

    /// `op` at `pattern` presenting `leaf`, carrying `carried`.
    fn presenting(op: &str, pattern: &str, leaf: &Entity, carried: &[&Entity]) -> HandlerContext {
        let params = if op == "register" {
            build_register_request(pattern, true, None)
        } else {
            empty_params()
        };
        let mut ctx = ctx_with_params(params, op, pattern);
        let token = entity_capability::CapabilityToken::from_entity(leaf).unwrap();
        ctx.caller_capability = Some(token.clone());
        ctx.principal_capability = Some(token);
        ctx.capability_hash = Some(leaf.content_hash);
        ctx.included = std::iter::once(leaf)
            .chain(carried.iter().copied())
            .map(|e| (e.content_hash, e.clone()))
            .collect();
        ctx
    }

    /// ⛔ **A core retention ends at its event** (post-`0.8.3.30` C DRAFT 10
    /// §6, item 3c; go's `signature_keep_core_retention_ends_at_unregister_or_
    /// replacement`). `register` under a link L nothing else holds → `keep` of
    /// L's signature succeeds; `unregister` → `target_not_held`; a register at
    /// the same pattern whose chain does not contain L → not held; one whose
    /// chain contains L (a link delegated from it) → held. **Before this,
    /// the first step failed**: the chain was persisted and retained by
    /// nothing, so L was never held at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_registrations_retention_ends_at_unregister_and_holds_per_target() {
        let retentions = Arc::new(entity_store::Retentions::new());
        let handler = test_handler().with_retentions(retentions.clone());
        let pattern = "app/c10";
        let (l, l_sig, granter) = signed_link(31, None, 1);
        let (other, other_sig, other_granter) = signed_link(32, None, 2);
        let (child, child_sig, child_granter) = signed_link(33, Some(l.content_hash), 3);
        let keep_l = async || {
            entity_handler::keep_with_identity_async(
                &l_sig,
                &granter,
                handler.content_store.as_ref(),
                &entity_store::Unhooked::new(handler.location_index.clone()),
                &retentions,
            )
            .await
        };
        let h = &handler;
        let call = |ctx: HandlerContext| async move {
            let r = h.handle(&ctx).await.unwrap();
            assert_eq!(r.status, 200, "{} answered {}", ctx.operation, r.status);
        };

        call(presenting("register", pattern, &l, &[&l_sig, &granter])).await;
        assert!(keep_l().await.is_ok(), "registered under L: L is held");
        call(presenting("unregister", pattern, &l, &[&l_sig, &granter])).await;
        assert!(
            matches!(
                keep_l().await,
                Err(entity_handler::KeepRefusal::TargetNotHeld)
            ),
            "unregister ended the registration's retention"
        );
        call(presenting(
            "register",
            pattern,
            &other,
            &[&other_sig, &other_granter],
        ))
        .await;
        assert!(
            matches!(
                keep_l().await,
                Err(entity_handler::KeepRefusal::TargetNotHeld)
            ),
            "a register whose chain does not contain L holds nothing of it"
        );
        call(presenting(
            "unregister",
            pattern,
            &other,
            &[&other_sig, &other_granter],
        ))
        .await;
        call(presenting(
            "register",
            pattern,
            &child,
            &[&child_sig, &child_granter, &l, &l_sig, &granter],
        ))
        .await;
        assert!(
            keep_l().await.is_ok(),
            "a register whose chain contains L holds it (per target)"
        );
    }

    /// X-12 at `register` (`POST-0.8.3.31-A` DRAFT 2 §5.5a surface 4): the
    /// grant this peer mints (`app/foo/*` → `/{P}/app/foo/*`) is read locally;
    /// the registrant's capability in its granter's frame. A foreign `*` is
    /// `/{X}/*` and covers nothing here — local-both admitted it.
    #[tokio::test(flavor = "multi_thread")]
    async fn x12_register_reads_the_presented_capability_in_its_granters_frame() {
        let handler = test_handler();
        let x = entity_crypto::Keypair::from_seed([0x5C; 32]);
        let x_entity = x.peer_entity().unwrap();
        let run = |resources: &str| {
            let presented = entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["*".into()]),
                    resources: PathScope::new(vec![resources.into()]),
                    operations: IdScope::new(vec!["*".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
                granter: entity_capability::Granter::Single(x_entity.content_hash),
                grantee: Hash::compute("test", b"author"),
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let mut ctx = ctx_with_params(
                build_register_request("app/foo", true, None),
                "register",
                "app/foo",
            );
            ctx.principal_capability = Some(presented.clone());
            ctx.caller_capability = Some(presented);
            ctx.included.insert(x_entity.content_hash, x_entity.clone());
            ctx
        };

        let result = handler.handle(&run("*")).await.unwrap();
        assert_eq!(
            result.status, 403,
            "a foreign `*` is the granter's namespace"
        );
        assert_eq!(
            data_str(&decode_data(&result.result).unwrap(), "code"),
            Some("scope_exceeds_authority".into())
        );
        let result = handler.handle(&run("/*/*")).await.unwrap();
        assert_eq!(result.status, 200, "control: a foreign `/*/*` covers it");
    }

    /// ⛔ **S-15 RULE 1 — a `register` beyond the caller's token is `403
    /// scope_exceeds_authority`** (revision 14; K-37's first row).
    #[tokio::test(flavor = "multi_thread")]
    async fn register_beyond_the_callers_capability_is_refused() {
        let handler = test_handler();
        // The caller holds `app/foo` and nothing else — the confused-deputy
        // premise, verbatim from S-15's threat line.
        let narrow = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/handler".into()]),
                resources: PathScope::new(vec![format!("/{TEST_PID}/app/foo")]),
                operations: IdScope::new(vec!["register".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(test_identity_hash()),
            grantee: Hash::compute("test", b"author"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        // …and asks for the whole store.
        let req = build_register_request("app/foo", true, None);
        let mut ctx = ctx_with_params(req, "register", "app/foo");
        ctx.principal_capability = Some(narrow.clone());
        ctx.caller_capability = Some(narrow);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, 403,
            "a handler grant may not exceed the registrant's token"
        );
        let data = decode_data(&result.result).unwrap();
        assert_eq!(
            data_str(&data, "code"),
            Some("scope_exceeds_authority".into()),
            "S-15 rule 1's code, and it is NOT `capability_denied` — that one is the \
             dispatch check's, and revision 14 moved `revoke` onto it precisely to keep \
             the two apart"
        );
        assert!(
            handler
                .location_index
                .get(&format!("/{}/system/capability/grants/app/foo", TEST_PID))
                .is_none(),
            "and nothing is minted — a refused register leaves no grant"
        );
    }

    /// ⛔ **S-15 RULE 2 — the minted grant expires with the caller's token, and
    /// the PEER sets it** (revision 14; K-37's `_within_caller_is_that_grant`
    /// row, which *"now also asserts `expires_at` and `parent`"*).
    #[tokio::test(flavor = "multi_thread")]
    async fn register_under_an_expiring_token_mints_an_expiring_grant() {
        let handler = test_handler();
        let expiry = 1_900_000_000_000u64;
        let mut presented = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: entity_capability::Granter::Single(test_identity_hash()),
            grantee: Hash::compute("test", b"author"),
            parent: None,
            created_at: 0,
            expires_at: Some(expiry),
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let req = build_register_request("app/timed", true, None);
        let mut ctx = ctx_with_params(req, "register", "app/timed");
        ctx.capability_hash = Some(presented.to_entity().unwrap().content_hash);
        ctx.principal_capability = Some(presented.clone());
        ctx.caller_capability = Some(presented.clone());

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, 200, "{:?}", result.result);
        let grant_h = handler
            .location_index
            .get(&format!("/{}/system/capability/grants/app/timed", TEST_PID))
            .unwrap();
        let token = entity_capability::CapabilityToken::from_entity(
            &handler.content_store.load(&grant_h).await.unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(
            token.expires_at,
            Some(expiry),
            "S-15 rule 2: `expires_at` is the presented capability's — *the peer sets \
             it, the caller does not*"
        );

        // CONTROL: a presented capability with no `expires_at` imposes none.
        // Without this arm the row above passes for an implementation that
        // stamps every grant with some expiry.
        presented.expires_at = None;
        let req2 = build_register_request("app/untimed", true, None);
        let mut ctx2 = ctx_with_params(req2, "register", "app/untimed");
        ctx2.capability_hash = Some(presented.to_entity().unwrap().content_hash);
        ctx2.principal_capability = Some(presented.clone());
        ctx2.caller_capability = Some(presented);
        assert_eq!(handler.handle(&ctx2).await.unwrap().status, 200);
        let grant_h2 = handler
            .location_index
            .get(&format!(
                "/{}/system/capability/grants/app/untimed",
                TEST_PID
            ))
            .unwrap();
        let token2 = entity_capability::CapabilityToken::from_entity(
            &handler
                .content_store
                .load(&grant_h2)
                .await
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            token2.expires_at, None,
            "control: *a presented capability with no `expires_at` imposes none*"
        );
    }

    #[test]
    fn test_is_reserved_system_pattern() {
        assert!(is_reserved_system_pattern("system"));
        assert!(is_reserved_system_pattern("system/anything"));
        assert!(is_reserved_system_pattern("system/handler/foo"));
        assert!(!is_reserved_system_pattern("app/foo"));
        assert!(!is_reserved_system_pattern("local/files"));
        assert!(!is_reserved_system_pattern("systemicon")); // false-prefix safety
    }

    // Suppress unused warnings on test-only imports
    #[allow(dead_code)]
    fn _imports_used() {
        let _: Option<GrantEntry> = None;
        let _: Option<PathScope> = None;
        let _: Option<IdScope> = None;
    }

    // -------------------------------------------------------------------
    // Step 4 (PLAN-2026-11-18-a): register and unregister through the
    // awaited pipeline, at the handler's real entry point.
    // -------------------------------------------------------------------

    fn piped_handler(
        inner: Arc<dyn LocationIndex>,
    ) -> (HandlersHandler, Arc<entity_store::NotifyingLocationIndex>) {
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner,
            Arc::new(|_| {}),
        ));
        let kp = entity_crypto::Keypair::from_seed([7u8; 32]);
        let identity_hash = kp.peer_entity().unwrap().content_hash;
        let h = HandlersHandler::new(
            Arc::new(MemoryContentStore::new()),
            pipeline.clone(),
            TEST_PID.to_string(),
            identity_hash,
            IdentityKeypair::Ed25519(kp),
        )
        .with_pipeline(pipeline.clone());
        (h, pipeline)
    }

    fn code_of(r: &HandlerResult) -> Option<String> {
        decode_data(&r.result).and_then(|d| data_str(&d, "code"))
    }

    /// Through the pipeline a register binds what it binds today, through
    /// the awaited keep — and an unregister unbinds it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_register_and_unregister_through_the_pipeline_bind_and_unbind() {
        let (handler, pipeline) = piped_handler(Arc::new(MemoryLocationIndex::new()));
        let pattern = "app/piped";
        let req = build_register_request(pattern, true, None);
        let result = handler
            .handle(&ctx_with_params(req, "register", pattern))
            .await
            .unwrap();
        assert_eq!(result.status, 200, "{:?}", code_of(&result));
        let grant = format!("/{TEST_PID}/system/capability/grants/{pattern}");
        for path in [
            format!("/{TEST_PID}/{pattern}"),
            format!("/{TEST_PID}/system/handler/{pattern}"),
            grant.clone(),
        ] {
            assert!(
                pipeline.lookup(&path).await.unwrap().is_some(),
                "{path} not bound"
            );
        }
        let out = handler
            .handle(&ctx_with_params(empty_params(), "unregister", pattern))
            .await
            .unwrap();
        assert_eq!(out.status, 200);
        assert!(pipeline.lookup(&grant).await.unwrap().is_none());
    }

    /// ⛔ **A register whose bind does not land is not a registration.** The
    /// index under the interface path cannot be read, so the pipeline refuses
    /// the write: `(500, storage_error)`, and no manifest is published. The
    /// synchronous `set` answered `200 register-result` for an interface that
    /// was never bound.
    ///
    /// **Mutation:** in `put_at`, answer `Ok(())` whatever
    /// `write_refusal_result` says; the register answers `200` and this goes
    /// red.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_register_whose_bind_is_refused_answers_500_storage_error() {
        let (handler, pipeline) = piped_handler(Arc::new(
            entity_store::testing::UnreadableUnder::new(format!("/{TEST_PID}/system/handler/")),
        ));
        let pattern = "app/refused";
        let req = build_register_request(pattern, true, None);
        let result = handler
            .handle(&ctx_with_params(req, "register", pattern))
            .await
            .unwrap();
        assert_eq!(
            (result.status, code_of(&result).as_deref()),
            (500, Some("storage_error"))
        );
        assert!(
            pipeline.get(&format!("/{TEST_PID}/{pattern}")).is_none(),
            "a manifest was published over an unbound interface"
        );
    }
}

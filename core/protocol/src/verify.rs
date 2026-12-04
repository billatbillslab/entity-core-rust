//! Request verification (§5.2).

use std::collections::BTreeMap;
// **`web_time`, not `std::time`** (AGENTS.md). `std::time::SystemTime::now()`
// panics outright on `wasm32-unknown-unknown` — "time not implemented on this
// platform" — and both call sites below are on the request-verification path,
// which every peer runs on every inbound request. In a browser that panic kills
// the dispatch task: no response is ever written and the caller waits out its
// full timeout with nothing logged on either side.
//
// It stayed invisible because a browser peer runs no listener, so inbound
// dispatch had never executed in wasm at all until the §7.4.1 responder path
// (`f00170c`) let a handshake complete. Note the `.unwrap_or_default()` below
// guards `duration_since`, not `now()`, so it never caught this.
//
// `web_time` re-exports the std types on native targets, so this is a no-op
// off-wasm.

use entity_capability::{CapabilityToken, Granter};
use entity_crypto::{verify_for_key_type, KeyType};
use entity_entity::{Entity, Envelope};
use entity_hash::{invariant_signature_path, Hash};
use entity_types::{PeerData, SignatureData, TYPE_CAP_TOKEN, TYPE_PEER};
use thiserror::Error;

use crate::ProtocolError;

/// Max capability chain depth (§5.5).
pub const MAX_CHAIN_DEPTH: u64 = 64;

/// Verify a signature against a signer's `system/peer` data, dispatching the
/// algorithm on the signer's `key_type` (v7.67 Phase 2 — MATRIX-M2). Returns
/// `true` iff the `key_type` is allocated, the public-key length matches the
/// scheme, and the signature checks out. Used by the chain-walk sites that
/// `continue` on failure.
fn peer_data_sig_ok(id: &PeerData, message: &[u8], signature: &[u8]) -> bool {
    match KeyType::from_label(&id.key_type) {
        Ok(kt) => verify_for_key_type(kt, &id.public_key, message, signature).is_ok(),
        Err(_) => false,
    }
}

/// Strict variant of [`peer_data_sig_ok`] for sites that propagate a typed
/// error rather than skipping. Maps an unallocated `key_type` to
/// [`ProtocolError::Invalid`] and a bad signature to
/// [`ProtocolError::InvalidSignature`].
fn verify_peer_data_sig(
    id: &PeerData,
    message: &[u8],
    signature: &[u8],
) -> Result<(), ProtocolError> {
    let kt =
        KeyType::from_label(&id.key_type).map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    verify_for_key_type(kt, &id.public_key, message, signature)
        .map_err(|_| ProtocolError::InvalidSignature)
}

/// Verified request data extracted during verification.
#[derive(Debug)]
pub struct VerifiedRequest {
    pub author_hash: Hash,
    pub capability_hash: Hash,
    /// Decoded capability token for permission checking in dispatch.
    pub capability: CapabilityToken,
    pub request_id: String,
    pub uri: String,
    pub operation: String,
    /// ⛔ **S-7 case (b): this is a granter revoking a link it granted, and it
    /// needs NO capability `[MUST]`.**
    ///
    /// *"Case (b) needs no capability: it is self-certifying, and a granter can
    /// only shrink authority it conferred."* So the dispatcher's
    /// `check_permission` is **skipped** when this is set — the authority was
    /// established by the chain predicate, not by scope.
    ///
    /// ⚠ **The dispatcher MUST read this field.** A verifier that admits a
    /// case-(b) revoke and then runs the ordinary scope check refuses it with
    /// `403 capability_denied` — which is precisely what both this seat and go
    /// measured (`security.revocation_by_granter_without_revoke_cap`), and it
    /// looks like the case-(b) logic was never written rather than like it ran
    /// and was overruled one layer up.
    pub case_b_revoke: bool,
}

/// ⛔ **Who "this peer" is, in BOTH spellings §5.5 needs `[MUST]`.**
///
/// A single-granter root is rooted here when the granter's `system/peer`
/// derives this peer's **`peer_id`**; a multi-granter root is valid here when
/// its `audience` **hash** equals this peer's `system/peer` **content hash**
/// (M6, rev 6). The two are different values and neither derives the other, so
/// a verifier that carries only one of them has to approximate the other.
///
/// ⚠ **The approximation that was available is unsound across seats.**
/// Resolving `audience` through `included` and comparing the derived `peer_id`
/// accepts a `system/peer` whose stored `peer_id` **field** disagrees with its
/// own key, where a hash compare refuses it: same bytes, two verdicts, which is
/// the cross-peer divergence [ADR-0012] exists to prevent — and it reads as
/// correct from inside this tree, because nothing here can see the other seat.
/// So the identity hash is **carried**, not derived.
///
/// Both fields are bare, never `Option`: a required value that can be `None` is
/// an omission that is both representable and invisible (`hello.timestamp`).
#[derive(Debug, Clone, Copy)]
pub struct LocalPeer<'a> {
    pub peer_id: &'a str,
    /// The content hash of **this peer's own `system/peer` entity**.
    pub identity: Hash,
}

impl<'a> LocalPeer<'a> {
    pub fn new(peer_id: &'a str, identity: Hash) -> Self {
        Self { peer_id, identity }
    }
}

/// Verify an EXECUTE request's integrity (§5.2).
///
/// Checks: content hash, signature, author identity, capability chain.
/// Does NOT check permission (that requires handler resolution first).
#[tracing::instrument(level = "debug", skip_all, fields(included = envelope.included.len()))]
pub fn verify_request(
    envelope: &Envelope,
    local: &LocalPeer<'_>,
) -> Result<VerifiedRequest, ProtocolError> {
    let execute = &envelope.root;

    // 1. V7 §1.2 v7.66 format-code dispatch precedes hash validation.
    //    An unsupported `content_hash_format` byte at this boundary
    //    surfaces as `400 unsupported_content_hash_format` (per §4.7
    //    normative status table) rather than masquerading as
    //    `HashMismatch` (which would mis-signal as a presentation error
    //    when the impl simply doesn't speak the format). The check fires
    //    on the EXECUTE root and on every `envelope.included` entity
    //    BEFORE their per-entity hash recompute (validate()).
    if !execute.content_hash.is_supported_format() {
        return Err(ProtocolError::UnsupportedContentHashFormat(
            execute.content_hash.algorithm,
        ));
    }
    for entity in envelope.included.values() {
        if !entity.content_hash.is_supported_format() {
            return Err(ProtocolError::UnsupportedContentHashFormat(
                entity.content_hash.algorithm,
            ));
        }
    }

    // 2. Validate content hash on the EXECUTE root.
    execute
        .validate()
        .map_err(|_| ProtocolError::HashMismatch)?;

    // 2b. Validate content hash on every envelope.included entity.
    //
    // PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §4 / `ENTITY-CBOR-ENCODING`
    // §5.4 (Entity Fidelity — the canonical home of this contract; the
    // MACHINE-SPEC §1.8 this used to cite is a RETIRED document, arch Q-2):
    // an entity's claimed hash MUST be verified before trust. Prior to this
    // pass only the root was checked; included caps, identities, signatures,
    // and chain entities reached downstream consumers with their claimed
    // hashes unverified — a forgery surface where a peer could substitute
    // an entity for a known hash via envelope manipulation (downstream
    // hash-keyed lookups like `included[h]` would index the substitute under
    // h, even though h ≠ recomputed(substitute.bytes)).
    //
    // ⛔ **That paragraph describes TWO checks and this loop used to run ONE.**
    // `validate()` answers *"is this entity self-consistent?"* — it recomputes
    // `Hash::compute(type, data)` and compares it to the entity's **own**
    // `content_hash` field. The sentence above is about something else: the
    // **map key**, which is the address every downstream lookup uses
    // (`included.get(&fields.granter)`, `.get(&fields.grantee)`,
    // `collect_authority_chain`'s resolver). Iterating `.values()` throws the
    // key away, so a **self-consistent entity filed under a foreign hash**
    // passed the guard written to stop exactly that — the comment named the
    // attack and the code checked the other half of it.
    //
    // Measured, not reasoned (`core/protocol/tests/included_key_binding.rs`):
    // file the attacker's own `system/peer` entity under a victim's identity
    // hash and `verify_capability_chain` returns `Ok(())` on a delegation the
    // victim never signed. The attacker needs **no key and no identity entity
    // of the victim's** — only the victim's identity *hash*, which is the
    // public `grantee` field of any capability the victim presents. Every
    // per-link check passes on its own terms: `sig.signer == cap.granter`, the
    // resolved entity is a `system/peer`, and `verify_peer_data_sig` verifies
    // the attacker's signature against the attacker's key, because that is the
    // key it just looked up under the victim's hash. So an observer of any
    // chain could mint a leaf off it, up to the parent's own scope.
    //
    // The invariant is a property of the map, not of a code path: **in a
    // content-addressed map the key IS the hash of the value** — see
    // [`verify_included_key_binding`]. Three sites enforce it, and the
    // mutations were run PER SITE rather than per behaviour:
    //
    // | site | mutation reddens |
    // |---|---|
    // | `entity_wire::decode_envelope` (the constructor, wire bytes) | the decoder row |
    // | `verify_capability_chain` (the `pub fn` returning the verdict) | the forgery row |
    // | **this call** | **nothing** |
    //
    // ⚠ **This call is defence in depth and is recorded as such rather than
    // described as a guard.** Every path that reaches it goes through the
    // decoder first and the chain verifier after, so no row in the suite can
    // redden on it alone. What it covers that neither of those does is the
    // **non-chain** hash-keyed lookups on an `Envelope` built in-process rather
    // than decoded: `ctx.included` outlives this function and handlers address
    // it by hash (`handle_diff`'s `included.get(&base_hash)`,
    // `authorize_path`'s granter resolution), and `verify_capability_chain`
    // does not run at all on an EXECUTE carrying no capability. That property
    // is real and is currently **unmeasured**; do not read the green suite as
    // evidence for it.
    for entity in envelope.included.values() {
        entity.validate().map_err(|_| ProtocolError::HashMismatch)?;
    }
    verify_included_key_binding(&envelope.included)?;

    // 2. Extract author and capability hashes from execute data
    let execute_data = decode_execute_fields(&execute.data)?;

    let author_hash = execute_data
        .author
        .ok_or(ProtocolError::AuthenticationFailed("missing author"))?;
    let capability_hash = execute_data
        .capability
        .ok_or(ProtocolError::MissingCapability)?;

    // 3. Find and verify signature. §5.2 step-2 is authentication (401),
    //    distinct from the step-3+ capability-chain signature checks (403).
    let sig_entity = envelope.find_signature_for(&execute.content_hash).ok_or(
        ProtocolError::AuthenticationFailed("missing execute signature"),
    )?;

    let sig_data = SignatureData::from_entity(sig_entity)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    // Signer must match author
    if sig_data.signer != author_hash {
        return Err(ProtocolError::AuthenticationFailed(
            "execute signer does not match author",
        ));
    }

    // 4. Verify author identity exists and signature is valid
    let author_entity =
        envelope
            .find_included(&author_hash)
            .ok_or(ProtocolError::AuthenticationFailed(
                "author identity not in included",
            ))?;

    if author_entity.entity_type != TYPE_PEER {
        return Err(ProtocolError::Invalid("author is not system/peer".into()));
    }

    let author_identity =
        PeerData::from_entity(author_entity).map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    verify_peer_data_sig(
        &author_identity,
        &execute.content_hash.to_bytes(),
        &sig_data.signature,
    )
    .map_err(|e| match e {
        // §5.2 step-2 EXECUTE-signature failure is authentication (401).
        // An unallocated key_type stays `Invalid` (→400, malformed).
        ProtocolError::InvalidSignature => {
            ProtocolError::AuthenticationFailed("invalid execute signature")
        }
        other => other,
    })?;

    // ⛔ **S-7 case (b) is decided HERE, before verification, from the
    // request's FORM `[MUST]`.**
    //
    // *"A granter revoking a link it granted (or one below it) presents **that
    // link** as the request's `capability`. The chain step checks the target's
    // chain by signature and root, and the author as a granter at or above the
    // target. It does not check the target's expiry or revocation."*
    //
    // ⚠ **The ordering is the whole of it, and getting it wrong is invisible.**
    // The ordinary path below checks `grantee == author` and the target's
    // expiry, and **either one refuses a granter's revoke before any case-(b)
    // logic could run** — a delegator B is not the grantee of the link it
    // granted to C, and a revoke of an already-expired link is the common
    // case. So a seat that implements case (b) *after* the ordinary checks has
    // written code that never executes, and its tests pass if they drive only
    // case (a). go hit exactly this (`-07-c` §3.1) and so would we.
    //
    // The predicate picks ONE verifier, and a request that is not case (b)
    // falls through to case (a) rather than being refused — rev 5: *"The
    // request is decided as case (b) when that predicate holds, and otherwise
    // as case (a)"*, which is what makes a holder presenting its own token to
    // revoke it authorized by that token's own scope.
    let case_b = try_case_b_revoke(
        envelope,
        &execute_data,
        &capability_hash,
        &author_hash,
        local,
    )?;
    if let Some(verified) = case_b.verified {
        return Ok(verified);
    }

    // ⛔ **A revoke in case (b)'s CARRIAGE that case (a) refuses answers
    // `403 capability_denied` `[MUST]`** (S-7: *"Any other failure is 403
    // `capability_denied`"*).
    //
    // Rev 5 decides such a request as case (a) when the predicate does not
    // hold — and case (a) may legitimately **authorize** it (a holder
    // presenting its own token is authorized by that token's own scope, which
    // is why this is not a blanket refusal). What S-7 pins is the code when it
    // does *not*: a constituent revoking below a K-of-N root reported `401
    // unresolvable_grantee`, because the ordinary path's own first failing
    // check answered for it. The refusal was right and the code was not —
    // `entity-core-go`'s `multisig.constituent_revoke_below_root_denied`:
    // *"refused, and the link below survives, but answered 401
    // unresolvable_grantee; S-7 names 403 capability_denied."*
    //
    // ⚠ **The wrong-but-legal code is the expensive half**: every security
    // property held, the link survived, and the only thing broken was the
    // branch a caller takes — *renew or ask for more authority* versus *prove
    // who you are*.
    let normalize = |e: ProtocolError| -> ProtocolError {
        if case_b.had_case_b_form {
            ProtocolError::CapabilityInvalid(format!(
                "a revoke carrying its target as `capability` that case (b) does not \
                 admit is decided as case (a), and any other failure there is \
                 `capability_denied` (S-7): {e}"
            ))
        } else {
            e
        }
    };

    // 5. Verify capability
    let cap_entity = envelope
        .find_included(&capability_hash)
        .ok_or_else(|| normalize(ProtocolError::MissingCapabilityEntity))?;

    if cap_entity.entity_type != TYPE_CAP_TOKEN {
        return Err(ProtocolError::Invalid(
            "capability is not system/capability/token".into(),
        ));
    }

    // Decode full capability token
    let cap_token = CapabilityToken::from_entity(cap_entity)
        .map_err(|e| ProtocolError::Invalid(format!("capability decode: {}", e)))?;

    // ⛔ **THE LEAF'S GRANTEE IS MATCHED BEFORE IT IS RESOLVED `[MUST]`**
    // (rev 8 R-i; S-5, §5.2).
    //
    // > *"At the chain step, the leaf link's `grantee` is compared with the
    // > request's `author` **by hash** before any resolution: a well-formed
    // > `grantee` that is not the author is **403 `capability_denied`**, and no
    // > resolution is attempted. **401 `unresolvable_grantee`** remains for a
    // > `grantee` that is absent, zero or not a well-formed hash, and for one
    // > that is the author's and does not resolve."*
    //
    // ⚠ **This tree resolved first, and the order is wire-observable.** Landed
    // PR-3's reading put resolution ahead of equality so a bearer cap could not
    // reach the 403; under revision 7's request scoping a request's view holds
    // only what it carries, so *"resolution-first made the code depend on
    // whether some other party's identity happened to be carried"* — the same
    // forged-grantee chain answered `401` when the attacker omitted the
    // grantee's identity and `403` when it carried it. py measured it
    // (`SA-PY-81`) and arch ruled the match first.
    //
    // A decode that produced no well-formed hash never reaches here
    // (`CapabilityToken::from_entity` fails first); `is_zero` is the *absent*
    // spelling the wire can still carry.
    if cap_token.grantee.is_zero() {
        return Err(normalize(ProtocolError::UnresolvableGrantee));
    }
    if cap_token.grantee != author_hash {
        return Err(normalize(ProtocolError::GranteeMismatch));
    }
    // …and only now the author's own identity has to be present, which is the
    // one resolution PR-3's 401 is still for. The cohort oracle's
    // `grantee_author_mismatch` carries the grantee identity, so it fires the
    // 403 under either order; `AUTHZ-GRANTEE-1` is the row that discriminates.
    match envelope.find_included(&cap_token.grantee) {
        Some(g) if g.entity_type == TYPE_PEER => {}
        _ => return Err(normalize(ProtocolError::UnresolvableGrantee)),
    }

    // ⛔ **VALIDITY IS NOT CHECKED HERE ANY MORE — it is step 3 of a FOUR-step
    // order and this is step 1 `[MUST]`** (rev 7 G-1).
    //
    // Revision 3 pinned *"chain, scope and expiry"* as **one** step carrying
    // three codes, so *"an expired capability presented outside its scope got a
    // different code at different seats."* Rev 7 splits it:
    //
    // > **chain → scope → validity → revocation**
    //
    // *"Scope precedes validity for the reason landed §6.5 puts permission
    // before operation-existence: the answer to a request the grant does not
    // cover is the grant's refusal, whatever else is true of the capability."*
    //
    // ⚠ **Scope is not visible from inside this function, and that is the whole
    // problem.** It needs the resolved handler, which needs this function's
    // verdict first. So validity and revocation are returned as a **pending
    // verdict** and discharged by the dispatcher after `check_permission` —
    // see [`PendingChecks`], and see `verify_request_with_ctx` for the
    // composition a caller with no scope step wants.
    verify_capability_chain_structure(&capability_hash, &envelope.included, local)
        .map_err(normalize)?;

    Ok(VerifiedRequest {
        author_hash,
        capability_hash,
        capability: cap_token,
        request_id: execute_data.request_id,
        uri: execute_data.uri,
        operation: execute_data.operation,
        case_b_revoke: false,
    })
}

/// ⛔ **§5.2's steps 3 and 4, held back until scope has answered `[MUST]`**
/// (rev 7 G-1).
///
/// A `PendingChecks` is what `verify_request_with_ctx` hands a dispatcher that
/// has a **scope** step of its own. The dispatcher runs `check_permission`
/// first and then [`Self::discharge`]; running them the other way round answers
/// `capability_expired` to a request the grant never covered, which is the
/// divergence G-1 exists to close and is **wire-observable**.
///
/// ⚠ **Ignoring one is a live fail-open: no validity check and no revocation
/// check at all.** The gate is
/// `core/peer/tests/verify_order_scope_before_validity.rs`, which drives both
/// orders over a socket — an in-process row cannot see the position, only the
/// presence, which is the lesson this tree already paid for once.
#[must_use = "a PendingChecks that is never discharged means the request's validity and               revocation were never checked — discharge it AFTER the scope check (rev 7 G-1)"]
#[derive(Debug, Clone, Copy)]
pub struct PendingChecks {
    capability_hash: Hash,
    validity: entity_capability::Validity,
}

impl PendingChecks {
    /// Step 3 (validity, S-8's predicate) then step 4 (revocation of every link
    /// and key). Call **after** the scope check.
    pub fn discharge<V: RevocationView + ?Sized>(self, view: &V) -> Result<(), ProtocolError> {
        validity_error(self.validity)?;
        if is_revoked(&self.capability_hash, view) {
            return Err(ProtocolError::CapabilityRevoked);
        }
        Ok(())
    }

    /// The validity verdict alone, for a caller that holds no revocation view.
    pub fn validity(self) -> Result<(), ProtocolError> {
        validity_error(self.validity)
    }
}

/// ⛔ **One code per validity refusal `[MUST]`** (rev 7 G-2, G-6).
///
/// - **not yet valid** → `403 capability_not_yet_valid`;
/// - **expired** → `403 capability_expired`;
/// - **an empty interval** (`start ≥ end`, `ttl_ms: 0`) → **`403
///   capability_expired`** (rev 7 G-6). This tree answered
///   `CapabilityInvalid` → `capability_denied`, reading the empty interval as a
///   malformed bound. Rev 7 rules it an expiry: *"it is valid at no instant and
///   never will be, so the caller's remedy is a new one, as for an expired
///   one."* `capability_denied` tells the caller to ask for wider authority,
///   which is the one remedy that cannot work.
///
/// A **future-dated link** (`created_at > F + S`) is `capability_not_yet_valid`
/// (G-2) and reaches it through the predicate itself: with `not_before` absent,
/// `start = created_at`, so `start − S ≤ F` fails and the predicate answers
/// `NotYetValid` before the explicit future-dating refusal is consulted. See
/// the one in [`verify_capability_chain_structure`], which is now reachable
/// only when `not_before` is **below** `created_at` — and which rev 7 moves to
/// the same code for the same reason.
fn validity_error(v: entity_capability::Validity) -> Result<(), ProtocolError> {
    match v {
        entity_capability::Validity::Valid => Ok(()),
        entity_capability::Validity::NotYetValid => Err(ProtocolError::CapabilityNotYetValid),
        entity_capability::Validity::Expired => Err(ProtocolError::CapabilityExpired),
        entity_capability::Validity::EmptyInterval => Err(ProtocolError::CapabilityExpired),
    }
}

/// S-8's predicate over **every link** of a chain, leaf included (§5.5).
///
/// The worst verdict wins, and *"not yet valid"* is reported ahead of
/// *"expired"* only in the sense that the first failing link decides — the two
/// cannot both describe one link.
pub fn chain_validity(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
) -> entity_capability::Validity {
    let clocks = entity_capability::Clocks::now();
    let Ok(chain) = collect_authority_chain(capability_hash, |h| included.get(h).cloned()) else {
        // An unwalkable chain is not a validity question; the structural pass
        // has already refused it. Reported Valid so the structural code stands.
        return entity_capability::Validity::Valid;
    };
    for (_entity, fields) in chain.iter() {
        let v = entity_capability::capability_validity(
            fields.created_at,
            fields.not_before,
            fields.expires_at,
            &clocks,
        );
        if !v.is_valid() {
            return v;
        }
    }
    entity_capability::Validity::Valid
}

/// The `system/capability` operation a case-(b) revoke must name.
const REVOKE_OPERATION: &str = "revoke";

/// S-7 case (b) — **a granter of a link on the target's chain at or above the
/// target may revoke it, with no capability.**
///
/// `verified` is `Some` when the predicate holds (the caller returns it as the
/// verdict) and `None` to fall through to case (a). Never refuses on its own:
/// *"Any other failure is `403 capability_denied`"* is case (a)'s verdict,
/// reached by falling through.
///
/// `had_case_b_form` says the request was **carried** as a case-(b) revoke —
/// a `revoke` at the capability handler whose `capability` is its own `token`
/// — whether or not the predicate then held. The caller uses it to give case
/// (a)'s refusal the code S-7 names, instead of whichever of the ordinary
/// checks happened to fail first.
struct CaseBVerdict {
    verified: Option<VerifiedRequest>,
    had_case_b_form: bool,
}

fn try_case_b_revoke(
    envelope: &Envelope,
    execute_data: &ExecuteFields,
    capability_hash: &Hash,
    author_hash: &Hash,
    local: &LocalPeer<'_>,
) -> Result<CaseBVerdict, ProtocolError> {
    // ⚠ **Every arm below logs WHY it declined, and that is not decoration.**
    // A case-(b) predicate that returns `None` and a case-(b) predicate that
    // was never written produce the identical observable — `403
    // capability_denied` on the revoke — so without these lines the only way
    // to tell them apart is to re-read the source. They cost one `debug!`
    // per revoke that falls to case (a), and they are how the `params`-decoder
    // defect at this site was found after the predicate, its thirteen tests
    // and its dispatcher bypass had all gone green.
    //
    // (1) The form: a `revoke` whose `capability` IS its `token`.
    if execute_data.operation != REVOKE_OPERATION {
        return Ok(CaseBVerdict {
            verified: None,
            had_case_b_form: false,
        });
    }
    if !uri_targets_capability_handler(&execute_data.uri) {
        tracing::debug!(uri = %execute_data.uri, "case-b: uri is not the capability handler");
        return Ok(CaseBVerdict {
            verified: None,
            had_case_b_form: false,
        });
    }
    let Some(token) = revoke_request_token(&envelope.root.data) else {
        tracing::debug!("case-b: could not read params.token from the revoke request");
        return Ok(CaseBVerdict {
            verified: None,
            had_case_b_form: false,
        });
    };
    if token != *capability_hash {
        // *"A revoke presenting anything other than its target is case (a)."*
        tracing::debug!("case-b: capability is not the target — case (a)");
        return Ok(CaseBVerdict {
            verified: None,
            had_case_b_form: false,
        });
    }

    // (2) *"By signature and root" is exactly three checks (rev 5)*: every
    //     link's signature verifies against its `granter`; each link's
    //     `granter` is its parent's `grantee`; and the root is rooted at this
    //     peer. **Attenuation, caveats and representability are NOT checked**
    //     (Q-32) — *"a revocation only shrinks authority, and refusing to
    //     revoke a malformed link is the one outcome that keeps it alive."*
    let Some(target_entity) = envelope.find_included(&token) else {
        tracing::debug!("case-b: the target is not in `included`");
        return Ok(CaseBVerdict {
            verified: None,
            // The carriage WAS case (b)'s — the predicate is what failed —
            // so case (a)'s refusal takes S-7's code.
            had_case_b_form: true,
        });
    };
    if target_entity.entity_type != TYPE_CAP_TOKEN {
        tracing::debug!(ty = %target_entity.entity_type, "case-b: the target is not a cap token");
        return Ok(CaseBVerdict {
            verified: None,
            // The carriage WAS case (b)'s — the predicate is what failed —
            // so case (a)'s refusal takes S-7's code.
            had_case_b_form: true,
        });
    }
    // *"Each link is resolved as §5.2 and §5.5 resolve a chain: taken from
    // `included` … by its parent hash and **rehashed**, never keyed by a hash
    // the wire supplied, so a forged ancestor naming the author as `granter`
    // cannot pass"* (Q-17). `verify_included_key_binding`, already run by the
    // caller, is what makes the map key equal the hash of its value; this walk
    // then addresses every link by its parent's `parent` field.
    let Ok(chain) = collect_authority_chain(&token, |h| envelope.find_included(h).cloned()) else {
        tracing::debug!("case-b: the target's chain does not walk from `included`");
        return Ok(CaseBVerdict {
            verified: None,
            // The carriage WAS case (b)'s — the predicate is what failed —
            // so case (a)'s refusal takes S-7's code.
            had_case_b_form: true,
        });
    };
    // ⛔ **A WITHDRAWAL DOES NOT WAIT FOR THE ROOT TO REACH `threshold`
    // `[MUST]`** (S-7, rev 5's sentence, and rev 6/7's conditions).
    //
    // > *"A withdrawal does not wait for the root to reach `threshold`: it is
    // > accepted when `audience` is the local peer, the author is in `signers`,
    // > **the author's own signature on the root verifies**, and the local peer
    // > holds the root's group or has itself signed the root."*
    //
    // **`threshold` is not one of those four conditions**, and this site
    // required it — so the whole pre-threshold case, which is the one the
    // clause exists for, fell through to case (a) and answered `403
    // capability_denied`. go measured both halves:
    // `withdrawal_group_held_before_threshold` (*"with the group held, the
    // pre-threshold withdrawal answered 403"*) and
    // `withdrawal_charged_to_constituent_without_cosignatures` (*"carrying only
    // its own signature, answered 403"*).
    //
    // ⚠ **The comment at `try_withdrawal` asserted the premise that broke it** —
    // *"the signature was verified by the case-(b) chain predicate, which
    // counted `threshold` valid signatures over this very entity"* — true, and
    // the reason the clause could never fire. *(A constituent who signed during
    // the approval window and then learns the coordinator is compromised must
    // be able to withdraw **before the last signature arrives**.)*
    //
    // So for a constituent withdrawing from the root it signed, the root link's
    // requirement is **its own signature**, not the count. The other three
    // conditions are the withdrawal handler's (`audience`, membership, and the
    // group-held-or-signed-here bound); this one is the signature.
    let withdrawing_constituent = CapabilityToken::from_entity(target_entity)
        .ok()
        .and_then(|t| match t.granter {
            Granter::Multi(m) if m.signers.contains(author_hash) => Some(*author_hash),
            _ => None,
        });
    if !chain_signature_and_root_ok(
        &chain,
        &envelope.included,
        local,
        withdrawing_constituent.as_ref(),
    ) {
        tracing::debug!(
            links = chain.len(),
            "case-b: the chain failed signature/linkage/root"
        );
        return Ok(CaseBVerdict {
            verified: None,
            // The carriage WAS case (b)'s — the predicate is what failed —
            // so case (a)'s refusal takes S-7's code.
            had_case_b_form: true,
        });
    }

    // (3) *"the request's `author` is a granter of a link at or above the
    //     target"* — the target's own granter, or any granter upstream of it.
    //     `chain` is leaf-to-root with the target at index 0, so *every*
    //     element is at or above the target.
    let author_is_granter = chain.iter().any(|(entity, f)| match &f.granter {
        Granter::Single(h) => h == author_hash,
        // ⛔ **A constituent of a multi-granter root is a granter only to
        // withdraw its own signature from the ROOT `[MUST]`** (rev 5, Q-11).
        //
        // *"It is not a granter of any link delegated below the root: alone it
        // conferred nothing, and letting one of N revoke below a K-of-N root
        // gives one of N a veto the threshold exists to deny."*
        //
        // ⚠ **`entity.content_hash == token`, and the first version of this
        // compared `chain[0]` to the token instead — which the walk makes
        // ALWAYS TRUE, because the walk starts at the token.** So any
        // constituent could revoke any link below the root:
        // `entity-core-go`'s `multisig.constituent_revoke_below_root_denied`
        // measured *"a constituent's revoke of a link below the root was
        // ACCEPTED (200) — one of N vetoed a K-of-N grant."* **A predicate
        // that reads like a guard and evaluates to a constant is the worst
        // shape there is**: it passes review, it passes the row that drives
        // the root itself, and it is switched off.
        Granter::Multi(m) => entity.content_hash == token && m.signers.contains(author_hash),
    });
    if !author_is_granter {
        tracing::debug!(
            links = chain.len(),
            author = %author_hash,
            "case-b: the author is not a granter at or above the target"
        );
        return Ok(CaseBVerdict {
            verified: None,
            // The carriage WAS case (b)'s — the predicate is what failed —
            // so case (a)'s refusal takes S-7's code.
            had_case_b_form: true,
        });
    }

    let token_decoded = CapabilityToken::from_entity(target_entity)
        .map_err(|e| ProtocolError::Invalid(format!("revoke target decode: {e}")))?;

    Ok(CaseBVerdict {
        verified: Some(VerifiedRequest {
            author_hash: *author_hash,
            capability_hash: *capability_hash,
            capability: token_decoded,
            request_id: execute_data.request_id.clone(),
            uri: execute_data.uri.clone(),
            operation: execute_data.operation.clone(),
            case_b_revoke: true,
        }),
        had_case_b_form: true,
    })
}

/// The three checks, and only the three (Q-32).
///
/// `withdrawing_constituent` is `Some(author)` when this is a constituent
/// withdrawing its own signature from a multi-granter root it is listed in. For
/// **that root link only**, the requirement becomes *the author's own signature
/// verifies* rather than *`threshold` signatures verify* — see the long note at
/// the call site. `None` everywhere else, including every ordinary chain walk.
fn chain_signature_and_root_ok(
    chain: &[(Entity, CapabilityChainFields)],
    included: &std::collections::BTreeMap<Hash, Entity>,
    local: &LocalPeer<'_>,
    withdrawing_constituent: Option<&Hash>,
) -> bool {
    for (i, (entity, fields)) in chain.iter().enumerate() {
        // (a) Every link's signature verifies against its `granter`.
        let signers: Vec<Hash> = match &fields.granter {
            Granter::Single(h) => vec![*h],
            Granter::Multi(m) => m.signers.clone(),
        };
        // A withdrawing constituent's root link needs ONE signature — the
        // withdrawer's own. Narrowed to exactly that: a multi-granter granter,
        // the author among its signers, and the author is who we count.
        let withdrawal_signer = match (&fields.granter, withdrawing_constituent) {
            (Granter::Multi(m), Some(author)) if m.signers.contains(author) => Some(*author),
            _ => None,
        };
        let threshold = match (&fields.granter, withdrawal_signer) {
            (_, Some(_)) => 1,
            (Granter::Single(_), _) => 1,
            (Granter::Multi(m), _) => m.threshold,
        };
        let signers: Vec<Hash> = match withdrawal_signer {
            // ⚠ **Counting ONLY the withdrawer**, not "threshold of 1 from
            // anyone". A threshold of 1 over the whole set would let any single
            // constituent's signature stand in for the withdrawer's, which is
            // the veto rev 5's Q-11 refused.
            Some(author) => vec![author],
            None => signers,
        };
        let mut valid: u64 = 0;
        for signer in &signers {
            let Some(id_entity) = included.get(signer) else {
                continue;
            };
            if id_entity.entity_type != TYPE_PEER {
                continue;
            }
            let Ok(peer) = PeerData::from_entity(id_entity) else {
                continue;
            };
            let Some(sig) = entity_entity::find_signature_by_signer(
                included.values(),
                &entity.content_hash,
                signer,
            ) else {
                continue;
            };
            let Ok(sig_data) = SignatureData::from_entity(sig) else {
                continue;
            };
            if peer_data_sig_ok(&peer, &entity.content_hash.to_bytes(), &sig_data.signature) {
                valid += 1;
            }
        }
        if valid < threshold {
            return false;
        }

        // (b) Each link's `granter` is its parent's `grantee`. (The root has
        //     no parent, so the loop skips it.)
        if let Some((_, parent_fields)) = chain.get(i + 1) {
            match &fields.granter {
                Granter::Single(h) if h == &parent_fields.grantee => {}
                // A multi-granter is root-only (M3), so it never has a parent;
                // reaching here with one is a malformed chain.
                _ => return false,
            }
        }
    }

    // (c) The root is rooted at this peer.
    let Some((_, root_fields)) = chain.last() else {
        return false;
    };
    match &root_fields.granter {
        Granter::Single(h) => {
            included
                .get(h)
                .and_then(|e| PeerData::from_entity(e).ok())
                .and_then(|p| p.canonical_peer_id())
                .as_deref()
                == Some(local.peer_id)
        }
        // A multi-granter root is rooted at this peer when this peer is its
        // `audience` (§5.5 M6, rev 4) — the one peer at which the root is
        // valid.
        // ⛔ **M6, rev 6: the root is valid here only when `audience` is the
        // content hash of THIS peer's `system/peer`** — a byte compare, where
        // rev 4's peer-id form needed the audience's identity entity and so
        // could not run at all for a listed signer that had not signed.
        Granter::Multi(m) => m.audience == Some(local.identity),
    }
}

/// ⛔ **S-7 rev 9 — IS THIS TARGET'S CHAIN ONE WHOSE LIFETIME IS KNOWN HERE?**
///
/// > *"A record is bound in the grow-only subtree only when its lifetime is
/// > known here: the target's chain verifies to this peer by signature and root
/// > — case (b) always presents it; case (a) presents it, or the store holds it
/// > — or the revoke is authored by this peer itself. A revoke whose target this
/// > peer cannot resolve to a chain rooted here is held in a bounded cache …
/// > **a record of unknown lifetime would be a record that never expires**, and
/// > the revoker's remedy is to present the chain."*
///
/// ⭐ **This is what replaced the quota and the chosen set** (revisions 4–8,
/// withdrawn by rev 9 §15). The store is bounded by *lifetime*: a marker lives
/// as long as its chain's earliest `expires_at`, and every capability the
/// handshake mints now carries one — so the only unbounded record left is one
/// whose lifetime nobody can compute, which is exactly what this refuses to
/// bind.
///
/// ⚠ **Fails closed to the CACHE, not to a refusal.** *"A revocation is never
/// refused for want of a budget: refusing to record a revocation keeps the
/// revoked authority alive — it is the fail-open direction."* So every
/// uncertainty here answers `200` with `cached: true` and the revoke still takes
/// effect while the entry survives; what is bounded is permanence.
///
/// The same three checks as an inbound chain (`chain_signature_and_root_ok`
/// with no withdrawing constituent), over a bundle built the way a cross-peer
/// chain is: the links, each granter's and grantee's `system/peer`, and each
/// link's signature read from `included` first and then from the §3.5 invariant
/// pointer. A link the store holds was bound with its signatures (S-10 rev 9),
/// so a case-(a) revoke of a token this peer minted need carry nothing.
pub fn chain_verifies_rooted_here<R, L>(
    leaf: &Hash,
    local: &LocalPeer<'_>,
    resolve: R,
    locate: L,
    carried: &[Entity],
) -> bool
where
    R: Fn(&Hash) -> Option<Entity>,
    L: Fn(&str) -> Option<Hash>,
{
    let Ok(chain) = collect_authority_chain(leaf, &resolve) else {
        return false;
    };
    // ⚠ **NOT `collect_chain_bundle`, and the difference is a whole class of
    // revoke.** That builder is for *transporting* a chain to another peer, so
    // §4.3 makes it fail unless every **grantee**'s `system/peer` resolves too
    // (PR-3's per-link resolution at the far side). Here the question is only
    // *does this chain verify and root here*, which reads granters and
    // signatures and never a grantee — and under rev 9 an inbound caller's
    // identities are not persisted, so requiring grantees would send a
    // perfectly resolvable chain to the cache. One shape short of that and the
    // marker a holder asked for silently stops being permanent.
    //
    // ⛔ **`carried` is the request's own `included`, and it is a parameter
    // rather than something `resolve` can answer.** A signature is found by
    // *scanning* for `(target, signer)` — it is keyed in `included` by its own
    // content hash, which nothing names — so a by-hash resolver cannot produce
    // it. Case (a)'s commonest shape is a holder revoking the very token it
    // presents, whose signature is in that envelope and nowhere else yet; with
    // no way to enumerate, every one of those would answer `cached: true`.
    let mut bundle: std::collections::BTreeMap<Hash, Entity> = carried
        .iter()
        .map(|e| (e.content_hash, e.clone()))
        .collect();
    for (entity, fields) in &chain {
        bundle.insert(entity.content_hash, entity.clone());
        let signers: Vec<Hash> = match &fields.granter {
            Granter::Single(h) => vec![*h],
            Granter::Multi(m) => m.signers.clone(),
        };
        for signer in signers {
            let Some(id_entity) = resolve(&signer) else {
                continue;
            };
            if id_entity.entity_type != TYPE_PEER {
                continue;
            }
            let signer_pid = PeerData::from_entity(&id_entity)
                .ok()
                .and_then(|d| d.canonical_peer_id());
            bundle.insert(id_entity.content_hash, id_entity);
            // The signature over this link: whatever `resolve` already shows
            // (this request's `included`), else the §3.5 invariant pointer a
            // bind left behind. *"A link the store holds was bound with its
            // signatures (S-10 rev 9), so a case-(a) revoke need carry none."*
            if entity_entity::find_signature_by_signer(
                bundle.values(),
                &entity.content_hash,
                &signer,
            )
            .is_none()
            {
                if let Some(pid) = signer_pid {
                    if let Some(sig) = locate(&invariant_signature_path(&pid, &entity.content_hash))
                        .and_then(|h| resolve(&h))
                    {
                        bundle.insert(sig.content_hash, sig);
                    }
                }
            }
        }
    }
    // Nothing here is trusted for being present: `chain_signature_and_root_ok`
    // verifies every signature against its granter's key and checks the root is
    // ours, exactly as the inbound path does.
    chain_signature_and_root_ok(&chain, &bundle, local, None)
}

/// Does any link of `leaf`'s chain name `key` as a granter or as the grantee?
///
/// S-9 rev 9's second retention tier — *"the revocation arrives beside a chain
/// rooted at this peer that verifies here **and names the key**"*. A
/// multi-granter root's constituents are **not** names for this purpose: a
/// revoked constituent costs the root one signature, not the root (S-7), so its
/// revocation is not the thing that cancels this chain.
pub fn chain_names_key<R>(leaf: &Hash, key: &Hash, resolve: R) -> bool
where
    R: Fn(&Hash) -> Option<Entity>,
{
    let Ok(chain) = collect_authority_chain(leaf, &resolve) else {
        return false;
    };
    chain.iter().any(|(_, fields)| {
        &fields.grantee == key
            || match &fields.granter {
                Granter::Single(h) => h == key,
                Granter::Multi(_) => false,
            }
    })
}

/// Does `uri` address `system/capability` at this peer?
///
/// Form-tolerant on purpose: the dispatcher canonicalizes a peer-relative URI
/// later, and this runs **before** that, so it matches the handler pattern at
/// the end of the path rather than assuming one spelling.
fn uri_targets_capability_handler(uri: &str) -> bool {
    let trimmed = uri.trim_end_matches('/');
    trimmed == "system/capability"
        || trimmed.ends_with("/system/capability")
        || trimmed == "/system/capability"
}

/// The `token` field of a `system/capability/revoke-request` carried as this
/// EXECUTE's `params`.
fn revoke_request_token(execute_data: &[u8]) -> Option<Hash> {
    // ⛔ **Through `entity_wire::decode_entity`, and the first version of this
    // function was a second decoder for the same shape — which is why it did
    // not work.**
    //
    // It read `params` as a `ciborium::Value` map and pulled `data` out as a
    // `bstr`, which is one of the forms an inline entity takes and not the one
    // `entity-core-go` sends. The case-(b) predicate therefore never fired on
    // the wire: three `security.revocation_by_granter_*` rows stayed `403
    // capability_denied` **while the whole predicate, its tests and its
    // dispatcher bypass were all correct and green**. The symptom was
    // identical to not having implemented case (b) at all.
    //
    // ⚠ **`core/protocol`'s own `parse_connect_execute` already says this**, a
    // few hundred lines away, in its own margin: *"a helper that exists is a
    // helper the next decode-an-inline-entity site will reach for"* — written
    // when `decode_entity_from_value` was deleted for being a second decoder.
    // This site is that next one, and it reached for a hand-rolled read
    // instead. **`decode_entity` tolerates both the 3-key and 2-key forms and
    // preserves `data` byte-for-byte**; nothing else may be used here.
    let params_raw = entity_wire::cbor_map_field_raw(execute_data, "params")?;
    let params = entity_wire::decode_entity(params_raw).ok()?;
    let decoded: ciborium::Value = ciborium::from_reader(params.data.as_slice()).ok()?;
    decoded
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("token"))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok())
}

/// V7 §5.2 verify_request context.
///
/// ⛔ **`supports_revocation` is GONE, and its `false` arm with it `[MUST]`**
/// (S-7, post-`0.8.3.25`). §5.1 let a peer set `supports_revocation = false`
/// and skip the check *while `revoke` still answered `200`* — a revocation
/// accepted and never applied. **The opt-out is deleted: every peer checks
/// every link.** Keeping the flag as a default-on knob would leave the
/// no-check path reachable, and a configuration that silently disables a
/// `[MUST]` is the same defect one indirection further away.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    pub local: LocalPeer<'a>,
}

impl<'a> VerifyContext<'a> {
    pub fn new(local: LocalPeer<'a>) -> Self {
        Self { local }
    }
}

/// V7 §5.2 verify_request with V7.62 closeout F2 revocation wire-in.
///
/// Runs the same Steps 1-6 as [`verify_request`] and then, when
/// `ctx.supports_revocation` is true, executes Step 4 — invokes
/// [`is_revoked`] over the verified capability chain and rejects with
/// [`ProtocolError::CapabilityRevoked`] on a hit. Closeout F2 promoted
/// this wire-in from SHOULD to MUST: v7.62 introduced the marker
/// mechanism precisely so wire-only caps could be revoked, but the
/// marker is operationally inert unless `verify_request` reads it.
///
/// `view` supplies the store reads ([`RevocationView`]).
pub fn verify_request_with_ctx<V: RevocationView + ?Sized>(
    envelope: &Envelope,
    ctx: &VerifyContext<'_>,
    view: &V,
) -> Result<VerifiedRequest, ProtocolError> {
    let (verified, pending) = verify_request_staged(envelope, ctx)?;
    pending.discharge(view)?;
    Ok(verified)
}

/// ⛔ **§5.2's order for a caller that HAS a scope step `[MUST]`** (rev 7 G-1).
///
/// Returns the verified request plus the checks that must wait for scope:
///
/// ```text
/// chain  ←  here
/// scope  ←  the caller's check_permission
/// validity   ┐
/// revocation ┘ ←  PendingChecks::discharge
/// ```
///
/// ⚠ **The dispatcher is the only caller that should use this**, and it owes
/// the discharge. Anything else wants [`verify_request_with_ctx`], which runs
/// all four in order with no scope step between them.
pub fn verify_request_staged(
    envelope: &Envelope,
    ctx: &VerifyContext<'_>,
) -> Result<(VerifiedRequest, PendingChecks), ProtocolError> {
    let verified = verify_request(envelope, &ctx.local)?;
    let capability_hash = verified.capability_hash;
    let validity = chain_validity(&capability_hash, &envelope.included);
    Ok((
        verified,
        PendingChecks {
            capability_hash,
            validity,
        },
    ))
}

/// Errors from `collect_authority_chain` and downstream consumers.
///
/// Distinct from `ProtocolError` because the chain-walk primitive is a
/// pre-validation step used by both dispatch-time verification and
/// install-time creator checks — surfacing as either 404 `chain_unreachable`
/// (when callers map at the protocol boundary) or `DENY` (dispatch-time).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ChainWalkError {
    #[error("chain unreachable: parent reference cannot be resolved")]
    Unreachable,
    #[error("chain too deep: exceeded MAX_CHAIN_DEPTH ({MAX_CHAIN_DEPTH})")]
    TooDeep,
}

/// Walk a capability's authority chain from leaf to root and return the
/// collected entities **paired with their decoded chain fields** (V7 §5.5
/// `collect_authority_chain`, PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE).
///
/// This is the **shared** chain-walk primitive — every other walker
/// (`verify_capability_chain`, `check_creator_authority`, `is_revoked` if
/// implemented) MUST call this rather than reimplementing parent traversal.
/// Centralizing the walk eliminates the class of bugs where independent
/// implementations short-circuit, miss reachability checks, or diverge on
/// edge cases.
///
/// **Always walks to root.** No early return on any condition. If any
/// `resolve(parent)` returns `None`, returns `ChainWalkError::Unreachable`
/// before any consumer-specific check runs. Reachability is enforced by
/// construction.
///
/// **Resolution source is parameterized.** `resolve` looks up an entity by
/// hash from whatever sources the caller composes. By convention:
/// - dispatch-time: `included[hash]` only (chain must travel in envelope)
/// - install-time: `included[hash] ?? content_store.get(hash)`
/// - revocation: `content_store.get(hash) ?? included[hash]` (store-first)
///
/// The returned vector is leaf-to-root (`[leaf, ..., root]`); the root has
/// `parent = None`. Each element is `(entity, fields)`; `fields` are the
/// already-decoded `granter` / `grantee` / `parent` so per-level callers
/// don't need to re-decode the same CBOR.
pub fn collect_authority_chain<F>(
    leaf_hash: &Hash,
    resolve: F,
) -> Result<Vec<(Entity, CapabilityChainFields)>, ChainWalkError>
where
    F: Fn(&Hash) -> Option<Entity>,
{
    let mut chain = Vec::new();
    let mut current_hash = *leaf_hash;
    let mut depth: u64 = 0;

    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err(ChainWalkError::TooDeep);
        }
        let entity = match resolve(&current_hash) {
            Some(e) => e,
            None => return Err(ChainWalkError::Unreachable),
        };
        let fields = match decode_capability_chain_fields(&entity.data) {
            Ok(f) => f,
            // Malformed cap entity at any chain level is treated as a
            // reachability failure: we couldn't resolve a usable cap there.
            Err(_) => return Err(ChainWalkError::Unreachable),
        };
        let parent_hash = fields.parent;
        chain.push((entity, fields));
        match parent_hash {
            None => return Ok(chain),
            Some(p) => {
                current_hash = p;
                depth += 1;
            }
        }
    }
}

/// Determine whether a capability chain is **operator-class** with respect
/// to a target path family per GUIDE-CAPABILITIES §10 (v1.2.1 Ruling 1).
///
/// A chain is operator-class iff:
/// 1. It walks to a root (`parent: None`) whose `granter` is the supplied
///    `root_identity_hash` (the L0 bootstrap identity for single-sig roots).
/// 2. Every link's `grants[*].resources.include` carries at least one
///    entry that **explicitly enumerates** `target_pattern` — meaning the
///    entry contains no wildcard character (`*`) and is either equal to
///    `target_pattern` or a literal path-segment prefix of it. Wildcard
///    matches do NOT count even when they would match the target.
///
/// Used by extensions that gate sensitive prefix families (CAPABILITY §10
/// for `system/capability/**`; INSPECTABILITY §3.4.1 for
/// `system/runtime/**` and `system/continuation/**`). Returns `false` on
/// any chain-walk failure (unreachable / too deep / malformed cap entity)
/// so the gate fails closed.
///
/// `resolve` is the content resolver — typically `|h| content_store.get(h)`.
/// Multi-sig roots are NOT operator-class via this primitive — they would
/// satisfy criterion 1 only if explicitly extended to compare against a
/// multi-sig root identity, which v1.2.1 does not specify.
pub fn is_operator_class_for<F>(
    leaf_hash: &Hash,
    target_pattern: &str,
    root_identity_hash: &Hash,
    resolve: F,
) -> bool
where
    F: Fn(&Hash) -> Option<Entity>,
{
    let chain = match collect_authority_chain(leaf_hash, &resolve) {
        Ok(c) => c,
        Err(_) => return false,
    };

    // Criterion 1: chain roots at L0 bootstrap.
    let root_fields = match chain.last() {
        Some((_, f)) => f,
        None => return false,
    };
    if root_fields.parent.is_some() {
        return false;
    }
    let root_granter_hash = match &root_fields.granter {
        Granter::Single(h) => h,
        // Multi-sig roots are not single-identity-rooted; v1.2.1 does not
        // extend operator-class to multi-sig. Fail closed.
        Granter::Multi(_) => return false,
    };
    if root_granter_hash != root_identity_hash {
        return false;
    }

    // Criterion 2: every link explicitly enumerates target.
    for (entity, _fields) in &chain {
        let token = match CapabilityToken::from_entity(entity) {
            Ok(t) => t,
            Err(_) => return false,
        };
        if !token.grants.iter().any(|grant| {
            grant
                .resources
                .include
                .iter()
                .any(|pat| explicitly_enumerates(pat, target_pattern))
        }) {
            return false;
        }
    }

    true
}

/// Whether a `resources` pattern literally enumerates `target` per Ruling 1.
/// Wildcards never count.
fn explicitly_enumerates(resource_pattern: &str, target: &str) -> bool {
    if resource_pattern.contains('*') {
        return false;
    }
    if resource_pattern == target {
        return true;
    }
    // Literal-prefix match: pattern is a path-segment prefix of target.
    let prefix = if resource_pattern.ends_with('/') {
        resource_pattern.to_string()
    } else {
        format!("{}/", resource_pattern)
    };
    target.starts_with(&prefix)
}

/// Gather the full set of entities a remote verifier needs to validate
/// `leaf_hash`'s authority chain — EXTENSION-CONTINUATION §4.3 / §8.2 C-3,
/// the **dispatch chain-walk + bundle helper**.
///
/// For a cross-peer continuation step whose `target` is a remote peer B,
/// §4.2 "Chain transport" makes the *dispatching* peer responsible for
/// placing the **transitive** authority chain in the dispatched EXECUTE
/// envelope's `included`. The general V7 §3.1/§3.2 rule only carries the
/// leaf cap (it alone is referenced from EXECUTE `data`); each parent /
/// granter cap is referenced from *within* a cap entity and would otherwise
/// be missing at B, failing B's `VerifyChain` (V7 §5.2).
///
/// Returns, keyed by content hash: every capability from the leaf up to its
/// root, plus each link's **granter and grantee** `system/peer` identity
/// entities, plus — best-effort — the granter's signature over that link
/// (resolved from the V7 invariant pointer path
/// `/{signer_peer_id}/system/signature/{target_hex}` that envelope ingest
/// binds, so the bundle matches what B's signature resolver expects).
///
/// **Identity entities are a `[MUST]`, not best-effort (v1.22, §4.3).** The
/// bundle MUST carry a `system/peer` for *every* granter and *every* grantee
/// in the transported chain, and a bundler that cannot resolve one MUST fail
/// **at bundle time** with `chain_unreachable` rather than dispatch an
/// incomplete bundle. This is what makes V7 §5.5 step 2a's per-link grantee
/// resolution (→ `401 UnresolvableGrantee`) satisfiable: a MUST on the
/// verifier over entities the bundler omitted best-effort is an interop bug
/// by construction, and it is why a chain with a third-party installer
/// (§4.2 case 3) authorized or failed depending on what the dispatcher's
/// store happened to hold.
///
/// **Over-inclusion is intentional and free.** Content-addressing dedups any
/// entity B already holds, eliminating the "B GC'd a parent → `VerifyChain`
/// fails" failure mode at zero correctness cost (§4.2).
///
/// **Signatures stay best-effort.** §4.3 pins identity entities; the bound
/// signature is resolved through a tree pointer that a wire-only cap may
/// legitimately not have locally, and B fails closed if it needed it.
///
/// `resolve` is the content resolver (by convention the installer's content
/// store — §3.2 step 5 persisted the full chain there at install). `locate`
/// resolves a tree path to a content hash (the location index), used only
/// for the signature invariant-pointer path. Generic over closures to match
/// the [`collect_authority_chain`] idiom — no store-trait dependency.
///
/// Propagates [`ChainWalkError`] from the underlying walk (an unreachable or
/// over-deep chain is a real failure — the leaf chain itself must resolve),
/// and returns [`ChainWalkError::Unreachable`] for an identity the bundle
/// requires and cannot resolve.
pub fn collect_chain_bundle<R, L>(
    leaf_hash: &Hash,
    resolve: R,
    locate: L,
) -> Result<std::collections::HashMap<Hash, Entity>, ChainWalkError>
where
    R: Fn(&Hash) -> Option<Entity>,
    L: Fn(&str) -> Option<Hash>,
{
    let chain = collect_authority_chain(leaf_hash, &resolve)?;
    let mut bundle: std::collections::HashMap<Hash, Entity> =
        std::collections::HashMap::with_capacity(chain.len() * 3);

    for (cap_entity, fields) in chain {
        let cap_hash = cap_entity.content_hash;
        bundle.insert(cap_hash, cap_entity);

        // Granter identities for this link — single-sig: one; multi-sig:
        // every constituent signer.
        let signers: Vec<Hash> = match &fields.granter {
            Granter::Single(h) => vec![*h],
            Granter::Multi(m) => m.signers.clone(),
        };
        for signer in signers {
            // §4.3 [MUST]: an identity this bundle needs and cannot resolve
            // fails the bundle here, rather than travelling incomplete and
            // failing the far side's step 2a with a 401 the dispatcher could
            // have prevented.
            let id_entity = match resolve(&signer) {
                Some(e) if e.entity_type == TYPE_PEER => e,
                _ => return Err(ChainWalkError::Unreachable),
            };
            // V7 §1.5 v7.65: derive canonical wire peer_id from
            // (public_key, key_type). The entity no longer carries
            // peer_id as a hashable field.
            let peer_id = PeerData::from_entity(&id_entity)
                .ok()
                .and_then(|d| d.canonical_peer_id())
                .ok_or(ChainWalkError::Unreachable)?;
            bundle.insert(id_entity.content_hash, id_entity);

            // Best-effort, and deliberately so — see the doc comment.
            let sig_path = invariant_signature_path(&peer_id, &cap_hash);
            if let Some(sig_hash) = locate(&sig_path) {
                if let Some(sig_entity) = resolve(&sig_hash) {
                    if sig_entity.entity_type == entity_entity::TYPE_SIGNATURE {
                        bundle.insert(sig_entity.content_hash, sig_entity);
                    }
                }
            }
        }

        // Grantee identity for this link (v1.22, §4.3). Previously collected
        // only where a grantee happened also to be a granter, which is why a
        // self-rooted cap — granter and grantee collapsing onto peers both
        // sides already hold — passed while a third-party installer chain did
        // not.
        match resolve(&fields.grantee) {
            Some(e) if e.entity_type == TYPE_PEER => {
                bundle.insert(e.content_hash, e);
            }
            _ => return Err(ChainWalkError::Unreachable),
        }
    }
    Ok(bundle)
}

// The reserved prefixes and their path builders live in `core/hash`
// (`entity_hash::{REVOCATIONS_PREFIX, …, revocation_marker_path,
// withdrawal_path}`) — one home, read by the index's reservation, this walk,
// the `revoke` handler and the revision exclusions alike. Re-exported here so
// §5.1's reader finds them beside the algorithm that uses them.
pub use entity_hash::{
    peer_deny_path, peer_revocation_path, peer_succession_path, revocation_marker_path,
    withdrawal_path, PEER_DENY_PREFIX, PEER_REVOCATIONS_PREFIX, PEER_SUCCESSIONS_PREFIX,
    REVOCATIONS_PREFIX, WITHDRAWALS_PREFIX,
};

/// Everything §5.1's revocation walk and §7.7's key checks read.
///
/// ⭐ **A trait rather than four closures, because the three rules below have
/// to be ONE implementation.** S-7's walk, S-9's `any_key_revoked` and S-7's
/// multi-granter count all ask the store the same questions, and a seat that
/// spells "is this key revoked" differently at the handshake, at the author
/// check and inside the chain walk has three predicates that agree by
/// coincidence — the shape `AGENTS.md` records as the expensive half, because
/// each site reads as conformant on its own. The defaults below are the rule;
/// an implementor overrides `key_revoked` only to *widen* it with state the
/// tree cannot hold (S-9's bounded cache of floor-only revocations).
pub trait RevocationView {
    /// Content lookup. By §5.1's convention for revocation, **store-first,
    /// then the envelope's `included`.**
    fn resolve(&self, h: &Hash) -> Option<Entity>;

    /// Location-index lookup, for every `*_exists` predicate below.
    fn locate(&self, path: &str) -> Option<Hash>;

    /// The peer whose namespace qualifies every path. §5.1's pseudocode uses
    /// bare paths; this tree's location index is peer-rooted.
    fn local_peer_id(&self) -> &str;

    /// S-9 §7.7 — **is this identity key revoked or denied `[MUST]`?**
    ///
    /// `peer_entity` is the content hash of the key's `system/peer` entity, the
    /// same value `signers`, `granter` and `grantee` carry.
    ///
    /// Three durable facts make a key revoked, and a **revocation is total**
    /// (rev 4): every statement the key ever signed stops counting, whatever
    /// its `created_at`, *because a thief chooses its own timestamps*. So there
    /// is no date comparison here.
    ///
    /// ⚠ **A deny entry WITH `before` is deliberately not read here.** It
    /// applies to links and statements whose `created_at`/`issued_at` is at or
    /// before it, so it needs the statement's own timestamp and is evaluated by
    /// the caller that holds one ([`Self::key_denied_before`]). Collapsing the
    /// two would make a dated deny entry revoke a key outright.
    fn key_revoked(&self, peer_entity: &Hash) -> bool {
        self.key_revoked_durable(peer_entity)
    }

    /// The **durable** half of [`Self::key_revoked`] — the three grow-only
    /// subtrees, and nothing else.
    ///
    /// Separate from `key_revoked` so that an implementor adding S-9's bounded
    /// cache widens the predicate by *calling* this rather than restating it.
    /// ⚠ **Do not override this one.** An override of `key_revoked` that
    /// reimplemented the subtree reads instead would be a second copy of the
    /// rule, and a second copy is what the trait exists to prevent.
    fn key_revoked_durable(&self, peer_entity: &Hash) -> bool {
        let pid = self.local_peer_id();
        // (1) The key's own signed revocation. The only party that can speak
        //     for a key without a third party is the key itself.
        if self
            .locate(&peer_revocation_path(pid, peer_entity))
            .is_some()
        {
            return true;
        }
        // (2) A counted succession (S-14 rev 5) revokes its predecessor.
        if self
            .locate(&peer_succession_path(pid, peer_entity))
            .is_some()
        {
            return true;
        }
        // (3) The operator's deny entry — but only one with no `before`,
        //     which is the "everything" form.
        match self.locate(&peer_deny_path(pid, peer_entity)) {
            None => false,
            Some(entry_hash) => self
                .resolve(&entry_hash)
                .map(|e| deny_entry_before(&e).is_none())
                // A deny entry we cannot read is a deny entry: fail closed.
                .unwrap_or(true),
        }
    }

    /// S-9 §7.7 — a deny entry with `before`, against a statement's own
    /// timestamp. Returns `true` when the key is denied **for this statement**.
    fn key_denied_before(&self, peer_entity: &Hash, statement_time: Option<u64>) -> bool {
        let path = peer_deny_path(self.local_peer_id(), peer_entity);
        let Some(entry_hash) = self.locate(&path) else {
            return false;
        };
        let Some(entry) = self.resolve(&entry_hash) else {
            return true;
        };
        match deny_entry_before(&entry) {
            // No `before` — everything. `key_revoked` already covers it; this
            // arm keeps the two consistent for a caller that only calls here.
            None => true,
            // *"applies to links and statements whose `created_at` (or
            // `issued_at`) is at or before it"* — **at or** before, so `<=`.
            // A statement carrying no timestamp cannot be shown to be after
            // the cut, so it is denied (confirmed by arch, rev 4 §10.2:
            // *"S-8 with no `issued_at` against a `before` deny → refused"*).
            Some(before) => statement_time.is_none_or(|t| t <= before),
        }
    }

    /// §5.1 `marker_exists` — **is THIS link revoked?**
    ///
    /// Separate from [`Self::marker_exists_durable`] for the same reason
    /// `key_revoked` is separate from `key_revoked_durable`: rev 7 adds a
    /// **bounded cache** for a floor-rooted case-(b) revoke, which is
    /// *"consulted wherever the marker subtree is"*, and an implementor widens
    /// the predicate by overriding **this** and calling the durable half —
    /// never by restating the subtree read. ⚠ **Do not override the durable
    /// one.** A second copy of a reservation is a reservation with a hole.
    fn marker_exists(&self, link: &Hash) -> bool {
        self.marker_exists_durable(link)
    }

    /// The **bound** half of [`Self::marker_exists`] — the grow-only subtree,
    /// and nothing else.
    fn marker_exists_durable(&self, link: &Hash) -> bool {
        self.locate(&revocation_marker_path(self.local_peer_id(), link))
            .is_some()
    }

    /// S-7 rev 5 — has `signer` withdrawn its signature from `token`?
    fn withdrawn(&self, token: &Hash, signer: &Hash) -> bool {
        self.locate(&withdrawal_path(self.local_peer_id(), token, signer))
            .is_some()
    }

    /// `signer`'s signature over `target`, if this view can find one.
    ///
    /// ⛔ **The default reads the §3.5 invariant pointer, and that is NOT
    /// enough on the dispatch path — which is a live defect this method
    /// exists to fix.**
    ///
    /// §6.5's signature ingest runs **after** `verify_request`, so when
    /// `is_revoked` evaluates a multi-granter root's signature count on a
    /// peer's *first* request under that root, **none of the constituents'
    /// signatures are bound yet** — they are still only in `included`. The
    /// count came out below `threshold`, `any_key_revoked` read the root as
    /// revoked, and a **valid, fully-signed K-of-N capability was refused
    /// `403 capability_revoked`**. Measured by `entity-core-go`'s
    /// `multisig.valid_2of3_peer_signed_accepted` (*"peer rejected a VALID
    /// 2-of-3 multi-sig cap it co-signed — fail-closed on multi-granter
    /// rather than a genuine K-of-N implementation"*), which took five more
    /// multisig rows down with it because each uses that root as its positive
    /// control.
    ///
    /// ⚠ **A fail-closed default is still a defect when the state it reads is
    /// merely not there YET.** Ordering made the check vacuous in the
    /// refusing direction, and the symptom — a 403 on a good capability —
    /// reads as a strictness bug rather than as a resolution gap.
    ///
    /// An implementor whose `resolve` reaches an envelope's `included`
    /// overrides this to look there too.
    fn signature_for(&self, target: &Hash, signer: &Hash) -> Option<Entity> {
        let identity = self.resolve(signer)?;
        let peer = PeerData::from_entity(&identity).ok()?;
        let signer_pid = peer.canonical_peer_id()?;
        let sig_hash = self.locate(&entity_hash::invariant_signature_path(&signer_pid, target))?;
        self.resolve(&sig_hash)
    }
}

/// `system/peer/deny`'s optional `before` field. Absent means *everything*.
fn deny_entry_before(entity: &Entity) -> Option<u64> {
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("before"))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u64::try_from(i).ok())
}

/// §5.1 `is_revoked` — **a chain is revoked if ANY link is `[MUST]`**
/// (S-7, post-`0.8.3.25`).
///
/// ```text
/// is_revoked(capability, ctx):
///   current = capability;  visited = set()
///   loop:
///     if current.content_hash in visited: return true          ; cycle
///     visited.add(current.content_hash)
///     if marker_exists(current.content_hash, ctx): return true
///     if any_key_revoked(current, ctx): return true            ; S-9
///     if current.data.parent is null: return false             ; root reached
///     parent = resolve(current.data.parent)
///     if parent is null: return true                           ; unresolvable
///     current = parent
/// ```
///
/// ⛔ **What this replaces, and why it was a no-op.** The previous
/// implementation walked to the root and then checked **only the root's**
/// marker, so `revoke` of any delegated token or any intermediate link
/// *changed nothing* — the marker was written, `revoke` answered `200`, and
/// the next request under the revoked token was admitted. Measured live at
/// this seat by `entity-core-go`'s `security.revocation_leaf_link_denied` and
/// `_intermediate_link_denied`. A delegation chain confers authority only if
/// every link does, which is why X.509 path validation checks every
/// certificate.
///
/// ⛔ **The path-binding mechanism is DELETED, not demoted.** The old code
/// treated a missing or rebound `capability_path_for(root)` as revocation.
/// S-7: *"A capability's storage path is an index: a missing or rebound path is
/// not evidence either way."* It was unsound in **both** directions — a
/// renewal that rebinds the path revoked every delegation through the old
/// token, and binding the path again undid a revocation — so the parameter is
/// gone rather than kept as a weaker signal. **Markers are the sole revocation
/// authority**, and the grow-only reservation (enforced at every write path) is
/// what makes that safe.
///
/// **The ancestor short-circuit is deleted too.** §5.2's old performance note
/// let "not revoked at T" be cached and the walk stop at a cached ancestor,
/// which skips every descendant's marker — i.e. it reintroduces exactly the
/// defect above. A negative cache is permitted only where every marker write
/// invalidates it synchronously; this tree has none.
///
/// Returns `true` (revoked) on any resolution failure — fail-closed per §1.11.
///
/// **Closures:**
/// - `resolve(hash)` — content lookup; store-first then `included` (§5.1).
/// - `locate(path)` — location-index lookup, for `marker_exists`.
/// - `view` — the store reads ([`RevocationView`]), which also carries S-9's
///   `any_key_revoked`. That predicate is applied to **every granter and the
///   grantee of every link**, because a revoked key neither grants nor holds
///   (§7.7's enforcement list). A multi-granter root is the one exception and
///   is counted separately: its constituents' signatures count against
///   `threshold`, so losing one key costs one signature rather than the whole
///   root (S-7, rev 4) — which is what K-of-N exists for.
pub fn is_revoked<V: RevocationView + ?Sized>(leaf_hash: &Hash, view: &V) -> bool {
    let mut visited: std::collections::HashSet<Hash> = std::collections::HashSet::new();
    let mut current = match view.resolve(leaf_hash) {
        Some(e) => e,
        // The leaf itself does not resolve. Fail closed, as the walk does for
        // any other link.
        None => return true,
    };

    loop {
        // Cycle guard (defensive — §5.1 carries it explicitly). A cycle has no
        // root, so without this the walk would not terminate; `true` is the
        // fail-closed answer for a chain that cannot be shown to have one.
        if !visited.insert(current.content_hash) {
            return true;
        }

        // `marker_exists(current.content_hash, ctx)` — THIS link, not the root.
        if view.marker_exists(&current.content_hash) {
            return true;
        }

        let fields = match decode_capability_chain_fields(&current.data) {
            Ok(f) => f,
            // A link that does not decode is a link we cannot show is
            // unrevoked. Same posture as `collect_authority_chain`'s.
            Err(_) => return true,
        };

        // S-9 `any_key_revoked` — every granter and the grantee.
        if any_key_revoked(&current, &fields, view) {
            return true;
        }

        let parent_hash = match fields.parent {
            // Root reached and no link was revoked.
            None => return false,
            Some(p) => p,
        };
        current = match view.resolve(&parent_hash) {
            Some(e) => e,
            // Unresolvable link ⇒ revoked (§5.1, fail-closed).
            None => return true,
        };
    }
}

/// S-9's `any_key_revoked` for one chain link: the grantee, and the granter.
fn any_key_revoked<V: RevocationView + ?Sized>(
    entity: &Entity,
    fields: &CapabilityChainFields,
    view: &V,
) -> bool {
    // A revoked key holds nothing — true of every link, root or not.
    if view.key_revoked(&fields.grantee) {
        return true;
    }
    match &fields.granter {
        // A revoked key granted nothing.
        Granter::Single(h) => view.key_revoked(h),
        // ⚠ **A multi-granter root is a COUNT, not a key.** S-7 rev 4
        // replaced "any revoked constituent kills the root" with a count
        // against `threshold`, so a root signed by more than `threshold`
        // survives losing one key. Treating a revoked constituent as a revoked
        // granter here would restore the rule rev 4 deleted, and it would do
        // so silently: every K-of-K root behaves identically under both rules,
        // so a test at `threshold == signers.len()` cannot tell them apart.
        Granter::Multi(multi) => !multi_granter_root_live(entity, multi, view),
    }
}

/// S-7 rev 4/5 — **a multi-granter root is valid while at least `threshold` of
/// its constituent signatures verify, belong to keys that are not revoked, and
/// have not been withdrawn.**
///
/// ⛔ **Count VERIFIED signatures, never present ones.** A junk signature in a
/// signer's slot must not count: without the verification, any party that can
/// write a signer's invariant pointer — or put an entity in `included` —
/// raises the count and revives a root the constituents killed. (This is
/// S-10's rule arriving at S-7's count; the two are the same defect seen from
/// two sides.)
///
/// Resolution order per go's reading, confirmed here: the signature is taken
/// from the signer's **§3.5 invariant pointer** (`system/signature/{hex}`
/// under the signer's own peer namespace), which is where envelope ingest
/// binds a signature carried in `included` — and, under S-10, binds it only
/// after it verifies.
fn multi_granter_root_live<V: RevocationView + ?Sized>(
    root: &Entity,
    multi: &entity_capability::MultiGranter,
    view: &V,
) -> bool {
    let target = root.content_hash;
    let mut live: u64 = 0;
    for signer in &multi.signers {
        // (a) The withdrawal check is first and cheapest, and it is the one
        //     that must not be skipped when the signature verifies: a
        //     constituent that withdraws has removed its signature from the
        //     count even though the signature itself still verifies forever.
        if view.withdrawn(&target, signer) {
            continue;
        }
        // (b) S-9: a revoked constituent's signature does not count.
        if view.key_revoked(signer) {
            continue;
        }
        // (c) The signature must be present AND verify. Resolved through
        //     `signature_for`, which looks in `included` as well as at the
        //     §3.5 invariant pointer — see that method for why the pointer
        //     alone refused valid K-of-N capabilities.
        let Some(identity) = view.resolve(signer) else {
            continue;
        };
        let Ok(peer) = PeerData::from_entity(&identity) else {
            continue;
        };
        let Some(sig_entity) = view.signature_for(&target, signer) else {
            continue;
        };
        let Ok(sig) = SignatureData::from_entity(&sig_entity) else {
            continue;
        };
        if sig.target != target || &sig.signer != signer {
            continue;
        }
        if !peer_data_sig_ok(&peer, &target.to_bytes(), &sig.signature) {
            continue;
        }
        live += 1;
    }
    live >= multi.threshold
}

/// V7.62 §5.1 `capability_path_for` — scan-based fallback.
///
/// Returns the canonical storage path for `cap_hash` if it is bound under
/// a known capability-storage prefix, else `None` (wire-only / unknown).
///
/// Spec-defined prefix the core protocol always knows: handler grants at
/// `system/capability/grants/{pattern}`. Application-issued caps live
/// under application-defined prefixes — implementations SHOULD maintain a
/// reverse index for O(1) lookup; this scan is the MAY-level fallback per
/// §5.1.
///
/// `list_by_prefix(prefix)` returns every `(path, hash)` pair the
/// LocationIndex has under the given prefix; the caller provides this
/// without a hard store-trait dependency on `core/protocol`.
pub fn capability_path_for_scan<F>(
    cap_hash: &Hash,
    local_peer_id: &str,
    list_by_prefix: F,
) -> Option<String>
where
    F: Fn(&str) -> Vec<(String, Hash)>,
{
    let prefix = format!("/{}/system/capability/grants/", local_peer_id);
    for (path, h) in list_by_prefix(&prefix) {
        if h == *cap_hash {
            return Some(path);
        }
    }
    None
}

/// Result of the R1 creator-authority check.
///
/// The collected `chain` is returned alongside `found` so callers can persist
/// it without re-walking — coherent-cap §2 chain-entity persistence becomes a
/// loop over this slice rather than a third independent walk.
///
/// **Persist only when `found == true`.** Rejected requests must not
/// contribute caps to the local store.
#[derive(Debug, Clone)]
pub struct CreatorAuthorityResult {
    pub found: bool,
    pub chain: Vec<Entity>,
}

/// R1 creator-authorization check (V7 §5.5 `check_creator_authority`,
/// PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE §3.2). Replaces the retired
/// `identity_in_authority_chain` helper.
///
/// Used by extensions that embed capability references for later dispatch
/// (continuation install, subscription subscribe, compute install audit).
/// Returns `Ok(CreatorAuthorityResult)` when the chain is fully reachable
/// (regardless of whether the identity matched), or
/// `Err(ChainWalkError::Unreachable)` when any parent is missing —
/// reachability errors take precedence over identity match by virtue of
/// `collect_authority_chain` always walking to root before returning.
///
/// Caller mapping at protocol boundary:
/// - `Err(Unreachable)` or `Err(TooDeep)` → 404 `chain_unreachable`
/// - `Ok({found: false, ..})` → 403 `embedded_cap_unauthorized`
/// - `Ok({found: true, chain})` → 200 + persist `chain` to content store
pub fn check_creator_authority<F>(
    cap_hash: &Hash,
    identity: &Hash,
    included: &std::collections::HashMap<Hash, Entity>,
    resolve: F,
) -> Result<CreatorAuthorityResult, ChainWalkError>
where
    F: Fn(&Hash) -> Option<Entity>,
{
    let chain = collect_authority_chain(cap_hash, &resolve)?;
    let mut found = false;
    for (entity, fields) in &chain {
        match &fields.granter {
            // Single-sig: writer matches the granter hash.
            Granter::Single(granter_id) => {
                if granter_id == identity {
                    found = true;
                    break;
                }
            }
            // Multi-sig (M7 strict-with-signature): writer must be in `signers`
            // AND have actually signed at this link. A peer listed but never
            // signing did not participate.
            //
            // Identity-entity lookup uses `resolve` (which by convention encodes
            // `ctx.included[h] ?? ctx.content_store.get(h)` per V7 §5.5 line
            // 1986–1988). Signature lookup is scoped to envelope `included`
            // only — signatures are wire artifacts, not persistent state.
            Granter::Multi(multi) => {
                if !multi.signers.iter().any(|s| s == identity) {
                    continue;
                }
                let sig = match entity_entity::find_signature_by_signer(
                    included.values(),
                    &entity.content_hash,
                    identity,
                ) {
                    Some(s) => s,
                    None => continue,
                };
                let sig_data = match SignatureData::from_entity(sig) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let writer_identity_entity = match resolve(identity) {
                    Some(e) => e,
                    None => continue,
                };
                let writer_identity = match PeerData::from_entity(&writer_identity_entity) {
                    Ok(i) => i,
                    Err(_) => continue,
                };
                if peer_data_sig_ok(
                    &writer_identity,
                    &entity.content_hash.to_bytes(),
                    &sig_data.signature,
                ) {
                    found = true;
                    break;
                }
            }
        }
    }
    // Strip fields for the public result — preserves the existing
    // `CreatorAuthorityResult.chain: Vec<Entity>` shape used by extensions.
    let chain_entities = chain.into_iter().map(|(e, _)| e).collect();
    Ok(CreatorAuthorityResult {
        found,
        chain: chain_entities,
    })
}

/// ⛔ **In a content-addressed map the KEY is the hash of the VALUE.**
///
/// Every authority lookup on a received `included` map addresses it by a hash
/// read out of *another entity's data* — `fields.granter`, `fields.grantee`,
/// `fields.parent`, `collect_authority_chain`'s resolver. So the key is the
/// only thing binding a `system/peer` entity to the identity a capability
/// names, and an entity filed under a foreign hash is an **identity
/// substitution**: it makes `verify_peer_data_sig` check the attacker's
/// signature against the attacker's key while the capability says the granter
/// was someone else.
///
/// This is NOT what `Entity::validate()` checks. `validate()` recomputes
/// `Hash::compute(type, data)` against the entity's **own** `content_hash`
/// field — self-consistency — and is satisfied by any honestly-built entity,
/// including the attacker's. The two questions read alike and are different;
/// `verify_request` step 2b asked only the first one for as long as it has
/// existed, under a comment naming the second.
///
/// Kept as a named function rather than a loop at each site so the rule has one
/// definition: three call paths need it (the security pass, the public chain
/// verifier, and the wire decoder, which enforces the same rule structurally
/// because it is the constructor).
fn verify_included_key_binding(included: &BTreeMap<Hash, Entity>) -> Result<(), ProtocolError> {
    for (key, entity) in included.iter() {
        if *key != entity.content_hash {
            return Err(ProtocolError::HashMismatch);
        }
    }
    Ok(())
}

/// Verify a capability chain back to a root capability (§5.5).
///
/// Restructured under PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE: walk the chain
/// once via `collect_authority_chain`, then validate per-level. Behaviorally
/// identical to the prior inline walk for valid chains; for compound failures
/// (e.g., bad signature at level 0 AND unreachable parent at level 1), chain
/// reachability now takes precedence — both fail closed, the difference is
/// which error code surfaces. Implementations sharing one walker prevents the
/// short-circuit / divergence bugs that arose when each consumer rolled its
/// own loop.
pub fn verify_capability_chain(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
    local: &LocalPeer<'_>,
) -> Result<(), ProtocolError> {
    verify_capability_chain_structure(capability_hash, included, local)?;
    // ⚠ **Structure THEN validity, and this composition is for callers with no
    // scope step of their own** (an outbound credential check, a creator-
    // authority check). The *dispatch* path must not use it: rev 7 G-1 puts
    // **scope** between these two, and the dispatcher gets the two halves
    // separately so it can. See [`PendingChecks`].
    validity_error(chain_validity(capability_hash, included))
}

/// The chain's **structure** — step 1 of rev 7 G-1's order: signatures,
/// linkage, attenuation and caveats. **No temporal validity**: that is step 3,
/// and the dispatcher runs scope between them.
pub fn verify_capability_chain_structure(
    capability_hash: &Hash,
    included: &BTreeMap<Hash, Entity>,
    local: &LocalPeer<'_>,
) -> Result<(), ProtocolError> {
    let local_peer_id = local.peer_id;
    // 0. ⛔ The map this function is handed must be **content-addressed**, and
    //    that is a precondition of every line below rather than a nicety: the
    //    chain walk resolves `granter`, `grantee` and `parent` by KEY, so an
    //    entity filed under someone else's hash is an identity substitution.
    //    Checked here and not only at the caller because this is a `pub fn`
    //    whose return value is a security verdict, and its two callers build
    //    their maps differently — `verify_request` from `envelope.included`,
    //    `connection.rs::presented_authority_authorizes` from a §7a.2a chain
    //    bundle merged with the parent envelope's `included`. An invariant that
    //    lives in the callers is one the next caller does not inherit.
    verify_included_key_binding(included)?;

    // 1. Collect the full chain. Reachability errors fire here, before any
    //    per-level validation runs. Fields are decoded once during the walk.
    let chain = collect_authority_chain(capability_hash, |h| included.get(h).cloned()).map_err(
        |e| match e {
            ChainWalkError::TooDeep => ProtocolError::ChainTooDeep,
            ChainWalkError::Unreachable => ProtocolError::MissingEntity("capability in chain"),
        },
    )?;

    // 1b. V7 §5.5 v7.66 cap-chain format-code freeze (Reading A). All
    //     chain links MUST share the same `content_hash_format` for the
    //     entities' own `content_hash`es; a cross-format chain without a
    //     continuous re-signing event is rejected. Reading A scope:
    //     chain's own link content_hashes, NOT signed targets (signed
    //     targets are resolved via §1.2 prefix-routing dispatch — the
    //     `is_supported_format()` check at the validation boundary
    //     above). Today only `0x00` is in production use; this check is
    //     structurally inert until a second format is allocated.
    if let Some(((first_entity, _), _)) = chain.split_first() {
        let baseline = first_entity.content_hash.algorithm;
        for (entity, _) in chain.iter().skip(1) {
            let alg = entity.content_hash.algorithm;
            if alg != baseline {
                return Err(ProtocolError::CapabilityFormatCodeMismatch(baseline, alg));
            }
        }
    }

    // 2a. Per-link grantee resolution (PROPOSAL-ROLE-V2.0-PRODUCTION-READINESS
    //     PR-3 / V7 v7.39 §3.6 + §5.5). Every cap in the chain MUST have a
    //     `grantee` that resolves to a present `system/peer` entity in
    //     `included` — same lookup table as granter resolution per §5.5.
    //     Self-caps (grantee == granter) satisfy naturally because granter
    //     resolution at step 3 will already require the entity to be present.
    //     Bearer caps (zero-hash grantee, or any other unresolvable hash) are
    //     rejected with `UnresolvableGrantee` → 401. Runs before per-link
    //     signature work so structurally invalid caps are surfaced cheaply.
    for (_entity, fields) in chain.iter() {
        let grantee_entity = included
            .get(&fields.grantee)
            .ok_or(ProtocolError::UnresolvableGrantee)?;
        if grantee_entity.entity_type != TYPE_PEER {
            return Err(ProtocolError::UnresolvableGrantee);
        }
    }

    // 2c. Per-link temporal validity (V7 §5.5, pseudocode lines 2280-2283).
    //     Every cap in the chain — not just the leaf — MUST be temporally
    //     valid at verification time. A chain with a not-yet-valid or
    //     expired intermediate link is denied NOW, even if the leaf itself
    //     is currently valid. Mirrors the leaf check in `verify_request`.
    // ⚠ **S-8's per-link predicate has MOVED to [`chain_validity`]** (rev 7
    // G-1): it is step 3, and scope runs before it. What stays here is the
    // future-dating refusal, which is a **structural** property of the link —
    // it is about who chose the clock, not about what time it is now.
    let clocks = entity_capability::Clocks::now();
    for (_entity, fields) in chain.iter() {
        // ⛔ **S-8 / §5.7 — a FUTURE-DATED link is refused `[MUST]`.**
        //
        // §5.7 measured a delegated lifetime against a `created_at` the
        // **delegator writes**, and nothing refused a future-dated one — so a
        // delegate set `created_at = expires_at − max_delegation_ttl` and got
        // any lifetime it liked. *"A bound is a bound only if the party it
        // constrains cannot choose the clock it is measured on."*
        //
        // Every link, not just the leaf: an intermediate's future-dating is
        // what buys the lifetime its children inherit.
        if entity_capability::link_is_future_dated(fields.created_at, &clocks) {
            // ⛔ **`capability_not_yet_valid`, not `capability_denied` (rev 7
            // G-2).** *"It is the predicate's own not-yet-valid inequality,
            // applied to `created_at`, and it heals as `F` advances"* — which
            // is what that code tells a caller and `capability_denied` does
            // not. Four of keystone's five generated peers answered
            // `capability_denied` here; the one that read the text right
            // answered this.
            //
            // ⚠ **This arm is reached only when `not_before` is BELOW
            // `created_at`.** With `not_before` absent, `start = created_at`
            // and S-8's predicate answers `NotYetValid` first — which is why
            // this seat already passed go's
            // `validity_future_dated_link_not_yet_valid` row while the code
            // here said otherwise. The row measured the predicate, not this
            // line; a green row is not evidence for the line below it.
            tracing::debug!(
                created_at = fields.created_at,
                ceiling = clocks.f_ms.saturating_add(clocks.s_ms),
                "future-dated link refused (§5.7, S-8): a delegator cannot choose the \
                 clock its own bound is measured on"
            );
            return Err(ProtocolError::CapabilityNotYetValid);
        }
    }

    // 2d. ⛔ Unmatchable scope patterns (§5.4 — 0.8.2.21). A capability ANY of
    //     whose scope patterns canonicalizes to `NEVER_MATCH` is INVALID, at
    //     mint, at delegation, and here. The reason it is a MUST rather than a
    //     MAY is precisely this surface: an unmatchable pattern is fail-closed
    //     in an `include` and fail-OPEN in an `exclude`, so a peer honouring
    //     such a capability and a peer refusing it reach **different
    //     authorization decisions on the same capability bytes** — which is a
    //     cross-peer divergence, not a local policy choice.
    //
    //     Every link, not just the leaf: an intermediate whose exclude carves
    //     out nothing is a grant wider than its author wrote, and `is_attenuated`
    //     read it as a narrowing on the way down.
    //
    //     Runs with the other structural passes, before any signature work, so
    //     a malformed cap is refused cheaply. Surfaces as `CapabilityInvalid` →
    //     `403 capability_denied` per the §3.3 status-normalization rule.
    //
    //     A link that does not DECODE is deliberately skipped rather than
    //     erroring here. This pass introduces the first full-token decode on
    //     the chain walk, and turning a decode failure into a verdict would be
    //     a strictness change wider than the ruling — an undecodable token is
    //     already refused where it matters (the leaf at `verify_request`, an
    //     intermediate at the attenuation pass below, both of which decode).
    //     Skipping is not fail-open: a grant list we cannot read is a grant list
    //     `check_permission` cannot iterate either.
    for (entity, _fields) in chain.iter() {
        let Ok(token) = CapabilityToken::from_entity(entity) else {
            continue;
        };
        if let Some(bad) = entity_capability::unmatchable_scope_pattern(&token.grants) {
            return Err(ProtocolError::CapabilityInvalid(format!(
                "scope pattern matches nothing and would silently widen the grant: {:?} \
                 (a peer-wildcard is `/*/…`, not `*/…`) — §5.4, 0.8.2.21",
                bad
            )));
        }

        // ⛔ **2e. S-13 — an unknown `delegation_caveats` key DENIES THE WHOLE
        // LINK `[MUST]`** (post-`0.8.3.25`; §2.10, §5.7).
        //
        // §5.7 made unknown caveats MUST-ignore: *"preserved on forwarding,
        // not enforced by peers that do not understand them."* **MUST-ignore
        // is right for extensibility and wrong for restriction, where
        // skipping is widening.** A delegator that writes a caveat the root
        // verifier does not implement has issued a link *wider than it wrote*,
        // the narrowing collapses silently at the verifier, and no test at the
        // issuer can see it. Macaroons fail an unrecognized caveat; X.509
        // rejects an unrecognized critical extension.
        //
        // ⚠ **Keyed on the CONTAINER, never on the field** (L-17): a verifier
        // cannot tell whether a field it does not know narrows authority, so
        // *"`delegation_caveats` and `constraints` are restriction-bearing
        // containers. Every key inside them is a restriction. An allowance is
        // never added inside them, only in a field of its own outside."* A
        // field the verifier does not know **beside** the containers stays
        // MUST-ignore (rev 5's K-29 row).
        //
        // Every link, not just the leaf: an intermediate carrying an
        // unenforceable narrowing is the same silently-wider grant, and
        // `is_attenuated` read it as a narrowing on the way down.
        if let Some(caveats) = &token.delegation_caveats {
            if caveats.has_unknown_restriction() {
                return Err(ProtocolError::CapabilityInvalid(format!(
                    "delegation_caveats carries a restriction this verifier does not \
                     understand, so the link is denied rather than silently widened: \
                     {:?} — S-13, §2.10/§5.7",
                    caveats.unknown_keys
                )));
            }
        }
    }

    // 2b. M3 validity pass (PROPOSAL-MULTISIG-CORE-PRIMITIVE §3.3 MUST level).
    //    Multi-sig caps MUST have parent: None; signers/threshold must be
    //    well-formed. Run before any per-link signature work so malformed
    //    caps are rejected up front (within-cap precedence rule,
    //    follow-up #4: M3 fires before signature verification on the same cap).
    //
    //    Errors surface as `CapabilityInvalid` → `403 capability_denied` per
    //    the §3.3 status-normalization rule, NOT as generic `Invalid` → 400.
    for (i, (_entity, fields)) in chain.iter().enumerate() {
        if let Granter::Multi(multi) = &fields.granter {
            if fields.parent.is_some() {
                return Err(ProtocolError::CapabilityInvalid(
                    "multi-sig capability must have parent: null (M3)".into(),
                ));
            }
            // Multi-sig must be at chain root (== chain.len()-1) — implied by
            // parent: None plus chain-walk shape, but assert defensively.
            if i + 1 != chain.len() {
                return Err(ProtocolError::CapabilityInvalid(
                    "multi-sig capability appeared at non-root chain position (M3)".into(),
                ));
            }
            multi
                .validate()
                .map_err(|e| ProtocolError::CapabilityInvalid(e.to_string()))?;
        }
    }

    // 3. Per-level validation.
    for i in 0..chain.len() {
        let (entity, fields) = &chain[i];
        let current_hash = entity.content_hash;

        match &fields.granter {
            // ---------- Single-sig path (V7 §5.5, unchanged) ----------
            Granter::Single(granter_id) => {
                let sig =
                    entity_entity::find_signature_for_target(included.values(), &current_hash)
                        .ok_or(ProtocolError::MissingSignature)?;
                let sig_data = SignatureData::from_entity(sig)
                    .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
                if sig_data.signer != *granter_id {
                    return Err(ProtocolError::SignerMismatch);
                }

                let granter_entity = included
                    .get(granter_id)
                    .ok_or(ProtocolError::MissingEntity("granter identity"))?;
                let granter_identity = PeerData::from_entity(granter_entity)
                    .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
                verify_peer_data_sig(
                    &granter_identity,
                    &current_hash.to_bytes(),
                    &sig_data.signature,
                )?;

                if i + 1 < chain.len() {
                    let (parent_entity, parent_fields) = &chain[i + 1];
                    if parent_fields.grantee != *granter_id {
                        return Err(ProtocolError::GranteeMismatch);
                    }
                    let child_token = CapabilityToken::from_entity(entity)
                        .map_err(|e| ProtocolError::Invalid(format!("child cap decode: {e}")))?;
                    let parent_token = CapabilityToken::from_entity(parent_entity)
                        .map_err(|e| ProtocolError::Invalid(format!("parent cap decode: {e}")))?;

                    // V7 §5.5a / §PR-8 (chain-walk surface): each link's
                    // resource patterns canonicalize against ITS OWN granter's
                    // peer_id, not the verifier's. Conflating with
                    // `local_peer_id` lets a foreign-granted bare `*` (which
                    // MUST canon to `/{granter}/*`) silently canon to
                    // `/{verifier}/*` and pass attenuation — the V1'
                    // authority-escalation the cohort triple-confirmed. The
                    // child's granter identity is already loaded + sig-verified
                    // above; resolve the parent's from `included`. Multi-sig
                    // granter (root-only per M3) is locally-rooted → local frame.
                    // ⛔ **A GRANTER WHOSE PEER-ID WILL NOT DERIVE IS A REFUSAL,
                    // NEVER THE LOCAL FRAME `[MUST]`.**
                    //
                    // ⚠ **Both of these read `unwrap_or_else(|| local_peer_id)`,
                    // and that fallback is the escalation this very comment
                    // forbids.** `entity-core-py` found the class at its own seat
                    // (`-08-b` §1: *"a foreign granter stopped resolving, the
                    // frame fell back to this peer, and a bare `*` on a
                    // foreign-granted capability authorized our whole
                    // namespace"*) and asked both siblings to add **capability**
                    // to `GO-1`'s noun list: *a site that resolves a presented
                    // capability's granter to decide a FRAME rather than a
                    // signature is the same class, and it is the only member
                    // that fails open.*
                    //
                    // ⚠ **It was unreachable here, and only by a coincidence of
                    // two functions.** `canonical_peer_id` answers `None` for any
                    // `key_type` label outside {`ed25519`, `ed448`} and for a
                    // wrong-length key; `verify_peer_data_sig` refuses the same
                    // set (`experimental-test`/`0xFE` has `supports_signing() ==
                    // false`), so a link that reached the frame had always
                    // derived. **The parent's signature is verified at the NEXT
                    // iteration, not this one**, so the coincidence is the only
                    // thing holding this closed — and S-14's `ed25519-next` is a
                    // third key type, specified and unbuilt here, whose arrival
                    // in `KeyType` and in the verifier but not in
                    // `PeerData::canonical_peer_id` (a different crate, a
                    // different function) would open it silently.
                    let frame_of = |id: &PeerData| -> Result<String, ProtocolError> {
                        id.canonical_peer_id().ok_or(ProtocolError::Invalid(
                            "a chain link's granter `system/peer` does not derive a canonical \
                             peer_id, so its resource patterns have no frame — refusing rather \
                             than framing a foreign grant at the verifier (§5.5a / §PR-8)"
                                .into(),
                        ))
                    };
                    let child_granter_peer_id = frame_of(&granter_identity)?;
                    let parent_granter_peer_id = match &parent_fields.granter {
                        Granter::Single(parent_granter_id) => {
                            let pe = included
                                .get(parent_granter_id)
                                .ok_or(ProtocolError::MissingEntity("parent granter identity"))?;
                            frame_of(
                                &PeerData::from_entity(pe)
                                    .map_err(|e| ProtocolError::Invalid(e.to_string()))?,
                            )?
                        }
                        // A multi-granter is root-only (M3) and valid only at its
                        // `audience`, which M6 has already compared with this
                        // peer's own identity hash — so the local frame here is
                        // the verified fact, not a fallback.
                        Granter::Multi(_) => local_peer_id.to_string(),
                    };

                    if !entity_capability::is_attenuated_framed(
                        &child_token,
                        &parent_token,
                        &child_granter_peer_id,
                        &parent_granter_peer_id,
                        local_peer_id,
                    ) {
                        return Err(ProtocolError::AttenuationViolation);
                    }
                    // Delegation caveats (V7 §5.7, pseudocode line 2290):
                    // enforce the parent's no_delegation / max_delegation_depth
                    // / max_delegation_ttl against this direct child. `depth`
                    // is the child's leaf-distance index `i`, matching the
                    // spec's `check_delegation_caveats(parent, current, i)`.
                    if !entity_capability::check_delegation_caveats(
                        &parent_token,
                        &child_token,
                        i as u64,
                    ) {
                        return Err(ProtocolError::CapabilityInvalid(
                            "delegation caveat violated".into(),
                        ));
                    }
                } else {
                    // Single-sig root: granter must be local peer (V7 §5.5).
                    // V7 §1.5 v7.65: derive canonical peer_id from
                    // (public_key, key_type) — entity no longer carries it.
                    let granter_peer_id = match granter_identity.canonical_peer_id() {
                        Some(p) => p,
                        None => return Err(ProtocolError::NotLocalPeer),
                    };
                    if granter_peer_id != local_peer_id {
                        return Err(ProtocolError::NotLocalPeer);
                    }
                }
            }

            // ---------- Multi-sig path (M4 + M6) ----------
            //
            // By the M3 pass above, multi-sig only appears at the root
            // (i == chain.len() - 1, parent: None). M4 and M6 collapse here:
            // both fire at the same chain position and share the same scan
            // over `signers`. The loop verifies K signatures (M4) and tracks
            // whether the local peer was among the validated signers (M6).
            //
            // Identity-hash-based, not identity-status-based (M11): we consult
            // only included signatures and the cap's `signers` identity hashes.
            // Constituent revocation status is NOT checked at the core layer.
            Granter::Multi(multi) => {
                let mut seen: Vec<Hash> = Vec::with_capacity(multi.signers.len());
                let mut valid: u64 = 0;
                let mut local_peer_signed = false;
                for candidate in &multi.signers {
                    if seen.iter().any(|h| h == candidate) {
                        continue; // defensive: dedupe (M3 already rejected dupes)
                    }
                    seen.push(*candidate);

                    let candidate_identity_entity = match included.get(candidate) {
                        Some(e) => e,
                        None => continue,
                    };
                    let candidate_identity = match PeerData::from_entity(candidate_identity_entity)
                    {
                        Ok(i) => i,
                        Err(_) => continue,
                    };
                    let sig = match entity_entity::find_signature_by_signer(
                        included.values(),
                        &current_hash,
                        candidate,
                    ) {
                        Some(s) => s,
                        None => continue,
                    };
                    let sig_data = match SignatureData::from_entity(sig) {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    if !peer_data_sig_ok(
                        &candidate_identity,
                        &current_hash.to_bytes(),
                        &sig_data.signature,
                    ) {
                        continue;
                    }
                    valid += 1;
                    // V7 §1.5 v7.65: derive canonical peer_id for local-
                    // peer-signed comparison; entity no longer carries it.
                    if candidate_identity.canonical_peer_id().as_deref() == Some(local_peer_id) {
                        local_peer_signed = true;
                    }
                }
                // ⛔ **`403 capability_denied`, not `invalid_signature`
                // `[MUST]`** (rev 7 G-4).
                //
                // > *"A root whose verified constituent signatures never
                // > reached `threshold` fails §5.5 M4 and is `403
                // > capability_denied`."*
                //
                // ⚠ **The distinction is the caller's remedy, and it is paired
                // with G-4's other half.** A root **killed by withdrawals or a
                // revoked key** fails `is_revoked`'s count and is `403
                // capability_revoked` — nothing will bring it back. A root that
                // *never reached* `threshold` is a grant still being assembled:
                // more signatures may yet arrive. `invalid_signature` said
                // neither, and told the caller a signature was forged when
                // every signature it carried verified.
                if valid < multi.threshold {
                    return Err(ProtocolError::CapabilityInvalid(format!(
                        "a multi-granter root's verified constituent signatures did not                          reach `threshold` ({valid} of {}) — it fails §5.5 M4, which is                          `capability_denied` and not a forged signature (rev 7 G-4)",
                        multi.threshold
                    )));
                }
                // ⛔ **M6 rev 4: the root is valid only where `local_peer_id =
                // audience`, AND the local peer has signed `[MUST]`.**
                //
                // Landed §5.5 was the second half alone — *"is the frame peer
                // among the signers, and did it sign"* — which accepted a
                // K-of-N root at **every** constituent. That is the exposure
                // rev 4 closes, and it is live until a seat builds this:
                // `multisig.audience_other_constituent_rejected` measured a
                // root minted for *another* constituent admitted `200` here.
                //
                // ⚠ **The `audience` check must come FIRST of the two.** Both
                // refusals are 403, so the order is not wire-observable, but a
                // root for another constituent that this peer also signed
                // passes `local_peer_signed` — so a seat that checks only the
                // second predicate reads as implementing M6 and admits
                // precisely the input the item is about.
                let audience = multi.audience.ok_or(ProtocolError::CapabilityInvalid(
                    "multi-granter root has no `audience` — required at §3.6, and a \
                         root without one is valid nowhere, not everywhere"
                        .into(),
                ))?;
                // rev 6 (#13): a **hash** compare against this peer's own
                // `system/peer`, not a peer-id compare. See `LocalPeer`.
                if audience != local.identity {
                    return Err(ProtocolError::NotLocalPeer);
                }
                // ⭐ **`audience` ∈ `signers` moved to `MultiGranter::validate`
                // (rev 6).** It used to live here because it compared a peer-id
                // against hashes and so needed each signer's identity entity —
                // and that is exactly why it was **unrunnable for a listed
                // signer that had not signed**, which supplies no key to derive
                // a peer-id from. As a hash on both sides it is a byte compare
                // over the granter's own fields, so it runs for every root at
                // the structural predicate, signed or not.
                if let Err(e) = multi.validate() {
                    return Err(ProtocolError::CapabilityInvalid(e.to_string()));
                }
                // …and the local peer has signed. Rev 5's K-23 row: *"a root
                // listing the local peer and not signed by it → `403`"* — a
                // fail-open keystone's own M1 found in itself.
                if !local_peer_signed {
                    return Err(ProtocolError::NotLocalPeer);
                }
                // Multi-sig is root-only (M3) — no chain-linkage check at this
                // position.
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// EXECUTE field decoding
// ---------------------------------------------------------------------------

/// Public so callers can peek at `uri`/`operation`/`request_id` — the three
/// fields present on every EXECUTE, connect-shaped or generic — before
/// deciding whether full verification (which requires `author`+`capability`)
/// even applies. See `entity_peer::connection::dispatch_request`'s RT-6
/// pre-verification intercept.
pub struct ExecuteFields {
    pub request_id: String,
    pub uri: String,
    pub operation: String,
    pub author: Option<Hash>,
    pub capability: Option<Hash>,
}

pub fn decode_execute_fields(data: &[u8]) -> Result<ExecuteFields, ProtocolError> {
    let value: ciborium::Value =
        ciborium::from_reader(data).map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("execute data must be a map".into()))?;

    let mut request_id = None;
    let mut uri = None;
    let mut operation = None;
    let mut author = None;
    let mut capability = None;

    for (k, v) in map {
        match k.as_text() {
            Some("request_id") => request_id = v.as_text().map(|s| s.to_string()),
            Some("uri") => uri = v.as_text().map(|s| s.to_string()),
            Some("operation") => operation = v.as_text().map(|s| s.to_string()),
            Some("author") => {
                if let Some(b) = v.as_bytes() {
                    author = Hash::from_bytes(b).ok();
                }
            }
            Some("capability") => {
                if let Some(b) = v.as_bytes() {
                    capability = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    Ok(ExecuteFields {
        request_id: request_id.ok_or(ProtocolError::MissingField("request_id"))?,
        uri: uri.ok_or(ProtocolError::MissingField("uri"))?,
        operation: operation.ok_or(ProtocolError::MissingField("operation"))?,
        author,
        capability,
    })
}

/// Lightweight projection of a capability entity — the three fields needed
/// for chain-walk reachability and per-link delegation checks. Decoded once
/// during `collect_authority_chain` and threaded through to consumers so we
/// don't re-decode the same CBOR map twice (or N+1 times for an N-link chain).
///
/// `granter` is polymorphic per PROPOSAL-MULTISIG-CORE-PRIMITIVE M1: either a
/// single identity hash or a multi-sig granter struct.
#[derive(Debug, Clone)]
pub struct CapabilityChainFields {
    pub granter: Granter,
    pub grantee: Hash,
    pub parent: Option<Hash>,
    /// Temporal validity bounds, decoded per-link so the chain walk can
    /// enforce them on every cap (V7 §5.5), not just the leaf.
    ///
    /// ⚠ **`created_at` is here because S-8 needs it per link, not only at
    /// the leaf.** §5.5's `start` is `not_before` *if present else
    /// `created_at`*, and §5.7's future-dating refusal reads `created_at`
    /// directly — so a chain walk that decoded only the two optional bounds
    /// could enforce neither on an intermediate, which is exactly the link
    /// whose future-dating buys the lifetime its children inherit.
    pub created_at: u64,
    pub not_before: Option<u64>,
    pub expires_at: Option<u64>,
}

pub(crate) fn decode_capability_chain_fields(
    data: &[u8],
) -> Result<CapabilityChainFields, ProtocolError> {
    let value: ciborium::Value =
        ciborium::from_reader(data).map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("capability data must be a map".into()))?;

    let mut granter = None;
    let mut grantee = None;
    let mut parent = None;
    let mut created_at: u64 = 0;
    let mut not_before = None;
    let mut expires_at = None;

    for (k, v) in map {
        match k.as_text() {
            Some("granter") => {
                granter = Some(
                    entity_capability::decode_granter(v)
                        .map_err(|e| ProtocolError::Invalid(e.to_string()))?,
                );
            }
            Some("grantee") => {
                if let Some(b) = v.as_bytes() {
                    grantee = Hash::from_bytes(b).ok();
                }
            }
            Some("parent") => {
                if let Some(b) = v.as_bytes() {
                    parent = Hash::from_bytes(b).ok();
                }
            }
            Some("created_at") => {
                // A `created_at` that is not a `primitive/uint` reads as 0 —
                // the epoch — which is the fail-closed direction here: it is
                // never future-dated and it makes `start` as early as
                // possible, so nothing is admitted that an honest value would
                // have refused.
                created_at = v
                    .as_integer()
                    .and_then(|i| u64::try_from(i).ok())
                    .unwrap_or(0);
            }
            Some("not_before") => {
                not_before = v.as_integer().and_then(|i| u64::try_from(i).ok());
            }
            Some("expires_at") => {
                expires_at = v.as_integer().and_then(|i| u64::try_from(i).ok());
            }
            _ => {}
        }
    }

    Ok(CapabilityChainFields {
        created_at,
        granter: granter.ok_or(ProtocolError::MissingField("granter"))?,
        grantee: grantee.ok_or(ProtocolError::MissingField("grantee"))?,
        parent,
        not_before,
        expires_at,
    })
}

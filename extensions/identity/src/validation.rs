//! Identity-specific validators per EXTENSION-IDENTITY v3.2 §3.6.
//!
//! `identity_topology_for`, `identity_is_quorum_link`,
//! `identity_is_authorized_revoker`, `identity_verify_cert`. The
//! mechanics (signature verify, supersedes walks, K-of-N) live in the
//! substrate primitives; this module orchestrates them with identity
//! rules.

use std::collections::HashMap;
use std::sync::Arc;

use entity_attestation::{
    find_revocations_for, is_attestation_live_with, verify_attestation_signature,
    verify_specific_signer, AttestationCtx, AttestationData, AttestationIndex,
};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_quorum::{
    current_signer_set, is_quorum_id, verify_k_of_n_signatures, QuorumCtx, ResolverRegistry,
    SignerSetCache,
};
use entity_store::{ContentStore, LocationIndex};

use crate::kinds::{
    identity_lifecycle_kinds, valid_functions, Function, KIND_IDENTITY_CERT,
    KIND_IDENTITY_RETIREMENT, KIND_IDENTITY_ROTATION_HANDOFF, KIND_IDENTITY_ROTATION_RECOVERY,
};

/// Topology dispatch result (§3.6 `identity_topology_for`).
#[derive(Debug, Clone)]
pub enum Topology {
    /// Single-sig from `expected_signer`. The substrate's
    /// `verify_attestation_signature` covers the default case
    /// (signer = att.attesting); this variant is used when the expected
    /// signer is explicitly named.
    Single { expected_signer: Hash },
    /// Dual-sig (e.g., `identity-rotation-handoff`).
    Dual { signers: Vec<Hash> },
    /// K-of-N (top-level controller cert; rotation-recovery; retirement).
    KofN { signers: Vec<Hash>, threshold: u64 },
}

/// Identity-context bundle. Combines the attestation primitive's ctx
/// plus quorum primitive's ctx for K-of-N dispatch.
pub struct IdentityCtx<'a> {
    pub attestation_index: &'a AttestationIndex,
    pub content_store: &'a Arc<dyn ContentStore>,
    pub location_index: &'a Arc<dyn LocationIndex>,
    pub included: &'a HashMap<Hash, Entity>,
    pub resolver_registry: &'a ResolverRegistry,
    pub signer_set_cache: &'a SignerSetCache,
    /// The reading peer: its anchors (`peer-config`, `contacts/*`) are bound
    /// in its own namespace (companion DRAFT 15 item 55).
    pub local_peer_id: &'a str,
}

impl<'a> IdentityCtx<'a> {
    pub fn attestation_ctx(&self) -> AttestationCtx<'a> {
        AttestationCtx {
            index: self.attestation_index,
            content_store: self.content_store,
            location_index: self.location_index,
            included: self.included,
        }
    }

    pub fn quorum_ctx(&self) -> QuorumCtx<'a> {
        QuorumCtx {
            attestation_index: self.attestation_index,
            content_store: self.content_store,
            location_index: self.location_index,
            included: self.included,
            resolver_registry: self.resolver_registry,
            signer_set_cache: self.signer_set_cache,
        }
    }
}

// ===========================================================================
// §3.6 helpers
// ===========================================================================

/// `lookup_target_cert` per §3.6 — resolves a `properties.target_cert`
/// reference (from a lifecycle event) to the cert entity it targets.
pub fn lookup_target_cert(att: &AttestationData, ctx: &IdentityCtx) -> Option<AttestationData> {
    let target = att.properties.iter().find_map(|(k, v)| {
        if k.as_text() == Some("target_cert") {
            Some(v)
        } else {
            None
        }
    })?;
    let bytes = target.as_bytes()?;
    let target_hash = Hash::from_bytes(bytes).ok()?;
    ctx.attestation_index.get(&target_hash)
}

/// `identity_is_quorum_link` per §3.6 — terminate predicate for chain
/// walks. True iff `att.attesting` refers to a `system/quorum` entity.
pub fn identity_is_quorum_link(att: &AttestationData, ctx: &IdentityCtx) -> bool {
    is_quorum_id(&att.attesting, &ctx.quorum_ctx())
}

/// Read `properties.function` from an attestation if present and
/// well-typed.
pub fn read_function(att: &AttestationData) -> Option<&str> {
    att.properties.iter().find_map(|(k, v)| {
        if k.as_text() == Some("function") {
            v.as_text()
        } else {
            None
        }
    })
}

/// Read `properties.mode` from an attestation if present.
pub fn read_mode(att: &AttestationData) -> Option<&str> {
    att.properties.iter().find_map(|(k, v)| {
        if k.as_text() == Some("mode") {
            v.as_text()
        } else {
            None
        }
    })
}

/// `identity_confers_function` per spec v3.3 §3.6 (SI-13). Returns `true`
/// iff `att` confers `function_name` on `att.attested`. Handles both
/// `identity-cert` (direct function field) and lifecycle kinds
/// (function inherited from target_cert via recursion).
/// `identity-retirement` returns `false` — the chain ends here as dead.
pub fn identity_confers_function(
    att: &AttestationData,
    function_name: &str,
    ctx: &IdentityCtx,
) -> bool {
    let kind = match att.kind() {
        Some(k) => k,
        None => return false,
    };
    match kind {
        KIND_IDENTITY_CERT => read_function(att) == Some(function_name),
        KIND_IDENTITY_ROTATION_HANDOFF | KIND_IDENTITY_ROTATION_RECOVERY => {
            // Rotation kinds confer the same function as the target cert.
            // Recurse to handle handoff-of-handoff / recovery-of-handoff cases.
            match lookup_target_cert(att, ctx) {
                Some(target) => identity_confers_function(&target, function_name, ctx),
                None => false,
            }
        }
        KIND_IDENTITY_RETIREMENT => false,
        _ => false,
    }
}

// ===========================================================================
// §3.6 identity_topology_for
// ===========================================================================

/// Topology dispatch per §3.6. Returns the signature-validation strategy
/// required for `att`. Returns `None` if the kind is not an
/// identity-context kind (caller treats as non-identity).
pub fn identity_topology_for(att: &AttestationData, ctx: &IdentityCtx) -> Option<Topology> {
    let kind = att.kind()?;
    let function = read_function(att);
    let function_enum = function.and_then(Function::parse_optional);

    match kind {
        KIND_IDENTITY_CERT => {
            match function_enum {
                Some(Function::Controller) => {
                    if identity_is_quorum_link(att, ctx) {
                        // Top-level controller cert — K-of-N from quorum.
                        let qctx = ctx.quorum_ctx();
                        let set = current_signer_set(&att.attesting, &qctx).ok()?;
                        Some(Topology::KofN {
                            signers: set.signers,
                            threshold: set.threshold,
                        })
                    } else {
                        // Sub-controller — single-sig from issuing controller.
                        Some(Topology::Single {
                            expected_signer: att.attesting,
                        })
                    }
                }
                Some(Function::Agent) | Some(Function::Identifier) => Some(Topology::Single {
                    expected_signer: att.attesting,
                }),
                None => {
                    // App-defined function — default single-sig per §4.2.
                    Some(Topology::Single {
                        expected_signer: att.attesting,
                    })
                }
            }
        }
        KIND_IDENTITY_ROTATION_HANDOFF => {
            // Dual-sig from old (att.attesting) and new (att.attested).
            Some(Topology::Dual {
                signers: vec![att.attesting, att.attested],
            })
        }
        KIND_IDENTITY_ROTATION_RECOVERY | KIND_IDENTITY_RETIREMENT => {
            // K-of-N from quorum — recovery/retirement are quorum-driven.
            let qctx = ctx.quorum_ctx();
            let set = current_signer_set(&att.attesting, &qctx).ok()?;
            Some(Topology::KofN {
                signers: set.signers,
                threshold: set.threshold,
            })
        }
        _ => None,
    }
}

// ===========================================================================
// Companion DRAFT 8 items 15 and 18 — IDENTITY's `admissible`
// ===========================================================================

/// ⛔ **IDENTITY's `admissible`** (companion DRAFT 8 item 18): steps 1 and 4
/// of `identity_verify_cert` applied to a candidate — structure, then the
/// topology-appropriate signature (K-of-N from the quorum, single-sig from
/// the issuing controller, dual for a rotation handoff). A statement that is
/// not an identity kind (a revocation) gets no identity topology: it counts
/// when **verified as its `attesting` party's statement** — K-of-N under
/// QUORUM §4.1 when that party is a quorum, single-sig otherwise.
///
/// Passed to `is_attestation_live_with` at every identity call site, so a
/// successor or revocation the substrate counts is one identity would
/// accept; the default (single-sig as `attesting`) could not verify a
/// quorum's own supersession at all.
pub fn identity_statement_verified(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> bool {
    let actx = ctx.attestation_ctx();
    match identity_topology_for(att, ctx) {
        Some(Topology::KofN { signers, threshold }) => {
            verify_k_of_n_signatures(att_hash, &signers, threshold, &ctx.quorum_ctx())
        }
        Some(Topology::Single { expected_signer }) => {
            att.attesting == expected_signer && verify_attestation_signature(att_hash, att, &actx)
        }
        Some(Topology::Dual { signers }) => signers
            .iter()
            .all(|s| verify_specific_signer(att_hash, att, s, &actx)),
        // Item 26: the default verifies a statement as its party's BY KIND —
        // K-of-N through QUORUM's registered verifier when the party is a
        // quorum, with item 29's own-event set. This was a second statement of
        // that rule (`current_signer_set` here), which could not see item 29.
        None => verify_attestation_signature(att_hash, att, &actx),
    }
}

/// ⛔ **A controller candidate counts only if it VERIFIES and is live under
/// IDENTITY's `admissible`** (companion DRAFT 12 items 35 and 36). Liveness
/// never verifies the statement it is asked about (live is not valid), so a
/// reader that kept what is live kept an unsigned cert.
///
/// **One statement of the rule, two readers:** §3.6's
/// `walk_cert_chain_to_current_controller` and §6.0a phase 2's enumeration.
/// Phase 2 restated it without the verify and so needed phase 3, which turned
/// one unsigned cert into a veto over `configure` (`403 controller_invalid`,
/// retired by item 36). Both run with the reader's `ctx`, inside the
/// resolution bound.
pub fn identity_controller_counts(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> bool {
    identity_statement_verified(att_hash, att, ctx) && identity_is_live(att_hash, att, ctx)
}

/// `is_attestation_live` under IDENTITY's `admissible` (item 18 step 2).
pub fn identity_is_live(att_hash: &Hash, att: &AttestationData, ctx: &IdentityCtx) -> bool {
    let actx = ctx.attestation_ctx();
    is_attestation_live_with(att_hash, att, &actx, None, &|h, a| {
        identity_statement_verified(h, a, ctx)
    })
}

// ===========================================================================
// §3.6 identity_is_authorized_revoker
// ===========================================================================

/// ⛔ **A quorum's revocation of an identity cert counts only where the
/// READER'S OWN ANCHOR for the target is that quorum** (companion DRAFT 16
/// item 56): `trusts_quorum` at the identity's agents, and at a contact the
/// entry the target names (items 55, 58–60). Self-revocation is unchanged and
/// handled at the primitive layer.
///
/// ⛔ **This accepted the quorum at the root of `target_cert`'s chain.** A
/// root is not an authority (item 55): Q′ certifies the victim's controller
/// key with a cert whose content hash sorts below Q's, the walk ends every
/// agent cert of that key at Q′, and Q′'s revocation of each one counted at
/// every reader. The chain walk is withdrawn.
pub fn identity_is_authorized_revoker(
    revoker: &Hash,
    target_cert_hash: &Hash,
    target_cert: &AttestationData,
    ctx: &IdentityCtx,
) -> bool {
    let named = crate::lifecycle::named_handle(target_cert_hash, target_cert, ctx);
    crate::lifecycle::removal_answers_to_anchor(&named, revoker, ctx).is_ok()
}

// ===========================================================================
// §3.6 identity_verify_cert — orchestration
// ===========================================================================

#[derive(Debug, thiserror::Error)]
pub enum VerifyCertError {
    #[error("not_identity_attestation")]
    NotIdentity,
    #[error("invalid_function")]
    InvalidFunction,
    #[error("invalid_signature")]
    InvalidSignature,
    #[error("not_live")]
    NotLive,
    #[error("authority_revoked")]
    AuthorityRevoked,
    #[error("k_of_n_failed")]
    KofNFailed,
    #[error("wrong_signer")]
    WrongSigner,
    #[error("missing_dual_sig: {0}")]
    MissingDualSig(String),
    #[error("chain_to_quorum_not_found")]
    ChainToQuorumNotFound,
    #[error("chain_link_invalid: {0}")]
    ChainLinkInvalid(String),
    #[error("topology_dispatch_failed: {0}")]
    TopologyDispatchFailed(String),
}

/// Diagnose why `identity_topology_for` returned `None` for a kind we
/// expected to dispatch. Per the cross-impl spec R-7'
/// (TV-CONFIGURE-TOPOLOGY-DISPATCH-DIAGNOSTICS): when topology dispatch
/// fails, the error subcode MUST be specific enough to identify which
/// step failed (quorum lookup, signer-set load, signer-resolution, etc).
/// Generic `topology_dispatch_failed` for a configure that has all the
/// prerequisites bound suggests an internal bug; specific subcodes help
/// cross-impl debugging.
fn diagnose_topology_failure(att: &AttestationData, ctx: &IdentityCtx) -> String {
    let kind = match att.kind() {
        Some(k) => k,
        None => return "missing_kind".into(),
    };
    let function = read_function(att);
    let function_enum = function.and_then(Function::parse_optional);
    let qctx = ctx.quorum_ctx();
    match (kind, function_enum) {
        (KIND_IDENTITY_CERT, Some(Function::Controller)) => {
            if !identity_is_quorum_link(att, ctx) {
                "controller_no_quorum_link_but_topology_for_returned_none_unexpected".into()
            } else {
                match current_signer_set(&att.attesting, &qctx) {
                    Ok(_) => {
                        "current_signer_set_ok_but_topology_for_returned_none_unexpected".into()
                    }
                    Err(e) => format!("current_signer_set_failed: {}", e),
                }
            }
        }
        (KIND_IDENTITY_ROTATION_RECOVERY, _) | (KIND_IDENTITY_RETIREMENT, _) => {
            match current_signer_set(&att.attesting, &qctx) {
                Ok(_) => "current_signer_set_ok_but_topology_for_returned_none_unexpected".into(),
                Err(e) => format!("current_signer_set_failed: {}", e),
            }
        }
        (k, f) => format!("unhandled_kind_function: kind={} function={:?}", k, f),
    }
}

/// Orchestration entry point per §3.6. Composes primitive helpers +
/// identity rules.
pub fn identity_verify_cert(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    verify_cert_kept(att_hash, att, ctx, &mut Verdicts::default())
}

/// The verdicts one top-level [`identity_verify_cert`] has completed, and the
/// certs it is still inside.
///
/// ⛔ **Step 5 is `identity_verify_cert(link)` for every link, and read
/// literally that is exponential**: each link walks and verifies its own chain
/// again (go measured 2^N, 35 s at 18 links; go `ROUTING-2026-11-07-d` §3). One
/// verification sees one state, so a link's verdict cannot change inside it:
/// each COMPLETED verdict is kept for the length of the call and every later
/// visit reads it — one full verification per cert, as go's fix. A cert met
/// again while its own verification is still running is a cycle in authority
/// and fails closed. Until cut B our links ran a variant that skipped step 3
/// instead, which was linear and wrong (`s36_a_link_its_quorum_revoked_…`).
#[derive(Default)]
struct Verdicts {
    done: HashMap<Hash, Result<(), String>>,
    running: std::collections::HashSet<Hash>,
}

fn verify_cert_kept(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
    verdicts: &mut Verdicts,
) -> Result<(), VerifyCertError> {
    if let Some(done) = verdicts.done.get(att_hash) {
        return done.clone().map_err(VerifyCertError::ChainLinkInvalid);
    }
    if !verdicts.running.insert(*att_hash) {
        return Err(VerifyCertError::ChainLinkInvalid(format!(
            "{att_hash}: a cycle in authority — the cert is its own ancestor"
        )));
    }
    let verdict = verify_cert_once(att_hash, att, ctx, verdicts);
    verdicts.running.remove(att_hash);
    verdicts.done.insert(
        *att_hash,
        verdict.as_ref().map(|_| ()).map_err(|e| e.to_string()),
    );
    verdict
}

fn verify_cert_once(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
    verdicts: &mut Verdicts,
) -> Result<(), VerifyCertError> {
    // Identity-specific structural validation.
    let kind = att.kind().ok_or(VerifyCertError::NotIdentity)?;
    let lifecycle = identity_lifecycle_kinds();
    let revocation = kind == entity_attestation::KIND_REVOCATION;
    if kind != KIND_IDENTITY_CERT && !lifecycle.contains(&kind) && !revocation {
        return Err(VerifyCertError::NotIdentity);
    }
    if kind == KIND_IDENTITY_CERT {
        if let Some(f) = read_function(att) {
            // Standard function names accepted; app-defined accepted as
            // "any string." Reject only if function field is empty/missing.
            if f.is_empty() {
                return Err(VerifyCertError::InvalidFunction);
            }
            // Standard functions OR an app-defined string — both pass.
            let _ = valid_functions();
        } else {
            return Err(VerifyCertError::InvalidFunction);
        }
    }

    let actx = ctx.attestation_ctx();

    // Liveness, under IDENTITY's `admissible` (companion item 18 step 2).
    if !identity_is_live(att_hash, att, ctx) {
        return Err(VerifyCertError::NotLive);
    }

    // ⛔ **Authority revocation (step 3): a revocation counts only if it is
    // VERIFIED as its `attesting` party's statement AND that party is an
    // authorized revoker** (companion DRAFT 8 item 18). This counted a live
    // revocation whose signature nobody checked, from a revoker named by a
    // field — so anyone who could bind an entity naming the root quorum as
    // `attesting` revoked any cert under it.
    let revs = find_revocations_for(att_hash, &actx);
    for (r_hash, r) in &revs {
        // Entitlement FIRST (companion DRAFT 11 item 29; py `-11-02-a` §3b):
        // a revoker that is not entitled is not a candidate, and no verifier
        // runs for it — it can only exclude, so the order cannot admit.
        if identity_is_authorized_revoker(&r.attesting, att_hash, att, ctx)
            && identity_statement_verified(r_hash, r, ctx)
            && identity_is_live(r_hash, r, ctx)
        {
            return Err(VerifyCertError::AuthorityRevoked);
        }
    }

    // Topology dispatch + validation.
    //
    // Per spec ambiguity ATT-2 (logged in docs/SPEC-AMBIGUITIES.md): §3.6's
    // pseudocode runs `verify_attestation_signature` (single-sig from
    // `att.attesting`) before topology dispatch, but for top-level
    // controller certs `att.attesting` is the quorum_id — which has no
    // keypair, so the single-sig check necessarily fails. We reorder to
    // dispatch on topology first; signature validation runs in the
    // topology-appropriate variant.
    // ⛔ **A revocation is verified as its `attesting` party's statement**
    // — K-of-N through QUORUM's registered verifier when that party is a
    // quorum (item 26), as step 3 verifies one. This refused a revocation as
    // `not_identity_attestation`, so phase 1 on a local revoke (companion
    // DRAFT 15 item 52) would have refused every one (go `-11-04-c` §4 found
    // the same at go, by another road).
    if revocation {
        if !verify_attestation_signature(att_hash, att, &actx) {
            return Err(VerifyCertError::InvalidSignature);
        }
    } else {
        let topology = match identity_topology_for(att, ctx) {
            Some(t) => t,
            None => {
                return Err(VerifyCertError::TopologyDispatchFailed(
                    diagnose_topology_failure(att, ctx),
                ));
            }
        };
        match topology {
            Topology::KofN { signers, threshold } => {
                let qctx = ctx.quorum_ctx();
                if !verify_k_of_n_signatures(att_hash, &signers, threshold, &qctx) {
                    return Err(VerifyCertError::KofNFailed);
                }
            }
            Topology::Single { expected_signer } => {
                if att.attesting != expected_signer {
                    return Err(VerifyCertError::WrongSigner);
                }
                if !verify_attestation_signature(att_hash, att, &actx) {
                    return Err(VerifyCertError::InvalidSignature);
                }
            }
            Topology::Dual { signers } => {
                for signer in &signers {
                    if !verify_specific_signer(att_hash, att, signer, &actx) {
                        return Err(VerifyCertError::MissingDualSig(format!("{:?}", signer)));
                    }
                }
            }
        }
    }

    // Chain walk back to quorum (for non-top-level certs) — ⛔ never through
    // a link this reader has seen recovered or retired (companion DRAFT 16
    // item 57). Excluded from the walk, not from `admissible`: admissible also
    // decides supersession, and a retired successor must not revive what it
    // superseded.
    if !identity_is_quorum_link(att, ctx) {
        let resolver_registry = ctx.resolver_registry;
        let signer_set_cache = ctx.signer_set_cache;
        let chain = entity_attestation::walk_attesting_chain_excluding(
            att_hash,
            att,
            |a, c| {
                is_quorum_id(
                    &a.attesting,
                    &QuorumCtx {
                        attestation_index: c.index,
                        content_store: c.content_store,
                        location_index: c.location_index,
                        included: c.included,
                        resolver_registry,
                        signer_set_cache,
                    },
                )
            },
            entity_attestation::DEFAULT_MAX_DEPTH,
            &actx,
            &|h, a| identity_statement_verified(h, a, ctx),
            &|h, _| crate::lifecycle::target_ended(h, ctx),
        );
        let chain = chain.ok_or(VerifyCertError::ChainToQuorumNotFound)?;
        // §3.6 step 5: `identity_verify_cert(link)` for every link after
        // `att` — the whole procedure, step 3 included, each verdict once.
        for (link_hash, link) in chain.iter().skip(1) {
            if let Err(e) = verify_cert_kept(link_hash, link, ctx, verdicts) {
                return Err(VerifyCertError::ChainLinkInvalid(format!("{}", e)));
            }
        }
    }

    Ok(())
}

// ===========================================================================
// §3.6 walk_cert_chain_to_current_controller
// ===========================================================================

/// Per §3.6 (spec v3.3 / SI-5 helper fix + SI-13 lifecycle-kind awareness)
/// — given an identity reference (typically a quorum_id), returns the
/// live cert that confers the controller function on its attested peer,
/// with deterministic tie-break across multi-controller deployments.
///
/// Predicate uses `identity_confers_function` so handoff/recovery
/// lifecycle attestations rooted at the quorum count too: a chain
/// `cert_v1 → handoff → handoff` validly resolves to the most-recent
/// handoff's `attested` peer.
pub fn walk_cert_chain_to_current_controller(
    quorum_id: &Hash,
    ctx: &IdentityCtx,
) -> Option<(Hash, AttestationData)> {
    let actx = ctx.attestation_ctx();
    let candidates = entity_attestation::find_attestations_by(
        quorum_id,
        |a| identity_confers_function_no_ctx(a, "controller"),
        &actx,
    );
    // Refine with full ctx-aware confers-function check (handles lifecycle
    // kinds whose function is inherited from target_cert).
    let confers: Vec<_> = candidates
        .into_iter()
        .filter(|(_, a)| identity_confers_function(a, "controller", ctx))
        .collect();
    // ⛔ **A candidate counts only if it VERIFIES as the identity's
    // statement, and only then is liveness asked** (go A-G-02a-2; companion
    // DRAFT 3 item 15). Liveness never verifies a statement's own signature
    // (ATTESTATION §4.3), so filtering on it alone let ONE unsigned
    // `{attesting: I, attested: X, function: controller}` make X member I's
    // controller in every identity-resolved group I belongs to. The verify
    // runs inside the reader's resolution bound (`entity_quorum::bound`),
    // which is thread-local, so it cannot restart it.
    // ⛔ **A recovered or retired controller is not current** (companion
    // DRAFT 16 item 57): a recovery carries `target_cert`, not `supersedes`,
    // so both were live here and the lowest hash answered the compromised
    // key about half the time. A recovery counts only where item 55 binds it.
    let live: Vec<_> = confers
        .into_iter()
        .filter(|(h, a)| identity_controller_counts(h, a, ctx))
        .filter(|(h, a)| crate::lifecycle::controller_candidate_stands(h, a, quorum_id, ctx))
        .collect();
    if live.is_empty() {
        return None;
    }
    if live.len() == 1 {
        return live.into_iter().next();
    }
    live.into_iter().min_by_key(|(h, _)| *h)
}

/// Cheap pre-filter for `find_attestations_by` predicate: checks
/// kind/function fields directly without a ctx-bound recursion. Used to
/// keep the index lookup fast; the expensive ctx-aware check happens on
/// the smaller filtered set.
fn identity_confers_function_no_ctx(att: &AttestationData, function_name: &str) -> bool {
    let kind = match att.kind() {
        Some(k) => k,
        None => return false,
    };
    match kind {
        KIND_IDENTITY_CERT => read_function(att) == Some(function_name),
        // For lifecycle kinds we can't resolve the target without ctx;
        // accept and let the post-filter validate.
        KIND_IDENTITY_ROTATION_HANDOFF | KIND_IDENTITY_ROTATION_RECOVERY => true,
        _ => false,
    }
}

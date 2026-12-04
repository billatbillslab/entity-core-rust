//! Identity-specific validators per EXTENSION-IDENTITY v3.2 §3.6.
//!
//! `identity_topology_for`, `identity_is_quorum_link`,
//! `identity_is_authorized_revoker`, `identity_verify_cert`. The
//! mechanics (signature verify, supersedes walks, K-of-N) live in the
//! substrate primitives; this module orchestrates them with identity
//! rules.

use std::collections::HashMap;
use std::sync::Arc;

use entity_attestation::StoreReads;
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
use entity_store::LocationIndex;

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
///
/// ⛔ **Bodies and bindings are read through `reads`**, which the async
/// caller fills (`IdentityHandler::judged`, over `entity_store::read_ahead`):
/// no verdict here reads the store itself (PLAN-2026-11-18-a step 5 (d1)).
/// `location_index` is kept for listings.
pub struct IdentityCtx<'a> {
    pub attestation_index: &'a AttestationIndex,
    pub reads: &'a dyn StoreReads,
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
            reads: self.reads,
            location_index: self.location_index,
            included: self.included,
        }
    }

    pub fn quorum_ctx(&self) -> QuorumCtx<'a> {
        QuorumCtx {
            attestation_index: self.attestation_index,
            reads: self.reads,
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
    /// Step 4a: §9.2's refusal (repair set §7.7, *Step 4a*; §7.1's set).
    #[error("confined: {0}")]
    Confined(String),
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
///
/// ⛔ **One verdict per statement per top-level verification, and a statement
/// re-entered while its own verification runs does not verify there** (repair
/// set §7.7 rules 3–4). Steps 1–4 still reach this function through
/// `identity_is_ended` ([`crate::lifecycle`]'s `target_ended`/`ended_under`),
/// so the scope is thread-local, held by the outermost call — a nested call
/// cannot restart it by being made fresh, which is how go's loop restarted at
/// depth 0 and died of a stack overflow (go `-11-09-c` §3). Every hop is
/// synchronous, as `entity_quorum::bound`'s is.
pub fn identity_verify_cert(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    in_verification_scope(|| verify_cert_scoped(att_hash, att, ctx))
}

/// Runs `f` inside one top-level verification's scope (§7.7 rules 3–4): the
/// outermost call holds it, and nothing is kept past it.
pub(crate) fn in_verification_scope<R>(f: impl FnOnce() -> R) -> R {
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            VERDICTS.with(|v| {
                let mut v = v.borrow_mut();
                v.depth -= 1;
                if v.depth == 0 {
                    // Nothing is kept past the top-level verification.
                    *v = Verdicts::default();
                }
            });
        }
    }
    VERDICTS.with(|v| v.borrow_mut().depth += 1);
    let _scope = Scope;
    f()
}

fn verify_cert_scoped(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    if let Some(done) = VERDICTS.with(|v| v.borrow().done.get(att_hash).cloned()) {
        return done.map_err(VerifyCertError::ChainLinkInvalid);
    }
    if !VERDICTS.with(|v| v.borrow_mut().running.insert(*att_hash)) {
        return Err(VerifyCertError::ChainLinkInvalid(format!(
            "{att_hash}: re-entered while its own verification is in progress (§7.7 rule 4)"
        )));
    }
    let verdict = verify_cert_once(att_hash, att, ctx);
    VERDICTS.with(|v| {
        let mut v = v.borrow_mut();
        v.running.remove(att_hash);
        v.done.insert(
            *att_hash,
            verdict.as_ref().map(|_| ()).map_err(|e| e.to_string()),
        );
    });
    verdict
}

/// The verdicts one top-level [`identity_verify_cert`] has completed, and the
/// statements it is still inside (repair set §7.7 rules 3–4).
#[derive(Default)]
struct Verdicts {
    depth: usize,
    done: HashMap<Hash, Result<(), String>>,
    running: std::collections::HashSet<Hash>,
}

thread_local! {
    static VERDICTS: std::cell::RefCell<Verdicts> = std::cell::RefCell::new(Verdicts::default());
}

/// §3.6 `identity_verify_link` (repair set §7.7): [`identity_verify_cert`]
/// applied to a chain link **without step 5** — defined by what it omits, so a
/// step added to the verdict reaches every link with no second edit. Steps
/// 1–4 and 4a: structure, liveness, authority revocation, the topology's
/// signature, and §9.2's refusal.
///
/// ⛔ **This listed "steps 1–4 and nothing else", and §9.2 sat outside the
/// verdict** (in `judge_bound`), so a confined public statement refused on its
/// own still authorized the cert below it — one statement, two verdicts
/// (cut E E-1, py `A-PY-09a-2`; `r77_step_4a_…`).
///
/// ⛔ **Step 5 walks once, and no link is walked again.** Our links ran the
/// whole of `identity_verify_cert`, so each re-walked its own chain: where two
/// certs authorize each other's `attesting`, B's own walk went back through A
/// while A was running and the cycle rule refused a well-founded A
/// (`s36_two_certs_authorizing_each_others_attesting_both_verify`). Before
/// cut B they ran a variant that skipped step 3, which was linear and wrong
/// (`s36_a_link_its_quorum_revoked_…`).
pub fn identity_verify_link(
    link_hash: &Hash,
    link: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    verify_all_but_the_walk(link_hash, link, ctx)
}

fn verify_cert_once(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    verify_all_but_the_walk(att_hash, att, ctx)?;
    verify_step_5(att_hash, att, ctx)
}

/// Every step of the verdict but step 5's walk. A step added to the verdict is
/// added HERE, so the top-level statement and every link get it.
fn verify_all_but_the_walk(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    verify_steps_1_to_4(att_hash, att, ctx)?;
    verify_step_4a(att_hash, att, ctx)
}

/// ⛔ **Step 4a — §9.2 is part of the verdict `[MUST]`** (repair set §7.7,
/// ruled after cut D): a statement under `system/identity/public/` whose
/// entitled signers include a key in §7.1's set does not verify. A revocation
/// is exempt (§8.1 row 2). At a contact the set is empty and this refuses
/// nothing.
fn verify_step_4a(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    if att.kind() == Some(entity_attestation::KIND_REVOCATION) {
        return Ok(());
    }
    crate::confinement::confinement_applies(att_hash, att, ctx).map_err(|r| match r {
        crate::lifecycle::LifecycleRefusal::NotVerified(m)
        | crate::lifecycle::LifecycleRefusal::TargetNotFound(m) => VerifyCertError::Confined(m),
    })
}

fn verify_steps_1_to_4(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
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

    Ok(())
}

fn verify_step_5(
    att_hash: &Hash,
    att: &AttestationData,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    if identity_is_quorum_link(att, ctx) {
        return Ok(());
    }
    let resolver_registry = ctx.resolver_registry;
    let signer_set_cache = ctx.signer_set_cache;
    walk_to_quorum_link(
        att_hash,
        att,
        &|a, c| {
            is_quorum_id(
                &a.attesting,
                &QuorumCtx {
                    attestation_index: c.index,
                    reads: c.reads,
                    location_index: c.location_index,
                    included: c.included,
                    resolver_registry,
                    signer_set_cache,
                },
            )
        },
        ctx,
    )
    .map(|_| ())
    .ok_or(VerifyCertError::ChainToQuorumNotFound)
}

/// §3.6 step 5's walk, ending where `terminate` says (ROLE §4.7 narrows it to
/// the recognizing quorums, repair set §7.15 rule 3).
///
/// ⛔ **Existential over VERIFIED links** (repair set §7.15 rule 1):
/// `identity_find_authorizing` keeps a candidate only where
/// [`identity_verify_link`] passes for it and it is not ended, so every link
/// the walk returns has passed steps 1–4a and nothing is checked after it.
/// This walked links that were admissible, live and not ended, then checked
/// the ONE chain it returned: a first chain whose link failed step 3 or 4a
/// refused a cert another road verified, so hash order decided the verdict
/// (`r83_order_*`). Excluded from the walk, not from `admissible`: admissible
/// also decides supersession, and a refused successor must not revive what
/// it superseded (companion DRAFT 16 item 57).
fn walk_to_quorum_link(
    att_hash: &Hash,
    att: &AttestationData,
    terminate: &dyn Fn(&AttestationData, &entity_attestation::AttestationCtx) -> bool,
    ctx: &IdentityCtx,
) -> Option<Vec<(Hash, AttestationData)>> {
    entity_attestation::walk_attesting_chain_excluding(
        att_hash,
        att,
        terminate,
        entity_attestation::DEFAULT_MAX_DEPTH,
        &ctx.attestation_ctx(),
        &|h, a| identity_statement_verified(h, a, ctx),
        &|h, a| crate::lifecycle::target_ended(h, ctx) || identity_verify_link(h, a, ctx).is_err(),
    )
}

/// ⛔ **ROLE §4.7 recognition IS `identity_verify_cert`** (repair set §7.14
/// item 5, §7.15 rule 3): `agent` verifies by **a** chain whose quorum link
/// `recognizes` accepts — the reader's own `trusts_quorum`, or the quorum of
/// a contacts entry it holds for the identity. The recognizing quorums are the
/// walk's terminate predicate: asking which chain the walk returned and then
/// where it ended lets a key certified under several quorums end at whichever
/// was tried first (go `-10-g` §4).
pub fn identity_verify_cert_recognized_by(
    att_hash: &Hash,
    att: &AttestationData,
    recognizes: &dyn Fn(&AttestationData) -> bool,
    ctx: &IdentityCtx,
) -> Result<(), VerifyCertError> {
    in_verification_scope(|| {
        verify_all_but_the_walk(att_hash, att, ctx)?;
        let qctx = ctx.quorum_ctx();
        let terminate = |a: &AttestationData, _: &entity_attestation::AttestationCtx| {
            is_quorum_id(&a.attesting, &qctx) && recognizes(a)
        };
        walk_to_quorum_link(att_hash, att, &terminate, ctx)
            .map(|_| ())
            .ok_or(VerifyCertError::ChainToQuorumNotFound)
    })
}

// ===========================================================================
// §3.6 walk_cert_chain_to_current_controller
// ===========================================================================

/// Per §3.6 — given an identity reference (a quorum_id), the statement that
/// makes its current controller one, with the deterministic tie-break across
/// multi-controller deployments: **the lowest `content_hash` among the
/// holders** (repair set §7.12 rule 2).
///
/// ⛔ **The holders are the heads of Q's rotation roads** (§7.12, cut G;
/// [`crate::holders`]). This looked up `attesting == Q`, which never matches a
/// handoff (its `attesting` is the old key), so after a graceful roll every
/// `identity-resolved` group kept resolving the member to the old key while
/// its contacts had moved to the new one. ⛔ **A candidate counts only if it
/// VERIFIES, and only then is liveness asked** (go A-G-02a-2; companion DRAFT
/// 3 item 15), inside the reader's resolution bound; ⛔ **a recovered or
/// retired statement is not current** (companion DRAFT 16 item 57).
pub fn walk_cert_chain_to_current_controller(
    quorum_id: &Hash,
    ctx: &IdentityCtx,
) -> Option<(Hash, AttestationData)> {
    crate::holders::controller_holders(quorum_id, ctx)
        .heads
        .into_iter()
        .map(|h| h.head)
        .min_by_key(|(h, _)| *h)
}

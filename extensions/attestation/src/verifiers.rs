//! ⛔ **`register_attesting_verifier`** — §4.0's hook for a party that is not
//! a `system/peer` (signature companion DRAFT 10 item 26).
//!
//! `verify_attestation_signature` verifies a statement as its `attesting`
//! party's **by that party's kind**: a party `resolve_peer` resolves is
//! verified single-sig; any other goes to the ONE verifier registered for it.
//! A party no verifier claims, or two claim, is not verified — the reader does
//! not pick. QUORUM registers at install, as IDENTITY registers its resolver
//! into QUORUM (§5.2's shape), so ATTESTATION gains no dependency on QUORUM.
//!
//! Why the default and not each reader's `admissible`: a revocation that does
//! not verify does not count, so a reader that cannot verify a quorum's
//! revocation answers *live* for what the quorum revoked. Left to each reader,
//! the quorum-aware check was missed at two implementations in two shapes —
//! ours was ROLE's recognition left on the single-sig default (S-34).
//!
//! The registry lives on the [`AttestationIndex`](crate::AttestationIndex),
//! ATTESTATION's one piece of per-peer state, so every `AttestationCtx`
//! reaches it with no field of its own and none can be built without it.

use std::sync::{Arc, RwLock};

use entity_hash::Hash;

use crate::data::AttestationData;
use crate::helpers::AttestationCtx;

/// `claims(attesting_hash, ctx) → bool` — deterministic, side-effect-free.
pub type AttestingClaimsFn = Arc<dyn Fn(&Hash, &AttestationCtx) -> bool + Send + Sync>;

/// `verify(att, ctx, as_of?) → bool` — deterministic, side-effect-free. The
/// first argument is the statement's content hash.
pub type AttestingVerifyFn =
    Arc<dyn Fn(&Hash, &AttestationData, &AttestationCtx, Option<u64>) -> bool + Send + Sync>;

/// `register_attesting_verifier`'s refusal (item 26).
#[derive(Debug, Clone, thiserror::Error, PartialEq)]
pub enum RegisterVerifierError {
    #[error("verifier_already_registered: '{0}'")]
    AlreadyRegistered(String),
}

#[derive(Clone)]
struct Registered {
    name: String,
    claims: AttestingClaimsFn,
    verify: AttestingVerifyFn,
}

/// The per-peer set of registered attesting verifiers.
#[derive(Default)]
pub struct AttestingVerifierRegistry {
    inner: RwLock<Vec<Registered>>,
}

impl AttestingVerifierRegistry {
    /// Register `verify` under `name`. A name registered twice is
    /// `verifier_already_registered`, whatever the closures are.
    pub fn register(
        &self,
        name: &str,
        claims: AttestingClaimsFn,
        verify: AttestingVerifyFn,
    ) -> Result<(), RegisterVerifierError> {
        let mut inner = self.inner.write().expect("verifier registry poisoned");
        if inner.iter().any(|r| r.name == name) {
            return Err(RegisterVerifierError::AlreadyRegistered(name.to_string()));
        }
        inner.push(Registered {
            name: name.to_string(),
            claims,
            verify,
        });
        Ok(())
    }

    /// Whether a verifier is registered under `name`.
    pub fn is_registered(&self, name: &str) -> bool {
        self.inner
            .read()
            .expect("verifier registry poisoned")
            .iter()
            .any(|r| r.name == name)
    }

    /// Verify `att` as its `attesting` party's statement through the ONE
    /// verifier that claims the party. None or two claimants → not verified.
    ///
    /// The registered set is cloned out before any closure runs: a verifier
    /// re-enters this registry (a quorum member's controller cert is itself a
    /// quorum's statement), and holding the read guard across that would make
    /// a concurrent `register` a deadlock.
    pub fn verify(
        &self,
        att_hash: &Hash,
        att: &AttestationData,
        ctx: &AttestationCtx,
        as_of: Option<u64>,
    ) -> bool {
        let registered: Vec<Registered> = self
            .inner
            .read()
            .expect("verifier registry poisoned")
            .clone();
        let mut claimant = None;
        for r in &registered {
            if (r.claims)(&att.attesting, ctx) {
                if claimant.is_some() {
                    return false;
                }
                claimant = Some(r);
            }
        }
        claimant.is_some_and(|r| (r.verify)(att_hash, att, ctx, as_of))
    }
}

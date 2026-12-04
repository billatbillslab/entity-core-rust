//! ⛔ **S-10 — a signed statement counts only when its signature does
//! `[MUST]`**, and the bind choke point that makes it true
//! (post-`0.8.3.25`, §3.5 *Signature storage* + new §7.8).
//!
//! > *"A signature is bound at its invariant pointer only after it verifies. A
//! > slot holding a signature that does not verify is reclaimed by one that
//! > does; a verified binding is never displaced."*
//!
//! **The defect.** §3.5 said where an `included` signature is stored and
//! **not** that it is verified first. An implementation that binds
//! first-writer-wins lets any peer that learns a target hash plant a junk
//! signature in a signer's slot and **suppress the genuine one** — and once
//! statements count only when signed, suppressing a signed *revocation*
//! revives what it revoked. Measured red at this seat by `entity-core-go`'s
//! `security.signature_junk_does_not_suppress_genuine`: *"junk bound, genuine
//! bound, then junk displaced the verified one (`200`)"*.
//!
//! ⭐ **The whole point is that this is ONE function.** go's lesson from
//! building it (`-06-g` §2.2): *"Put S-10 where every bind passes, not only at
//! ingest. go's verify-before-bind at its single tree-bind choke point
//! immediately refused four of go's own flows."* Our tree has six bind sites
//! across `core/peer`, `extensions/capability` and `extensions/role`; a rule
//! applied at the wire-ingest site alone is a rule with five holes, and each
//! hole looks like a working feature. **`signature_bind_sites.rs` is the gate**
//! — it greps for a `set()` at an `invariant_signature_path` that does not go
//! through here.
//!
//! ⚠ **Expect a gate to go red on flows that "passed".** go's did, at four
//! sites, each filing a signature under the **wrong signer's** invariant
//! pointer. That is the check starting to work, not the migration breaking
//! something.

use entity_entity::Entity;
use entity_hash::{invariant_signature_path, Hash};
use entity_store::{ContentStore, LocationIndex};
use entity_types::{PeerData, SignatureData};

/// What happened at the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindOutcome {
    /// The signature verified and the slot was empty — bound.
    Bound,
    /// The signature verified and an identical binding was already there.
    AlreadyBound,
    /// The signature verified and **reclaimed** a slot holding one that does
    /// not verify. *"A slot holding a signature that does not verify is
    /// reclaimed by one that does."*
    Reclaimed,
    /// The signature verified, and the slot already holds one that **also**
    /// verifies — kept. *"A verified binding is never displaced."*
    KeptVerifiedBinding,
    /// The signature does not verify against its signer's key, so it is not a
    /// statement and nothing is bound.
    RefusedUnverified,
    /// The signer's `system/peer` entity is not resolvable, so the signature
    /// cannot be verified **or** addressed (the slot's path is keyed on the
    /// signer's peer-id). §6.5's algorithm: *"cannot bind; skip"*.
    RefusedUnresolvableSigner,
    /// The signature entity does not decode as a `system/signature`.
    RefusedMalformed,
}

impl BindOutcome {
    /// Did a new binding land as a result of this call?
    pub fn bound_something(self) -> bool {
        matches!(self, BindOutcome::Bound | BindOutcome::Reclaimed)
    }

    /// Did the signature count as its signer's statement (§7.8 (a))?
    pub fn counts(self) -> bool {
        !matches!(
            self,
            BindOutcome::RefusedUnverified
                | BindOutcome::RefusedUnresolvableSigner
                | BindOutcome::RefusedMalformed
        )
    }
}

/// S-10's §3.5 rule — **the only way a signature reaches its invariant
/// pointer.**
///
/// `resolve` supplies entities by hash (store-first, then whatever the caller
/// has in hand — an envelope's `included` on the wire path). It is a closure
/// rather than a second store because a signature's signer identity routinely
/// arrives in the same envelope as the signature.
///
/// ⚠ **Verification is over `sig.target.to_bytes()`** — the content hash's
/// wire bytes, `varint(format) || digest`, which is what every signer in this
/// tree signs and what §7.3 pins (*"the content hash of an ECF entity"*). Not
/// the digest alone: the format code is inside the signed bytes, which is what
/// keeps a SHA-256 and a SHA-384 hash of the same entity from sharing a
/// signature.
pub fn bind_verified_signature<R>(
    signature: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    resolve: R,
) -> BindOutcome
where
    R: Fn(&Hash) -> Option<Entity>,
{
    let Ok(sig) = SignatureData::from_entity(signature) else {
        return BindOutcome::RefusedMalformed;
    };
    let Some(signer_entity) = resolve(&sig.signer) else {
        return BindOutcome::RefusedUnresolvableSigner;
    };
    let Ok(signer) = PeerData::from_entity(&signer_entity) else {
        return BindOutcome::RefusedUnresolvableSigner;
    };
    let Some(signer_pid) = signer.canonical_peer_id() else {
        return BindOutcome::RefusedUnresolvableSigner;
    };

    // (a) *"only after it verifies"*.
    if !signature_verifies(&signer, &sig) {
        return BindOutcome::RefusedUnverified;
    }

    let path = invariant_signature_path(&signer_pid, &sig.target);
    let incoming = signature.content_hash;

    match location_index.get(&path) {
        Some(existing) if existing == incoming => BindOutcome::AlreadyBound,
        Some(existing) => {
            // ⛔ **The displacement rule, and the ordering here is the fix.**
            // A slot is reclaimed *only* when what sits in it does not verify.
            // Reading this the other way round — "the newest wins" — is the
            // first-writer-wins defect with the arrow reversed, and it is
            // exactly what `signature_junk_does_not_suppress_genuine`
            // measured: junk bound, genuine bound, **then junk displaced the
            // verified one**.
            let existing_verifies = resolve(&existing)
                .or_else(|| content_store.get(&existing))
                .and_then(|e| SignatureData::from_entity(&e).ok().map(|d| (e, d)))
                .is_some_and(|(_, existing_sig)| {
                    // The occupant must also be *this signer's*, over *this
                    // target* — a slot holding something else entirely has
                    // nothing to defend and is reclaimed.
                    existing_sig.signer == sig.signer
                        && existing_sig.target == sig.target
                        && signature_verifies(&signer, &existing_sig)
                });
            if existing_verifies {
                BindOutcome::KeptVerifiedBinding
            } else {
                persist_and_bind(signature, content_store, location_index, &path);
                BindOutcome::Reclaimed
            }
        }
        None => {
            persist_and_bind(signature, content_store, location_index, &path);
            BindOutcome::Bound
        }
    }
}

fn persist_and_bind(
    signature: &Entity,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    path: &str,
) {
    if !content_store.has(&signature.content_hash) {
        // A failed put leaves the slot alone: a bound pointer to an entity the
        // store does not hold is worse than an unbound one, because every
        // reader of the slot then fails to resolve and (per §5.1's posture)
        // fails closed on something that was never a problem.
        if content_store.put(signature.clone()).is_err() {
            return;
        }
    }
    location_index.set(path, signature.content_hash);
}

/// ⛔ **§5.2's `signature_verifies(target, signer_id, signer, included)` — the
/// ONE predicate every verification by a named signer uses `[MUST]`** (F159,
/// `0.8.3.29`).
///
/// > *"True when ANY signature in `included` with this target AND this signer
/// > verifies; signatures by other signers, and ones by this signer that do
/// > not verify, are ignored. … Order-independent, and fail-closed: no
/// > verifying signature is false."*
///
/// ⭐ **It only ever removes refusals, which is why it folded without waiting
/// a round.** Anything a first-match lookup accepted had a verifying signature
/// by its signer and still does; the only answer that changes is the attack's
/// — a third party who can add to `included` (anyone on the path over `plain`,
/// the carrier of a carried request) planting a signature over the same target
/// so that an honest request, chain link or constituent is **denied**.
///
/// ⚠ **Two distinct decoys, and a test needs both.** One *by another signer*
/// defeats a by-target lookup (it fails the signer comparison); one *naming
/// the right signer that does not verify* defeats a by-signer lookup (it fails
/// the verification). A row driving only the first leaves half the defect
/// standing, which is the shape go's own tests had.
///
/// `entities` is an iterator so a call site can chain `included` with the one
/// candidate §3.5's invariant pointer resolves — both are verified here, so
/// neither is trusted for being present and the order no longer decides
/// anything.
pub fn any_signature_verifies<'a, I>(
    entities: I,
    target: &Hash,
    signer_id: &Hash,
    signer: &PeerData,
) -> bool
where
    I: IntoIterator<Item = &'a Entity>,
{
    entity_entity::signatures_by_signer(entities, target, signer_id)
        .into_iter()
        .filter_map(|e| SignatureData::from_entity(e).ok())
        .any(|sig| signature_verifies(signer, &sig))
}

/// Does `sig` verify against `signer`'s key?
///
/// ⚠ **The single-signature primitive, and NOT the rule a verifier applies.**
/// A site deciding whether a *named signer* signed something asks
/// [`any_signature_verifies`]; this one is for the signature already in hand
/// as the subject — a bind (§3.5), a statement this peer just authored.
/// Calling it on a lookup's first result is F159.
///
/// ⚠ **`sig.algorithm` is the KEY TYPE (`"ed25519"`), never the identity
/// entity's type (`"system/peer"`).** go wrote the latter at seven sites,
/// including the peer-issued fixture generator a harness may consume
/// (`-06-g` §2.4). This tree writes the key-type label at every site —
/// checked, not assumed — and the field is **not** read here: the key type
/// comes from the signer's own `system/peer` entity, so a signature claiming a
/// different algorithm cannot select a different verifier.
pub fn signature_verifies(signer: &PeerData, sig: &SignatureData) -> bool {
    let Ok(key_type) = entity_crypto::KeyType::from_label(&signer.key_type) else {
        return false;
    };
    entity_crypto::verify_for_key_type(
        key_type,
        &signer.public_key,
        &sig.target.to_bytes(),
        &sig.signature,
    )
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_crypto::Keypair;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};
    use std::collections::HashMap;

    fn genuine(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
        SignatureData {
            target,
            signer,
            algorithm: kp.key_type().label().to_string(),
            signature: kp.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap()
    }

    /// Junk: the right signer and target, bytes that verify against nothing.
    fn junk(signer: Hash, target: Hash) -> Entity {
        SignatureData {
            target,
            signer,
            algorithm: "ed25519".into(),
            signature: vec![0x5a; 64],
        }
        .to_entity()
        .unwrap()
    }

    struct Fixture {
        cs: MemoryContentStore,
        li: MemoryLocationIndex,
        resolvable: HashMap<Hash, Entity>,
        kp: Keypair,
        signer: Hash,
        pid: String,
    }

    fn fixture() -> Fixture {
        let kp = Keypair::from_seed([21u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let signer = id_entity.content_hash;
        let pid = kp.peer_id().to_string();
        let mut resolvable = HashMap::new();
        resolvable.insert(signer, id_entity);
        Fixture {
            cs: MemoryContentStore::new(),
            li: MemoryLocationIndex::new(),
            resolvable,
            kp,
            signer,
            pid,
        }
    }

    impl Fixture {
        fn bind(&self, sig: &Entity) -> BindOutcome {
            let mut extra = self.resolvable.clone();
            extra.insert(sig.content_hash, sig.clone());
            bind_verified_signature(sig, &self.cs, &self.li, |h| {
                extra.get(h).cloned().or_else(|| self.cs.get(h))
            })
        }
        fn slot(&self, target: &Hash) -> Option<Hash> {
            self.li.get(&invariant_signature_path(&self.pid, target))
        }
    }

    #[test]
    fn a_genuine_signature_binds() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let sig = genuine(&f.kp, f.signer, target);
        assert_eq!(f.bind(&sig), BindOutcome::Bound);
        assert_eq!(f.slot(&target), Some(sig.content_hash));
    }

    #[test]
    fn a_signature_that_does_not_verify_binds_nothing() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let sig = junk(f.signer, target);
        assert_eq!(f.bind(&sig), BindOutcome::RefusedUnverified);
        assert!(
            f.slot(&target).is_none(),
            "*bound at its invariant pointer only after it verifies* — and the slot is \
             not merely unbound, it is still AVAILABLE to the genuine signature"
        );
        assert!(
            !f.cs.has(&sig.content_hash),
            "nor is it persisted: an entity nothing may reference is storage an \
             attacker chose for us"
        );
    }

    /// ⭐ **The measured row** (`security.signature_junk_does_not_suppress_genuine`).
    /// Junk first, genuine second — the order in which an attacker who watched
    /// a target hash go by actually plays it.
    #[test]
    fn junk_delivered_first_does_not_suppress_the_genuine_signature() {
        let f = fixture();
        let target = Hash::compute("t", b"revocation");
        let bogus = junk(f.signer, target);
        let real = genuine(&f.kp, f.signer, target);

        f.bind(&bogus);
        assert_eq!(
            f.bind(&real),
            BindOutcome::Bound,
            "the junk never occupied the slot, so the genuine signature binds normally"
        );
        assert_eq!(f.slot(&target), Some(real.content_hash));
    }

    /// The same, for an implementation that binds junk *before* S-10 lands and
    /// then has to recover: a slot already holding a non-verifying signature is
    /// **reclaimed**.
    #[test]
    fn a_slot_holding_a_non_verifying_signature_is_reclaimed() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let bogus = junk(f.signer, target);
        // Plant it directly, as a pre-S-10 build would have.
        f.cs.put(bogus.clone()).unwrap();
        f.li.set(
            &invariant_signature_path(&f.pid, &target),
            bogus.content_hash,
        );

        let real = genuine(&f.kp, f.signer, target);
        assert_eq!(f.bind(&real), BindOutcome::Reclaimed);
        assert_eq!(f.slot(&target), Some(real.content_hash));
    }

    /// ⭐ **The control that makes the reclaim rule safe, and the direction
    /// that is easy to get backwards.** *"A verified binding is never
    /// displaced."* Without this, "reclaim a slot" degenerates into
    /// last-writer-wins — the original defect with the arrow reversed.
    #[test]
    fn a_verified_binding_is_never_displaced() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let real = genuine(&f.kp, f.signer, target);
        assert_eq!(f.bind(&real), BindOutcome::Bound);

        // A second, differently-encoded entity carrying the SAME verifying
        // signature bytes. It verifies, so the rule must keep the incumbent.
        let mut variant = SignatureData::from_entity(&real).unwrap();
        variant.algorithm = "ED25519".into(); // differs ⇒ different content hash
        let variant = variant.to_entity().unwrap();
        assert_ne!(variant.content_hash, real.content_hash);

        assert_eq!(f.bind(&variant), BindOutcome::KeptVerifiedBinding);
        assert_eq!(
            f.slot(&target),
            Some(real.content_hash),
            "the incumbent verified, so it stands"
        );

        // And junk arriving after a verified binding changes nothing.
        let bogus = junk(f.signer, target);
        assert_eq!(f.bind(&bogus), BindOutcome::RefusedUnverified);
        assert_eq!(f.slot(&target), Some(real.content_hash));
    }

    /// Re-binding the identical entity is a no-op, not a reclaim — so an
    /// idempotent re-ingest of the same envelope reports nothing new.
    #[test]
    fn rebinding_the_same_signature_is_a_no_op() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let real = genuine(&f.kp, f.signer, target);
        assert_eq!(f.bind(&real), BindOutcome::Bound);
        assert_eq!(f.bind(&real), BindOutcome::AlreadyBound);
    }

    /// ⛔ **A signature by ANOTHER key cannot reach this signer's slot.** The
    /// path is derived from the signer's own resolved identity, so a signature
    /// naming signer X and signed by Y fails verification against X's key —
    /// which is go's F-1 class (*"a signature was being filed under the wrong
    /// signer in four places"*) arriving from the attacker's side.
    #[test]
    fn a_signature_signed_by_another_key_cannot_occupy_this_signers_slot() {
        let f = fixture();
        let other = Keypair::from_seed([99u8; 32]);
        let target = Hash::compute("t", b"x");
        // Claims f's signer, signed by `other`.
        let forged = SignatureData {
            target,
            signer: f.signer,
            algorithm: "ed25519".into(),
            signature: other.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        assert_eq!(f.bind(&forged), BindOutcome::RefusedUnverified);
        assert!(f.slot(&target).is_none());
    }

    #[test]
    fn an_unresolvable_signer_binds_nothing() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let sig = genuine(&f.kp, Hash::compute("system/peer", b"nobody"), target);
        assert_eq!(f.bind(&sig), BindOutcome::RefusedUnresolvableSigner);
    }

    /// The `algorithm` field is **not** the verifier selector — the signer's
    /// own `system/peer` entity is. A signature claiming a different algorithm
    /// cannot steer verification.
    #[test]
    fn the_algorithm_field_does_not_select_the_verifier() {
        let f = fixture();
        let target = Hash::compute("t", b"x");
        let mut data = SignatureData::from_entity(&genuine(&f.kp, f.signer, target)).unwrap();
        data.algorithm = "system/peer".into(); // go's defect, as an input
        let sig = data.to_entity().unwrap();
        assert_eq!(
            f.bind(&sig),
            BindOutcome::Bound,
            "the signature verifies against the signer's declared key type, so a wrong \
             `algorithm` does not make a genuine signature fail — and, more to the point, \
             a wrong one cannot make a forged signature pass"
        );
    }
}

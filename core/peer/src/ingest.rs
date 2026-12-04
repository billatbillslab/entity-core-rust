//! Envelope.included signature ingestion at dispatcher level
//! (ENTITY-CORE-PROTOCOL-V7 v7.37 §6.5).
//!
//! At envelope unwrap, after `verify_request` and before handler
//! resolution, the dispatcher MUST:
//!
//! 1. Iterate `envelope.included` for `system/signature` entities.
//! 2. Persist each into the content store (idempotent on hash collision).
//! 3. Bind at the V7 invariant pointer path
//!    `/{signer_peer_id}/system/signature/{target_hash_hex}` where
//!    `signer_peer_id` is recovered from the `system/peer` entity at
//!    `signature.signer` (loaded from content store; may itself have
//!    arrived in `included`).
//! 4. On path conflict (existing binding with different content_hash),
//!    return `IngestError::SignaturePathConflict` (rejects the envelope
//!    with status 400, no handler dispatch).
//!
//! Universal: applies to ALL handler ops (kernel, substrate, identity,
//! extensions). Substrate handlers (`system/attestation:verify`,
//! `system/quorum:verify`) and `tree:put` of attestation entities can
//! rely on signatures arriving via `envelope.included` being bound at
//! V7 invariant paths by the time they run.

use std::collections::BTreeMap;

use entity_crypto::TYPE_PEER;
use entity_entity::{Entity, TYPE_SIGNATURE};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};
use entity_types::SignatureData;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IngestError {
    // ⛔ **`SignaturePathConflict` is DELETED with the rule it reported**
    // (S-10; §5's removal rule). §6.5's *"on path conflict … return
    // `IngestError::SignaturePathConflict` (rejects the envelope with status
    // 400, no handler dispatch)"* made an attacker's squatted slot a denial of
    // service on every later envelope carrying the genuine signature. S-10
    // resolves a collision by **verification** instead, so there is no
    // conflict left to report **at ingestion**.
    //
    // ⛔ **BUT `signature_path_conflict` IS NOT A RETIRED CODE, AND THAT HALF
    // OF THIS COMMENT WAS WRONG FOR FIVE DAYS** (post-`0.8.3.29` DRAFT 2,
    // D-17; go `R-4`). §3.3's 400 row lists the spelling and D-17 gives it a
    // defining home in §3.5: it is the answer to a **`tree:put` at a slot the
    // caller named** that cannot bind there. That is a different operation
    // from this one — a caller-named write, not ingestion of a carried
    // signature — which is exactly why deleting the variant HERE was right and
    // calling the code retired was not. `entity_handler::
    // CODE_SIGNATURE_PATH_CONFLICT` is its home in this tree; the tree
    // handler's `refuse_unverified_signature_write` is its one producer.
    /// V7 §6.5 — transient I/O during content_store.put or entity_tree.put.
    /// MUST surface as status 500 and short-circuit dispatch.
    #[error("ingest_io_error: {0}")]
    Io(String),
}

/// Run §6.5 dispatcher ingestion over `envelope.included`. Idempotent
/// re-run on the same envelope (no-op).
///
/// `root_content_hash` is the content hash of the envelope's **root** entity —
/// the EXECUTE's, or the EXECUTE_RESPONSE's. **A signature targeting it is NOT
/// ingested `[MUST]` (§6.5, 0.8.3.18).** It is consumed from `included` by
/// `verify_request` (§5.2) and dereferenced by nothing after it, so binding it
/// writes one tree entry per request, forever — which §4.10(b) forbids. It is
/// skipped in the content store **and** the tree alike, so every peer holds the
/// same post-state for one envelope.
///
/// The parameter is `Option` because one carrier reaches this with no root in
/// hand: the connect/authenticate response's `auth_included` is collected during
/// the handshake and the response root is not retained (`remote.rs`). That
/// surface is unaffected in substance — §4.6's handshake signature targets the
/// **authenticate params entity**, never the EXECUTE root, so it is an ordinary
/// ingestible signature and not this rule's subject. `None` means *no root to
/// exclude*, never *skip the rule*.
/// ⛔ **CARRYING A THING PERSISTS NOTHING `[MUST]`** (S-10 rev 9).
///
/// > *"What an envelope's `included` carries — signatures, `system/peer`
/// > entities, capability links — is scoped to processing that envelope:
/// > verified, and visible at its invariant pointer through the request's view
/// > (`ctx`) for that dispatch alone, so a handler that looks one up
/// > (`find_signature_by_signer`) finds it, as landed §6.5 promises. **Being
/// > carried writes it to neither the content store nor the tree.**"*
///
/// Landed §6.5 bound *every* `system/signature` in *any* received envelope's
/// `included`, *"before any handler is selected"*. On an inbound EXECUTE that is
/// **a durable write per signature for any authenticated caller**: a fresh
/// identity signs N targets of its choosing, carries them on a floor
/// `type:get`, and N bindings are permanent, the published root moved N times
/// (K-33 broken). Open since `0.8.3.18`.
///
/// ⛔ **Rev 9 collapsed the three arms rev 7 and rev 8 built into two.** There
/// was a solicited arm with a reference bound, an **operator-chosen** arm under
/// a quota, and a request-scoped arm for everyone else; the quota and the chosen
/// set are withdrawn (§15), and go showed the reference bound undefined for a
/// responder-sized result (F-8). *"With carriage persisting nothing there is
/// nothing to bound."* So an inbound EXECUTE is **always**
/// [`IngestScope::RequestScoped`], whatever chain it rode in on, and what a
/// peer keeps from an envelope it **solicited** is its own decision as the
/// caller — a local act, not ingestion.
///
/// A signature is persisted only as part of an **effect**: an operation that
/// binds an entity binds the verified signatures its `included` carries over
/// that entity (`core/tree`'s put), and a handler that stores authority persists
/// the chain material (`check_creator_authority`'s installers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestScope {
    /// ⭐ **An envelope this peer SOLICITED** — the response to its own request
    /// (the connect response, an `EXECUTE_RESPONSE`, notably `request`'s and
    /// `delegate`'s), a notification on its own subscription.
    ///
    /// *"What it keeps is its own decision as the caller, such as a
    /// target-minted credential and its signature that must later verify
    /// locally"* — the surface landed `0.8.2.19` generalized ingestion for.
    /// **That is a local act, not ingestion, and it is bounded by what the
    /// caller keeps**: this peer asked for the envelope, and nothing here is
    /// reachable by a party that did not answer one of its requests.
    Solicited,
    /// An inbound EXECUTE, from **anyone**. **Verified, and persisted
    /// nowhere** — neither the content store nor the tree.
    ///
    /// ⚠ **"Content store only" is NOT a middle ground**, and keystone's
    /// proposal to allow it was explicitly not taken: it is still a durable
    /// write. So this skips the `system/peer` persistence too, and the handler
    /// -side resolvers consult `ctx.included` for the identities they need —
    /// see `extensions/{attestation,quorum}/src/helpers.rs::resolve_peer`.
    RequestScoped,
}

impl IngestScope {
    /// May this envelope's contents reach the store and the tree?
    pub fn persists(self) -> bool {
        !matches!(self, IngestScope::RequestScoped)
    }
}

pub fn ingest_envelope_signatures(
    root_content_hash: Option<Hash>,
    included: &BTreeMap<Hash, Entity>,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &entity_store::Retentions,
) -> Result<usize, IngestError> {
    ingest_envelope_signatures_scoped(
        root_content_hash,
        included,
        content_store,
        location_index,
        retentions,
        IngestScope::Solicited,
    )
}

/// §6.5's ingest under S-7 rev 7's durable-write bound. See [`IngestScope`].
///
/// Returns the number of signatures **bound**; a request-scoped envelope
/// always returns `0`, because *"request-scoped"* means they are visible for
/// this dispatch through `ctx.included` and bound nowhere. A handler that looks
/// one up (`find_signature_by_signer`) still finds it, as landed §6.5
/// promises — the context is *"a contract surface, not a binding shape"*
/// (`EXTENSION-ATTESTATION` §4.0).
// step 5: a synchronous ingest whose every other step is a write
// (`keep_with_identity`); it stays synchronous while its callers do. An identity it
// cannot read keeps no signature (a later verify refuses, never admits).
#[allow(clippy::disallowed_methods)]
pub fn ingest_envelope_signatures_scoped(
    root_content_hash: Option<Hash>,
    included: &BTreeMap<Hash, Entity>,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    retentions: &entity_store::Retentions,
    scope: IngestScope,
) -> Result<usize, IngestError> {
    if !scope.persists() {
        // ⛔ **Verify, bind nothing.** The verification is not skipped: a
        // signature that does not verify must not be *findable* either, and the
        // consumers that read `ctx.included` verify at the point of use
        // (`verify_specific_signer`). What is skipped is every write.
        return Ok(0);
    }
    // Phase 1: persist any system/peer entities first, so signature
    // ingestion can resolve `signer` → peer_id. Has-before-put avoids
    // re-storing identities the peer already knows about (H-G3 Layer 2).
    for entity in included.values() {
        if entity.entity_type == TYPE_PEER && !content_store.has(&entity.content_hash) {
            content_store
                .put(entity.clone())
                .map_err(|e| IngestError::Io(e.to_string()))?;
        }
    }

    // Phase 2: **keep**, through `keep`, each carried signature over a target
    // this peer HOLDS (post-`0.8.3.30` C §2 items 3, 3a, 3c).
    //
    // ⛔ **This used to BIND every verifying carried signature** — S-10's
    // §6.5 ingestion, with *"a verified binding is never displaced"*. C removes
    // both: carrying persists nothing, and *"a solicited envelope's signatures
    // are the caller's to keep"*. A peer that SOLICITED this envelope keeps
    // what it decides — and what it decides here is exactly what `keep` admits:
    // a signature that verifies under the identity its `signer` names, over a
    // target this peer holds. A signature over something this peer does not
    // hold (`404 target_not_held`) is consumed and dropped, which is the
    // bounded direction: a responder cannot make this peer store signatures
    // over statements it never kept.
    let mut count = 0;
    for (entity, sig) in signatures_to_keep(root_content_hash, included) {
        let Some(identity) = content_store
            .get(&sig.signer)
            .or_else(|| included.get(&sig.signer).cloned())
        else {
            continue;
        };
        if let Ok(kept) = entity_handler::keep_with_identity(
            entity,
            &identity,
            content_store,
            location_index,
            retentions,
        ) {
            if kept.stored {
                count += 1;
            }
        }
    }
    Ok(count)
}

/// The carried signatures a solicited envelope's ingest keeps — **one rule,
/// both forms**: each is a signature entity that decodes, is not the
/// envelope's own, and is a carried capability's granter signature.
fn signatures_to_keep(
    root_content_hash: Option<Hash>,
    included: &BTreeMap<Hash, Entity>,
) -> Vec<(&Entity, SignatureData)> {
    included
        .values()
        .filter(|entity| entity.entity_type == TYPE_SIGNATURE)
        // A malformed signature entity is not a statement; skip it.
        .filter_map(|entity| SignatureData::from_entity(entity).ok().map(|s| (entity, s)))
        // ⛔ **The envelope's OWN signature is not kept `[MUST]`** (§6.5; C
        // item 4): `verify_request` consumes it and nothing dereferences it
        // afterwards. Identified by what it points AT — `target == root`.
        .filter(|(_, sig)| root_content_hash != Some(sig.target))
        // ⛔ **A caller keeps only signatures it relies on** (`POST-0.8.3.31-A`
        // DRAFT 2 §2.4, the §6.5 sentence). What a solicited response hands
        // this peer as EVIDENCE for something it holds is a capability's
        // GRANTER signature over that capability: the connection capability
        // at connect, a capability minted in an EXECUTE_RESPONSE. A
        // signature by anyone else, or over anything else, is consumed and
        // not kept — this kept every verifying signature by any signer over
        // any held target (arch's audit, X-2).
        .filter(|(_, sig)| is_a_carried_capabilitys_granter_signature(sig, included))
        .collect()
}

/// [`ingest_envelope_signatures`] through the awaited keep (step 4): the
/// signer identity is read through `load` and each signature kept through
/// `keep_with_identity_async`, so its pointer binds through the pipeline's
/// awaited write. ⛔ **An identity that could not be read, and a keep the store
/// could not do, are `Err`** — the synchronous form skipped both as if the
/// identity were unknown or the target not held.
pub async fn ingest_envelope_signatures_async(
    root_content_hash: Option<Hash>,
    included: &BTreeMap<Hash, Entity>,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    retentions: &entity_store::Retentions,
) -> Result<usize, IngestError> {
    // Phase 1, as the synchronous form.
    for entity in included.values() {
        if entity.entity_type == TYPE_PEER && !content_store.has(&entity.content_hash) {
            content_store
                .put(entity.clone())
                .map_err(|e| IngestError::Io(e.to_string()))?;
        }
    }
    let mut count = 0;
    for (entity, sig) in signatures_to_keep(root_content_hash, included) {
        let identity = match content_store
            .load(&sig.signer)
            .await
            .map_err(|e| IngestError::Io(e.to_string()))?
        {
            Some(identity) => identity,
            None => match included.get(&sig.signer) {
                Some(identity) => identity.clone(),
                None => continue,
            },
        };
        match entity_handler::keep_with_identity_async(
            entity,
            &identity,
            content_store,
            pipeline,
            retentions,
        )
        .await
        {
            Ok(kept) => {
                if kept.stored {
                    count += 1;
                }
            }
            Err(refusal @ entity_handler::KeepRefusal::Storage { .. }) => {
                return Err(IngestError::Io(refusal.message()));
            }
            // Not held, not verified: consumed and not kept, as before.
            Err(_) => {}
        }
    }
    Ok(count)
}

/// `sig` is the granter's signature over a capability token `included`
/// carries — a single-sig granter whose identity hash is `sig.signer`.
fn is_a_carried_capabilitys_granter_signature(
    sig: &SignatureData,
    included: &BTreeMap<Hash, Entity>,
) -> bool {
    included
        .get(&sig.target)
        .filter(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .and_then(|e| entity_capability::CapabilityToken::from_entity(e).ok())
        .and_then(|token| token.granter.as_single().copied())
        .is_some_and(|granter| granter == sig.signer)
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]
    //! A solicited envelope's signatures are the caller's to keep (post-
    //! `0.8.3.30` C §2 items 3, 3a). Each row pins what `keep` admits on this
    //! path: a verifying signature over a target this peer HOLDS, stored at
    //! its signer's pointer with the signer's identity; nothing else.
    use super::*;
    use entity_crypto::{Ed448Keypair, Keypair};
    use entity_hash::invariant_signature_path;
    use entity_store::{MemoryContentStore, MemoryLocationIndex, Retentions};
    use std::sync::Arc;

    struct F {
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn LocationIndex>,
        r: Retentions,
        target: Entity,
    }

    /// ⚠ Re-taken under X-2's §6.5 sentence, not ported: the target is a
    /// CAPABILITY granted by the signer (seed 42), carried with its
    /// signature — the evidence a solicited response hands its holder. These
    /// rows kept a signature over any held entity before.
    fn f() -> F {
        f_granted_by(
            Keypair::from_seed([42u8; 32])
                .peer_entity()
                .unwrap()
                .content_hash,
        )
    }

    fn f_granted_by(granter: Hash) -> F {
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![],
            granter: entity_capability::Granter::Single(granter),
            grantee: Hash::compute("test", b"holder"),
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
        };
        F {
            cs: Arc::new(MemoryContentStore::new()),
            li: Arc::new(MemoryLocationIndex::new()),
            r: Retentions::new(),
            target: token.to_entity().unwrap(),
        }
    }

    impl F {
        fn hold_by_binding(&self) {
            self.cs.put(self.target.clone()).unwrap();
            self.li.set(
                &format!("/{}/app/held", Keypair::from_seed([1; 32]).peer_id()),
                self.target.content_hash,
            );
        }
        fn ingest(&self, root: Option<Hash>, included: &BTreeMap<Hash, Entity>) -> usize {
            ingest_envelope_signatures(root, included, self.cs.as_ref(), self.li.as_ref(), &self.r)
                .unwrap()
        }
    }

    fn signed(kp: &Keypair, target: Hash) -> (Entity, Entity) {
        let id = kp.peer_entity().unwrap();
        let sig = SignatureData {
            target,
            signer: id.content_hash,
            signature: kp.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        (sig, id)
    }

    fn carried(entities: &[&Entity]) -> BTreeMap<Hash, Entity> {
        entities
            .iter()
            .map(|e| (e.content_hash, (*e).clone()))
            .collect()
    }

    #[test]
    fn a_verifying_signature_over_a_held_target_is_kept_at_its_signers_pointer() {
        let f = f();
        f.hold_by_binding();
        let kp = Keypair::from_seed([42u8; 32]);
        let (sig, id) = signed(&kp, f.target.content_hash);
        assert_eq!(f.ingest(None, &carried(&[&sig, &id, &f.target])), 1);
        let path = invariant_signature_path(kp.peer_id().as_str(), &f.target.content_hash);
        assert_eq!(f.li.get(&path), Some(sig.content_hash));
        // Idempotent: a verifying signature is already there.
        assert_eq!(f.ingest(None, &carried(&[&sig, &id, &f.target])), 0);
    }

    #[test]
    fn a_signature_over_a_target_this_peer_does_not_hold_is_consumed_not_kept() {
        let f = f();
        let kp = Keypair::from_seed([42u8; 32]);
        let (sig, id) = signed(&kp, f.target.content_hash);
        // In the content store only: not held (C item 3c).
        f.cs.put(f.target.clone()).unwrap();
        assert_eq!(f.ingest(None, &carried(&[&sig, &id, &f.target])), 0);
        let path = invariant_signature_path(kp.peer_id().as_str(), &f.target.content_hash);
        assert!(f.li.get(&path).is_none());
        // Retained by a declared effect → held → kept.
        f.r.retain("connection/held:x", f.target.content_hash);
        assert_eq!(f.ingest(None, &carried(&[&sig, &id, &f.target])), 1);
    }

    /// v7.67 Phase 2: an Ed448 signer's 57-byte key derives a SHA-256-form
    /// peer_id, and the signature lands at THAT pointer — the form
    /// `collect_chain_bundle` queries.
    #[test]
    fn an_ed448_signer_is_kept_at_its_canonical_sha256_form_pointer() {
        let kp = Ed448Keypair::from_seed(&[7u8; 57]).unwrap();
        let id = kp.peer_entity().unwrap();
        let f = f_granted_by(id.content_hash);
        f.hold_by_binding();
        let t = f.target.content_hash;
        let sig = SignatureData {
            target: t,
            signer: id.content_hash,
            signature: kp.sign(&t.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        assert_eq!(f.ingest(None, &carried(&[&sig, &id, &f.target])), 1);
        assert!(f
            .li
            .get(&invariant_signature_path(kp.peer_id().as_str(), &t))
            .is_some());
    }

    #[test]
    fn a_signature_that_does_not_verify_is_not_kept() {
        let f = f();
        f.hold_by_binding();
        let kp = Keypair::from_seed([42u8; 32]);
        let other = Keypair::from_seed([43u8; 32]);
        let id = kp.peer_entity().unwrap();
        let t = f.target.content_hash;
        let forged = SignatureData {
            target: t,
            signer: id.content_hash,
            signature: other.sign(&t.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        // Carries the capability, so the refusal is the bytes', not the filter's.
        assert_eq!(f.ingest(None, &carried(&[&forged, &id, &f.target])), 0);
        assert!(f
            .li
            .get(&invariant_signature_path(kp.peer_id().as_str(), &t))
            .is_none());
    }

    /// ⛔ **A caller keeps only signatures it relies on** (`POST-0.8.3.31-A`
    /// DRAFT 2, the §6.5 sentence): a third party's verifying signature over
    /// a HELD capability, and the granter's own signature over a held
    /// NON-capability, are both consumed and not kept. Before this cut both
    /// were kept — any signer, any held target.
    #[test]
    fn only_a_carried_capabilitys_granter_signature_is_kept() {
        let f = f();
        f.hold_by_binding();
        let stranger = Keypair::from_seed([44u8; 32]);
        let (sig, id) = signed(&stranger, f.target.content_hash);
        assert_eq!(
            f.ingest(None, &carried(&[&sig, &id, &f.target])),
            0,
            "not the granter"
        );

        let held = Entity::new("test/held", entity_ecf::to_ecf(&entity_ecf::text("T"))).unwrap();
        f.cs.put(held.clone()).unwrap();
        f.li.set("/x/app/other", held.content_hash);
        let granter = Keypair::from_seed([42u8; 32]);
        let (sig, id) = signed(&granter, held.content_hash);
        assert_eq!(
            f.ingest(None, &carried(&[&sig, &id, &held])),
            0,
            "not a capability"
        );

        // Control: the granter's signature over the carried capability is kept.
        let (sig, id) = signed(&granter, f.target.content_hash);
        assert_eq!(f.ingest(None, &carried(&[&sig, &id, &f.target])), 1);
    }

    #[test]
    fn the_envelopes_own_signature_is_not_kept() {
        let f = f();
        f.hold_by_binding();
        let kp = Keypair::from_seed([42u8; 32]);
        let (sig, id) = signed(&kp, f.target.content_hash);
        // The root IS the held target here: its signature is the envelope's
        // own, consumed by `verify_request` and never kept (C item 4).
        assert_eq!(
            f.ingest(Some(f.target.content_hash), &carried(&[&sig, &id])),
            0
        );
    }

    #[test]
    fn a_request_scoped_envelope_keeps_nothing() {
        let f = f();
        f.hold_by_binding();
        let kp = Keypair::from_seed([42u8; 32]);
        let (sig, id) = signed(&kp, f.target.content_hash);
        let n = ingest_envelope_signatures_scoped(
            None,
            &carried(&[&sig, &id]),
            f.cs.as_ref(),
            f.li.as_ref(),
            &f.r,
            IngestScope::RequestScoped,
        )
        .unwrap();
        assert_eq!(n, 0);
    }
}

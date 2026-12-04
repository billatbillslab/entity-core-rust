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
) -> Result<usize, IngestError> {
    ingest_envelope_signatures_scoped(
        root_content_hash,
        included,
        content_store,
        location_index,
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
pub fn ingest_envelope_signatures_scoped(
    root_content_hash: Option<Hash>,
    included: &BTreeMap<Hash, Entity>,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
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

    // Phase 2: **verify**, then persist + bind, each signature at its
    // canonical path.
    //
    // ⛔ **S-10 changed what this loop does, and deleted its conflict error
    // `[MUST]`** (post-`0.8.3.25`, §3.5 *Signature storage*). It used to bind
    // first-writer-wins and refuse a second, different binding with
    // `IngestError::SignaturePathConflict` → `400`. Both halves were wrong:
    //
    // - **binding without verifying** let any peer that learned a target hash
    //   plant junk in a signer's slot and *suppress the genuine signature* —
    //   and once statements count only when signed, suppressing a signed
    //   revocation revives what it revoked;
    // - **refusing the conflict** then made the attacker's junk a denial of
    //   service on the whole envelope: the genuine signature arrived, hit the
    //   squatted slot, and the request was refused `400`.
    //
    // S-10 resolves the collision by verification instead: *a slot holding a
    // signature that does not verify is reclaimed by one that does; a verified
    // binding is never displaced.* There is no conflict left to report **on
    // this path**, so `SignaturePathConflict` is gone.
    //
    // ⚠ **The CODE is live, and D-17's last sentence is about this loop** —
    // *"That is also the code for §6.5's ingestion of a carried signature
    // whose slot holds a different one that verifies."* Read literally that
    // reinstates the envelope-level `400` the two bullets above describe as a
    // denial of service, and this loop has no per-signature answer to carry a
    // code on at all. **Interim: this path still skips, S-10 unchanged** —
    // filed `A-R16-2` and routed, rather than built on a sentence whose only
    // reading contradicts the reason the rule it replaces was deleted.
    let mut count = 0;
    for entity in included.values() {
        if entity.entity_type != TYPE_SIGNATURE {
            continue;
        }
        let sig = match SignatureData::from_entity(entity) {
            Ok(s) => s,
            // A malformed signature entity is not a statement; skip it.
            Err(_) => continue,
        };
        // ⛔ **The envelope's OWN signature is not ingested `[MUST]` (§6.5,
        // 0.8.3.18).** `verify_request` consumes it from `included` and nothing
        // dereferences it afterwards — `find_signature_by_signer` resolves
        // through the §3.5 invariant pointer, and no consumer looks up a
        // request's or response's root. Binding it bound one tree entry per
        // request, forever, which §4.10(b) forbids outright.
        //
        // The test is `target == root.content_hash`, never the entity's own
        // hash: this signature is keyed in `included` by its own content hash
        // like any other, and what identifies it is what it points AT.
        if root_content_hash == Some(sig.target) {
            continue;
        }
        // ⭐ **One rule, one implementation** (`entity_handler::signature_bind`).
        // go's lesson from building S-10: *"Put it where every bind passes, not
        // only at ingest."* This is the wire path; the five in-tree sites call
        // the same function, and `signature_bind_sites.rs` is the gate that
        // keeps a sixth from appearing beside it.
        let outcome = entity_handler::bind_verified_signature(
            entity,
            content_store,
            location_index,
            // §5.1's convention, which §6.5's ingest shares: store-first, then
            // this envelope's `included` — the signer's identity routinely
            // arrives in the same envelope as the signature.
            |h| content_store.get(h).or_else(|| included.get(h).cloned()),
        );
        if outcome.bound_something() {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_crypto::{Ed448Keypair, Keypair};
    use entity_ecf::{text, to_ecf, Value};
    use entity_hash::invariant_signature_path;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};
    use std::sync::Arc;

    fn build_signed(target: Hash, kp: &Keypair, signer: Hash) -> Entity {
        let sig_bytes = kp.sign(&target.to_bytes());
        let sig_data = SignatureData {
            target,
            signer,
            algorithm: kp.key_type().label().to_string(),
            signature: sig_bytes.to_vec(),
        };
        sig_data.to_entity().unwrap()
    }

    #[test]
    fn ingest_persists_and_binds_at_v7_path() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([42u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();
        let target = Hash::zero();
        let sig_entity = build_signed(target, &kp, id_hash);
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(sig_entity.content_hash, sig_entity);
        let n = ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap();
        assert_eq!(n, 1);
        let path = invariant_signature_path(kp.peer_id().as_str(), &target);
        assert!(li.get(&path).is_some(), "signature bound at canonical path");
    }

    /// v7.67 Phase 2 regression: an Ed448 signer's `system/peer` entity
    /// carries a 57-byte public key, and the signature MUST bind at the
    /// canonical Ed448 PeerID (SHA-256-form) path — the same form
    /// `collect_chain_bundle` queries. Pre-fix, the peer-id derivation
    /// hand-decoded the entity into a `[u8; 32]` and returned `None` for the
    /// 57-byte key, so Ed448-granted chain signatures were silently never
    /// bound and any cross-peer chain rooted at an Ed448 peer failed remote
    /// verification with `missing signature`.
    #[test]
    fn ingest_binds_ed448_signer_at_canonical_path() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Ed448Keypair::from_seed(&[7u8; 57]).unwrap();
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();

        let target = Hash::zero();
        let sig = SignatureData {
            target,
            signer: id_hash,
            algorithm: "ed448".into(),
            signature: kp.sign(&target.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(sig.content_hash, sig);

        let n = ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap();
        assert_eq!(
            n, 1,
            "Ed448 signature MUST bind (was silently dropped pre-fix)"
        );
        let path = invariant_signature_path(kp.peer_id().as_str(), &target);
        assert!(
            li.get(&path).is_some(),
            "Ed448 signature bound at canonical SHA-256-form path"
        );
    }

    #[test]
    fn ingest_idempotent_on_re_run() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([43u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();
        let sig_entity = build_signed(Hash::zero(), &kp, id_hash);
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(sig_entity.content_hash, sig_entity);
        ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap();
        let n2 = ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap();
        assert_eq!(n2, 0, "idempotent re-run binds nothing new");
    }

    #[test]
    fn ingest_picks_up_identity_entity_from_envelope() {
        // Identity not pre-loaded; must be picked up from included.
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([44u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        let sig_entity = build_signed(Hash::zero(), &kp, id_hash);
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(id_hash, id_entity);
        included.insert(sig_entity.content_hash, sig_entity);
        let n = ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap();
        assert_eq!(n, 1);
        // Identity entity is now in the content store.
        assert!(cs.get(&id_hash).is_some());
    }

    /// ⛔ **S-10 replaced `ingest_fails_closed_on_path_conflict`, and the
    /// replacement asserts the opposite outcome `[MUST]`** (§5's removal rule).
    ///
    /// That test planted a foreign hash at a signer's canonical path and
    /// asserted the genuine signature's arrival was `IngestError::SignaturePathConflict`
    /// → **`400`, envelope rejected, no handler dispatch**. §6.5 did say so,
    /// and S-10 names it a defect twice over: the squatted slot *suppresses
    /// the genuine signature*, and refusing the conflict turns the squat into
    /// a **denial of service on every later envelope** carrying it.
    ///
    /// *"A slot holding a signature that does not verify is reclaimed by one
    /// that does."* So the genuine signature now **takes the slot**, and the
    /// envelope is admitted.
    #[test]
    fn a_squatted_slot_is_reclaimed_by_the_genuine_signature_rather_than_refused() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([45u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();
        let target = Hash::zero();
        let path = invariant_signature_path(kp.peer_id().as_str(), &target);

        // The squat: an entity that is not a verifying signature by this
        // signer, at this signer's slot.
        let bogus = Entity::new(
            "system/error",
            to_ecf(&Value::Map(vec![(text("x"), text("y"))])),
        )
        .unwrap();
        cs.put(bogus.clone()).unwrap();
        li.set(&path, bogus.content_hash);

        let sig_entity = build_signed(target, &kp, id_hash);
        let sig_hash = sig_entity.content_hash;
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(sig_hash, sig_entity);

        let n = ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref())
            .expect("S-10: a squatted slot is no longer an error — the envelope is admitted");
        assert_eq!(n, 1);
        assert_eq!(
            li.get(&path),
            Some(sig_hash),
            "the genuine signature reclaimed the slot"
        );
    }

    /// The other half: a signature that does **not** verify binds nothing, so
    /// the slot stays available to the genuine one.
    #[test]
    fn a_signature_that_does_not_verify_is_not_bound_by_ingest() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([46u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();
        let target = Hash::zero();

        let junk = SignatureData {
            target,
            signer: id_hash,
            algorithm: "ed25519".into(),
            signature: vec![0x5a; 64],
        }
        .to_entity()
        .unwrap();
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(junk.content_hash, junk.clone());

        let n = ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap();
        assert_eq!(n, 0, "nothing verified, nothing bound");
        assert!(li
            .get(&invariant_signature_path(kp.peer_id().as_str(), &target))
            .is_none());
        assert!(
            !cs.has(&junk.content_hash),
            "nor is it persisted — storage an attacker chose for us"
        );
    }

    /// §6.5 / 0.8.3.18 `[MUST]` — **the envelope's own signature is not
    /// ingested**, in the content store or the tree, and **a second signature
    /// in the same envelope still is.**
    ///
    /// The control is the whole test. A skip keyed on anything coarser than
    /// `target == root.content_hash` — "skip the first signature", "skip when
    /// `included.len() == 1`" — passes the negative half and silently stops
    /// binding the capability signatures every cross-peer chain resolves
    /// through (§3.5 invariant pointer), which is a verification failure at the
    /// far peer and reads as a capability defect. So both halves are asserted
    /// against one envelope, with one signer, differing only in `target`.
    #[test]
    fn the_envelopes_own_signature_is_not_bound_and_an_included_cap_signature_still_is() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([47u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();

        // The root of the envelope being ingested, and a second entity in it
        // that an onward chain WOULD dereference (a capability token's hash).
        let root = Entity::new(
            "system/protocol/execute",
            to_ecf(&Value::Map(vec![(text("operation"), text("put"))])),
        )
        .unwrap();
        let root_hash = root.content_hash;
        let cap_hash = Hash::zero();
        assert_ne!(root_hash, cap_hash);

        let own_sig = build_signed(root_hash, &kp, id_hash);
        let cap_sig = build_signed(cap_hash, &kp, id_hash);
        let own_sig_hash = own_sig.content_hash;
        let cap_sig_hash = cap_sig.content_hash;
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(own_sig_hash, own_sig);
        included.insert(cap_sig_hash, cap_sig);

        let n = ingest_envelope_signatures(Some(root_hash), &included, cs.as_ref(), li.as_ref())
            .unwrap();
        assert_eq!(n, 1, "exactly one of the two signatures binds");

        let own_path = invariant_signature_path(kp.peer_id().as_str(), &root_hash);
        let cap_path = invariant_signature_path(kp.peer_id().as_str(), &cap_hash);
        assert!(
            li.get(&own_path).is_none(),
            "0.8.3.18: the envelope's own signature MUST NOT be bound in the tree"
        );
        assert!(
            !cs.has(&own_sig_hash),
            "0.8.3.18: ...nor persisted in the content store — 'skipped in the \
             content store and the tree alike'"
        );
        assert!(
            li.get(&cap_path).is_some(),
            "control: every OTHER signature in `included` is ingested as before"
        );
        assert!(cs.has(&cap_sig_hash), "control: and is persisted");
    }
}

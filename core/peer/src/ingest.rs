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
use entity_hash::{invariant_signature_path, Hash};
use entity_store::{ContentStore, LocationIndex};
use entity_types::{PeerData, SignatureData};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IngestError {
    /// V7 §6.5 — path conflict (existing binding has different
    /// content_hash). MUST surface as status 400 and short-circuit
    /// dispatch.
    #[error(
        "signature_path_conflict: path={path} existing={existing_hex} incoming={incoming_hex}"
    )]
    SignaturePathConflict {
        path: String,
        existing_hex: String,
        incoming_hex: String,
    },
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
pub fn ingest_envelope_signatures(
    root_content_hash: Option<Hash>,
    included: &BTreeMap<Hash, Entity>,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> Result<usize, IngestError> {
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

    // Phase 2: persist + bind each signature at its canonical path.
    let mut count = 0;
    for entity in included.values() {
        if entity.entity_type != TYPE_SIGNATURE {
            continue;
        }
        let sig = match SignatureData::from_entity(entity) {
            Ok(s) => s,
            // Malformed signature entity in included — skip silently.
            // verify_request already structurally validated included
            // entities; SignatureData decode failure here means the
            // signer/target encoding is non-standard. Per spec §6.5 the
            // ingestion is best-effort on signature parse; conflict is
            // the only fail-closed condition.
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
        // Resolve signer → peer_id via the identity entity. Try local
        // store first (already-known signers); fall back to envelope.
        let identity_entity = match content_store.get(&sig.signer) {
            Some(e) => e,
            None => match included.get(&sig.signer) {
                Some(e) => {
                    content_store
                        .put(e.clone())
                        .map_err(|err| IngestError::Io(err.to_string()))?;
                    e.clone()
                }
                // Signer identity not findable → cannot bind. Skip per
                // spec §6.5 algorithm ("if signer_identity is null:
                // continue ; cannot bind; skip").
                None => continue,
            },
        };
        if identity_entity.entity_type != TYPE_PEER {
            continue;
        }
        let peer_id = match peer_id_from_identity_entity(&identity_entity) {
            Some(p) => p,
            None => continue,
        };
        let sig_hash = entity.content_hash;
        if !content_store.has(&sig_hash) {
            content_store
                .put(entity.clone())
                .map_err(|e| IngestError::Io(e.to_string()))?;
        }
        let path = invariant_signature_path(&peer_id, &sig.target);
        if let Some(existing) = location_index.get(&path) {
            if existing != sig_hash {
                return Err(IngestError::SignaturePathConflict {
                    path,
                    existing_hex: hex_segment(&existing),
                    incoming_hex: hex_segment(&sig_hash),
                });
            }
            continue;
        }
        location_index.set(&path, sig_hash);
        count += 1;
    }
    Ok(count)
}

/// Lowercase hex of the full `system/hash` byte sequence (algorithm
/// prefix + digest). Thin alias over the single-source `Hash::to_hex`
/// (V7 §3.5 v7.45); retained only for the diagnostic `*_hex` error
/// fields below. Path construction goes through `invariant_signature_path`.
fn hex_segment(h: &Hash) -> String {
    h.to_hex()
}

/// Recover the canonical `peer_id` (Base58 PeerID string) from a
/// `system/peer` entity for signature-path binding.
///
/// Derives `(public_key, key_type)` → canonical PeerID via the SAME
/// [`PeerData::canonical_peer_id`] the verify-side chain-bundle collector
/// uses ([`entity_protocol::collect_chain_bundle`]). Store-side and
/// lookup-side MUST agree on the form, else the bound path and the queried
/// path diverge and the signature is silently dropped from the bundle.
///
/// The pre-v7.67 implementation hand-decoded the entity and fell back to a
/// hardcoded `[u8; 32]` Ed25519 public key, which returned `None` for an
/// Ed448 signer's 57-byte key — so Ed448-granted cap-chain signatures were
/// never bound, and any cross-peer dispatch whose authority chain rooted at
/// an Ed448 peer failed verification with `missing signature`.
fn peer_id_from_identity_entity(entity: &Entity) -> Option<String> {
    PeerData::from_entity(entity).ok()?.canonical_peer_id()
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_crypto::Keypair;
    use entity_ecf::{text, to_ecf, Value};
    use entity_store::{MemoryContentStore, MemoryLocationIndex};
    use std::sync::Arc;

    fn build_signed(target: Hash, kp: &Keypair, signer: Hash) -> Entity {
        let sig_bytes = kp.sign(&target.to_bytes());
        let sig_data = SignatureData {
            target,
            signer,
            algorithm: "ed25519".into(),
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
        let path = format!(
            "/{}/system/signature/{}",
            kp.peer_id(),
            hex_segment(&target)
        );
        assert!(li.get(&path).is_some(), "signature bound at canonical path");
    }

    /// v7.67 Phase 2 regression: an Ed448 signer's `system/peer` entity
    /// carries a 57-byte public key. The signature MUST bind at the
    /// canonical Ed448 PeerID (SHA-256-form) path — the same form
    /// `collect_chain_bundle` queries. Pre-fix, `peer_id_from_identity_entity`
    /// hand-decoded the entity into a `[u8; 32]` and returned `None` for the
    /// 57-byte key, so the signature was silently never bound and any
    /// cross-peer authority chain rooted at an Ed448 peer failed remote
    /// verification with `missing signature`.
    #[test]
    fn ingest_binds_ed448_signer_at_canonical_path() {
        use entity_crypto::Ed448Keypair;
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

        // Path uses the canonical SHA-256-form PeerID — the exact form the
        // verify-side chain-bundle collector derives via canonical_peer_id().
        let path = format!(
            "/{}/system/signature/{}",
            kp.peer_id(),
            hex_segment(&target)
        );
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

    #[test]
    fn ingest_fails_closed_on_path_conflict() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let kp = Keypair::from_seed([45u8; 32]);
        let id_entity = kp.peer_entity().unwrap();
        let id_hash = id_entity.content_hash;
        cs.put(id_entity).unwrap();
        let target = Hash::zero();
        let path = format!(
            "/{}/system/signature/{}",
            kp.peer_id(),
            hex_segment(&target)
        );
        // Pre-bind a different hash at the canonical path.
        let bogus = Entity::new(
            "system/error",
            to_ecf(&Value::Map(vec![(text("x"), text("y"))])),
        )
        .unwrap();
        let bogus_hash = bogus.content_hash;
        cs.put(bogus).unwrap();
        li.set(&path, bogus_hash);
        // Now ingest the real signature → conflict.
        let sig_entity = build_signed(target, &kp, id_hash);
        let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
        included.insert(sig_entity.content_hash, sig_entity);
        let err =
            ingest_envelope_signatures(None, &included, cs.as_ref(), li.as_ref()).unwrap_err();
        assert!(matches!(err, IngestError::SignaturePathConflict { .. }));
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
        let kp = Keypair::from_seed([46u8; 32]);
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

        let own_path = format!(
            "/{}/system/signature/{}",
            kp.peer_id(),
            hex_segment(&root_hash)
        );
        let cap_path = format!(
            "/{}/system/signature/{}",
            kp.peer_id(),
            hex_segment(&cap_hash)
        );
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

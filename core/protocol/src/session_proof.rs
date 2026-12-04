//! Session proofs — §4.6 (`0.8.3.26`), the entity that replaced the issued
//! nonce.
//!
//! ```text
//! proof = Entity {
//!   type: "system/protocol/connect/session-proof",
//!   data: { role, peer_id, binding: h }
//! }
//! ```
//!
//! ⭐ **Three fields, three attacks, and none of them is decoration.** §4.6:
//! *"A proof cannot be reflected (`role`), replayed on another session
//! (`binding`), or claimed by another key (`peer_id`)."* Drop any one and the
//! other two keep working — which is exactly why [`verify`] takes all three
//! expectations as parameters and there is no way to call it with fewer.
//!
//! ⚠ **The binding is not a secret.** `h` is computable from wire bytes, so a
//! proof is *"valid only received under its own session's keys"* — the AEAD is
//! what makes it unforgeable in transit, not the obscurity of `h`. And
//! **freshness of the exchange is `h`**: there is no timestamp here and none is
//! wanted, because the ephemerals that produced `h` are single-use (§4.0).
//!
//! ⛔ **A proof signs no declaration** (§4.6). Every declaration crosses inside
//! the session, where altering it fails the AEAD, and the only bytes sent
//! before the keys — the offer — are already in `h` via the prologue. So this
//! module signs the proof and nothing else, and a reviewer looking for a
//! signature over `protocols` or `hash_formats` will not find one by design.

use entity_crypto::{
    peer_entity_from_components_with_key_type, verify_for_key_type, IdentityKeypair, KeyType,
};
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_types::SignatureData;
pub use entity_types::TYPE_SESSION_PROOF;

use crate::ProtocolError;

/// Which end of the session a proof speaks for (§3.8 `role`).
///
/// ⛔ **An enum, and an unknown spelling does NOT parse.** This field is the
/// whole anti-reflection mechanism: an attacker that completes each half of an
/// `NN` handshake itself holds a valid proof from each end and wins by
/// *reflecting* one back. A `String` compared leniently anywhere — a
/// case-insensitive match, a `starts_with`, an unknown value treated as the
/// expected one — gives that back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    /// The peer that dialled and sends `authenticate`.
    Initiator,
    /// The peer that listened and sends the first frame.
    Responder,
}

impl SessionRole {
    /// The wire spelling. §3.8: `"initiator"` or `"responder"`.
    pub fn label(self) -> &'static str {
        match self {
            SessionRole::Initiator => "initiator",
            SessionRole::Responder => "responder",
        }
    }

    /// Parse the wire spelling. `None` for anything else — see the type's note.
    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "initiator" => Some(SessionRole::Initiator),
            "responder" => Some(SessionRole::Responder),
            _ => None,
        }
    }

    /// The other end. Used to say *whose* proof this peer expects to receive.
    pub fn counterpart(self) -> Self {
        match self {
            SessionRole::Initiator => SessionRole::Responder,
            SessionRole::Responder => SessionRole::Initiator,
        }
    }
}

/// A parsed `system/protocol/connect/session-proof`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProofData {
    /// The signer's own role (§3.8).
    pub role: SessionRole,
    /// The signer's own `peer_id` (§3.8).
    pub peer_id: String,
    /// The session's `h` (§4.0) — the only channel-binding value.
    pub binding: Vec<u8>,
}

/// What a verified proof establishes about the peer that sent it.
#[derive(Debug, Clone)]
pub struct VerifiedProof {
    /// The proof itself, as parsed.
    pub proof: SessionProofData,
    /// The peer's **authored** identity `content_hash` — the `signer` of the
    /// verified signature.
    ///
    /// ⚠ **This is the canonical grantee reference (§1.8), and it is read off
    /// the wire rather than re-derived.** §4.5a item 4: a peer MUST NOT
    /// re-derive a received identity's hash under a different format, because
    /// that manufactures a second form and breaks `grantee == author`. Item 1a
    /// pins the identity entity to the floor so the two can no longer disagree
    /// — but the rule is still *use the one you verified*.
    pub identity_hash: Hash,
    /// The peer's public key, as carried.
    pub public_key: Vec<u8>,
    /// The key type the signature was verified under.
    pub key_type: KeyType,
}

impl SessionProofData {
    /// Parse a proof entity.
    ///
    /// ⛔ **Every failure here is §4.7 step 4 structure, `400
    /// invalid_request`** — a declared member absent or not of its declared
    /// type. A proof whose *values* are wrong is step 1's `401
    /// authentication_failed`, and the two must not be collapsed: one says
    /// *your frame is malformed*, the other says *your proof does not hold*.
    pub fn from_entity(entity: &Entity) -> Result<Self, ProtocolError> {
        if entity.entity_type != TYPE_SESSION_PROOF {
            return Err(ProtocolError::Invalid(format!(
                "expected {}, got {}",
                TYPE_SESSION_PROOF, entity.entity_type
            )));
        }
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice())
            .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
        let map = value
            .as_map()
            .ok_or_else(|| ProtocolError::Invalid("session-proof data must be a map".into()))?;

        let mut role = None;
        let mut peer_id = None;
        let mut binding = None;
        for (k, v) in map {
            match k.as_text() {
                Some("role") => role = v.as_text().map(|s| s.to_string()),
                Some("peer_id") => peer_id = v.as_text().map(|s| s.to_string()),
                Some("binding") => binding = v.as_bytes().map(|b| b.to_vec()),
                _ => {}
            }
        }

        let role = role.ok_or(ProtocolError::InvalidRequest(
            "session-proof.role is required and MUST be a text string (§3.8, §4.7 step 4)",
        ))?;
        // ⚠ An unknown role is **structure**, not an authentication failure: a
        // value outside §3.8's two spellings is "not of its declared type" in
        // every sense that matters, and refusing it here is what keeps the
        // reflection check from ever seeing a third state.
        let role = SessionRole::from_label(&role).ok_or(ProtocolError::InvalidRequest(
            "session-proof.role MUST be \"initiator\" or \"responder\" (§3.8, §4.7 step 4)",
        ))?;
        Ok(SessionProofData {
            role,
            peer_id: peer_id.ok_or(ProtocolError::InvalidRequest(
                "session-proof.peer_id is required (§3.8, §4.7 step 4)",
            ))?,
            binding: binding.ok_or(ProtocolError::InvalidRequest(
                "session-proof.binding is required and MUST be a byte string \
                 (§3.8, §4.7 step 4)",
            ))?,
        })
    }

    /// Build the proof entity.
    ///
    /// ⛔ **Authored at the ECFv1-SHA-256 floor unconditionally, via
    /// `new_with_format` and never `Entity::new`** `[MUST]` (§4.5a item 1b:
    /// *"The responder's first frame and `authenticate` cross before a format
    /// is negotiated, and are encoded under ECFv1-SHA-256 for the same
    /// reason"*).
    ///
    /// ⚠ **`Entity::new` reads the PROCESS HOME format**, and this repo has
    /// already shipped that defect once: a peer started `--hash-type sha384`
    /// authored its `hello` at `0x01` and was refused at §4.7 step 4 by every
    /// conformant responder, its own included (`0.8.3.24`). The proof is on
    /// exactly the same pre-negotiation surface, so it takes the same
    /// treatment — and because the signature targets *this* content hash, a
    /// home-format proof would also be signed under a hash no counterparty
    /// computes.
    pub fn to_entity(&self) -> Result<Entity, ProtocolError> {
        let data_value = entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("binding"),
                entity_ecf::Value::Bytes(self.binding.clone()),
            ),
            (entity_ecf::text("peer_id"), entity_ecf::text(&self.peer_id)),
            (
                entity_ecf::text("role"),
                entity_ecf::text(self.role.label()),
            ),
        ]);
        let data = entity_ecf::to_ecf(&data_value);
        Entity::new_with_format(TYPE_SESSION_PROOF, data, entity_hash::HASH_ALGORITHM_SHA256)
            .map_err(|e| ProtocolError::Invalid(e.to_string()))
    }
}

/// Author this peer's proof for a session, and sign it.
///
/// Returns `(peer_entity, proof_entity, signature_entity)` — the three
/// `included` members §4.6 enumerates, ready to be keyed by their content
/// hashes.
///
/// ⚠ **`role` is THIS peer's own role**, not the counterpart's. The responder
/// signs `role: "responder"`; the initiator signs `role: "initiator"`.
pub fn author(
    keypair: &IdentityKeypair,
    role: SessionRole,
    binding: &[u8],
) -> Result<(Entity, Entity, Entity), ProtocolError> {
    let peer_entity = keypair
        .peer_entity()
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let proof = SessionProofData {
        role,
        peer_id: keypair.peer_id().as_str().to_string(),
        binding: binding.to_vec(),
    }
    .to_entity()?;

    // §4.6: the signature is over the proof's CONTENT HASH, and `signer` is the
    // identity entity's content hash — never a `peer_id` string (AGENTS.md).
    let signature = keypair.sign(&proof.content_hash.to_bytes());
    let sig_entity = signature_entity_at_floor(&SignatureData {
        target: proof.content_hash,
        signer: peer_entity.content_hash,
        algorithm: keypair.key_type().label().to_string(),
        signature,
    })?;
    Ok((peer_entity, proof, sig_entity))
}

/// A `system/signature` entity authored at the ECFv1-SHA-256 floor.
///
/// ⛔ **`SignatureData::to_entity` is NOT used here, and that is the point:**
/// it ends in `Entity::new`, which reads the process home format. §4.5a item 1b
/// puts the whole of the responder's first frame and `authenticate` at the
/// floor, so a `--hash-type sha384` peer authoring this signature through the
/// generic encoder would sign the right bytes and wrap them in an entity no
/// counterparty's `find_signature_for` would match — the `0.8.3.24` defect
/// shape, in the one place the target is a floor-authored hash.
fn signature_entity_at_floor(sig: &SignatureData) -> Result<Entity, ProtocolError> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("algorithm"),
            entity_ecf::text(&sig.algorithm),
        ),
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(sig.signature.clone()),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(sig.signer.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(sig.target.to_bytes().to_vec()),
        ),
    ]));
    Entity::new_with_format(
        entity_entity::TYPE_SIGNATURE,
        data,
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .map_err(|e| ProtocolError::Invalid(e.to_string()))
}

/// Verify a received session proof — **all of §4.6 steps 1 and 2, in one
/// call.**
///
/// ⛔ **The three expectations are parameters because dropping one is silent.**
/// §4.6 gives each field a job — `role` defeats reflection, `binding` defeats
/// replay onto another session, `peer_id` defeats a claim by another key — and
/// a verifier that checks two of three still passes every positive vector and
/// every negative vector for the two it kept. There is no partial entry point
/// here, and `AGENTS.md`'s own lesson applies: *a narrowed value that guards
/// the check while the unnarrowed one reaches the write is the defect, in any
/// clause.*
///
/// `public_key` and `key_type` are the caller's because the two call sites read
/// them from different places, and §4.6 makes that difference load-bearing:
///
/// - **`authenticate`** verifies against `authenticate.public_key` — *the
///   field* (§4.6 step 2), which is what makes steps 2 and 3 separate checks.
/// - **the responder's first frame** verifies against the key of the included
///   `system/peer` (§4.7), because there is no declaration field to read.
///
/// ⚠ **This function does NOT do §4.6 step 3** (`peer_id` derives from
/// `public_key`). That is a property of the *declaration*, not of the proof,
/// and it carries its own code — `401 identity_mismatch` against step 1/2's
/// `401 authentication_failed`. The caller owes it.
pub fn verify(
    envelope: &Envelope,
    proof_entity: &Entity,
    expected_role: SessionRole,
    expected_peer_id: &str,
    our_binding: &[u8],
    public_key: &[u8],
    key_type: KeyType,
) -> Result<VerifiedProof, ProtocolError> {
    let proof = SessionProofData::from_entity(proof_entity)?;

    // ── §4.6 step 1: session binding ──────────────────────────────────────
    // All three failures are `401 authentication_failed` (§4.6 step 1; §4.7's
    // "Session binding, or absent or invalid proof signature" row).

    // Anti-reflection. An active party that completes each half of the NN
    // handshake itself holds the other end's proof; `role` is what stops it
    // being replayed back down the same session.
    if proof.role != expected_role {
        return Err(ProtocolError::AuthenticationFailed(
            "session-proof.role is not the counterpart's role — a reflected proof \
             (§4.6 step 1)",
        ));
    }
    // Anti-impersonation of the id.
    if proof.peer_id != expected_peer_id {
        return Err(ProtocolError::AuthenticationFailed(
            "session-proof.peer_id is not the peer this proof is presented for \
             (§4.6 step 1)",
        ));
    }
    // Anti-replay onto another session. ⚠ **Compared against OUR OWN `h`**,
    // never against a value read from the frame: `h` is computable from wire
    // bytes, so a binding taken from anywhere but this peer's own session state
    // is a value the sender chose.
    if proof.binding != our_binding {
        return Err(ProtocolError::AuthenticationFailed(
            "session-proof.binding is not this session's h — a proof from another \
             session (§4.6 step 1)",
        ));
    }

    // ── §4.6 step 2: proof of possession ──────────────────────────────────
    // "An **absent** signature and an **invalid** one are both 401
    // `authentication_failed`" — one code, two inputs, deliberately.
    let sig_entity = envelope
        .find_signature_for(&proof_entity.content_hash)
        .ok_or(ProtocolError::AuthenticationFailed(
            "no signature in included targets the session proof (§4.6 step 2)",
        ))?;
    let sig_data = SignatureData::from_entity(sig_entity).map_err(|_| {
        ProtocolError::AuthenticationFailed("malformed session-proof signature entity")
    })?;

    // `signer` MUST be the content hash of the identity built from
    // `{public_key, key_type}` (§4.6 step 2). Built here from the components
    // the caller supplied, through the ONE derivation function §4.5a item 4
    // requires — `peer_entity_from_components_with_key_type`, which pins the
    // floor itself.
    let peer_entity = peer_entity_from_components_with_key_type(public_key, key_type)
        .map_err(|_| ProtocolError::AuthenticationFailed("public_key is not valid for key_type"))?;
    if sig_data.signer != peer_entity.content_hash {
        return Err(ProtocolError::AuthenticationFailed(
            "session-proof signature.signer is not the content hash of the identity \
             built from {public_key, key_type} (§4.6 step 2)",
        ));
    }

    verify_for_key_type(
        key_type,
        public_key,
        &proof_entity.content_hash.to_bytes(),
        &sig_data.signature,
    )
    .map_err(|_| {
        ProtocolError::AuthenticationFailed(
            "session-proof signature does not verify against the presented public key \
             (§4.6 step 2)",
        )
    })?;

    Ok(VerifiedProof {
        proof,
        identity_hash: sig_data.signer,
        public_key: public_key.to_vec(),
        key_type,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> IdentityKeypair {
        IdentityKeypair::Ed25519(entity_crypto::Keypair::generate())
    }

    /// `h` for a test. Any 32 bytes: this module never computes one.
    fn binding(seed: u8) -> Vec<u8> {
        vec![seed; 32]
    }

    /// Build the envelope shape §4.6 enumerates: the three `included` members
    /// keyed by content hash, with an arbitrary root.
    fn envelope_with(peer: Entity, proof: Entity, sig: Entity) -> (Envelope, Entity) {
        let root = Entity::new_with_format(
            entity_types::TYPE_HELLO,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .unwrap();
        let mut env = Envelope::new(root.clone());
        for e in [peer, proof.clone(), sig] {
            env.included.insert(e.content_hash, e);
        }
        (env, proof)
    }

    #[test]
    fn a_proof_round_trips_through_its_entity() {
        let p = SessionProofData {
            role: SessionRole::Responder,
            peer_id: "2KZFresponder".to_string(),
            binding: binding(7),
        };
        let e = p.to_entity().unwrap();
        assert_eq!(e.entity_type, TYPE_SESSION_PROOF);
        assert_eq!(SessionProofData::from_entity(&e).unwrap(), p);
    }

    /// ⛔ **The proof is authored at the floor whatever the process home is.**
    /// §4.5a item 1b — and the signature targets this content hash, so a
    /// home-format proof would be signed under a hash no counterparty computes.
    #[test]
    fn the_proof_is_authored_at_the_floor_even_on_a_sha384_home() {
        let p = SessionProofData {
            role: SessionRole::Initiator,
            peer_id: "2KZFinit".to_string(),
            binding: binding(1),
        };
        let at_default = p.to_entity().unwrap();

        entity_hash::set_default_hash_format(entity_hash::HASH_ALGORITHM_SHA384);
        let at_sha384_home = p.to_entity();
        entity_hash::set_default_hash_format(entity_hash::HASH_ALGORITHM_SHA256);
        let at_sha384_home = at_sha384_home.unwrap();

        assert_eq!(
            at_sha384_home.content_hash.format_code(),
            entity_hash::HASH_ALGORITHM_SHA256,
            "a session proof is authored at the floor on every connection \
             (§4.5a item 1b) — `Entity::new` would have read the process home"
        );
        assert_eq!(at_default.content_hash, at_sha384_home.content_hash);
    }

    /// The happy path, both roles.
    #[test]
    fn an_authored_proof_verifies_at_the_counterpart() {
        for role in [SessionRole::Initiator, SessionRole::Responder] {
            let kp = keypair();
            let h = binding(0x5A);
            let (peer, proof, sig) = author(&kp, role, &h).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);

            let v = verify(
                &env,
                &proof,
                role,
                kp.peer_id().as_str(),
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
            )
            .expect("an authored proof verifies");
            assert_eq!(v.proof.role, role);
            assert_eq!(v.proof.binding, h);
            assert_eq!(
                v.identity_hash,
                kp.peer_entity().unwrap().content_hash,
                "the identity hash is the signer, read off the wire"
            );
        }
    }

    /// ⭐ **The three attacks §4.6 names, each defeated by its own field — and
    /// each measured with the other two correct.**
    ///
    /// That last clause is the whole point of the test. A verifier missing any
    /// one of these checks passes the happy path and passes the negative rows
    /// for the two it kept, so the only way to see the hole is to drive each
    /// field alone.
    #[test]
    fn each_of_the_three_fields_defeats_its_own_attack_alone() {
        let kp = keypair();
        let h = binding(0x11);
        let other_h = binding(0x22);

        // 1. REFLECTION — a responder's proof replayed back down the session.
        //    An active party in an `NN` handshake holds one of these.
        {
            let (peer, proof, sig) = author(&kp, SessionRole::Responder, &h).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);
            let e = verify(
                &env,
                &proof,
                // We expect the INITIATOR's proof and are handed the responder's.
                SessionRole::Initiator,
                kp.peer_id().as_str(),
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
            )
            .expect_err("a reflected proof must not verify");
            assert!(
                matches!(e, ProtocolError::AuthenticationFailed(_)),
                "role is a 401 authentication_failed, not structure: {e:?}"
            );
        }

        // 2. REPLAY ONTO ANOTHER SESSION — a genuine proof from a different `h`.
        {
            let (peer, proof, sig) = author(&kp, SessionRole::Initiator, &other_h).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);
            let e = verify(
                &env,
                &proof,
                SessionRole::Initiator,
                kp.peer_id().as_str(),
                &h, // our own session's h, which is not the one signed
                &kp.public_key_bytes(),
                kp.key_type(),
            )
            .expect_err("a proof from another session must not verify");
            assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
        }

        // 3. CLAIMED BY ANOTHER KEY — a correctly signed, correctly bound proof
        //    naming a `peer_id` that is not the one being authenticated.
        {
            let (peer, proof, sig) = author(&kp, SessionRole::Initiator, &h).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);
            let e = verify(
                &env,
                &proof,
                SessionRole::Initiator,
                "2KZFsomebodyelse",
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
            )
            .expect_err("a proof for another peer must not verify");
            assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
        }
    }

    /// §4.6 step 2: **an absent signature and an invalid one are both `401
    /// authentication_failed`** — one code, two inputs.
    #[test]
    fn an_absent_signature_and_an_invalid_one_share_the_one_code() {
        let kp = keypair();
        let h = binding(3);

        // Absent: the proof and identity are in `included`, the signature is not.
        {
            let (peer, proof, _sig) = author(&kp, SessionRole::Responder, &h).unwrap();
            let root = Entity::new_with_format(
                entity_types::TYPE_HELLO,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .unwrap();
            let mut env = Envelope::new(root);
            env.included.insert(peer.content_hash, peer);
            env.included.insert(proof.content_hash, proof.clone());
            let e = verify(
                &env,
                &proof,
                SessionRole::Responder,
                kp.peer_id().as_str(),
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
            )
            .expect_err("an absent signature must not verify");
            assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
        }

        // Invalid: the right shape over the wrong bytes. Signed by a second
        // key, so `signer` is also wrong — which is the realistic shape.
        {
            let other = keypair();
            let (_peer, proof, _sig) = author(&kp, SessionRole::Responder, &h).unwrap();
            let (other_peer, _p2, _s2) = author(&other, SessionRole::Responder, &h).unwrap();
            let bad_sig = signature_entity_at_floor(&SignatureData {
                target: proof.content_hash,
                signer: other_peer.content_hash,
                algorithm: other.key_type().label().to_string(),
                signature: other.sign(&proof.content_hash.to_bytes()),
            })
            .unwrap();
            let (env, proof) = envelope_with(kp.peer_entity().unwrap(), proof, bad_sig);
            let e = verify(
                &env,
                &proof,
                SessionRole::Responder,
                kp.peer_id().as_str(),
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
            )
            .expect_err("a signature by another key must not verify");
            assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
        }
    }

    /// ⛔ **`signer` must be the content hash of the identity built from
    /// `{public_key, key_type}`** (§4.6 step 2) — not merely *a* hash that
    /// happens to be in `included`.
    ///
    /// ⚠ This is the check that ties the signature to the key the caller
    /// presented. Without it a caller could sign with its own key and name any
    /// identity as `signer`, and step 3's `peer_id`-derives-from-`public_key`
    /// check would still pass, because that one never looks at the signature.
    #[test]
    fn a_signature_whose_signer_names_another_identity_is_refused() {
        let kp = keypair();
        let other = keypair();
        let h = binding(9);
        let (peer, proof, _sig) = author(&kp, SessionRole::Initiator, &h).unwrap();

        // Correctly signed BY kp, but `signer` names `other`'s identity.
        let mis_signed = signature_entity_at_floor(&SignatureData {
            target: proof.content_hash,
            signer: other.peer_entity().unwrap().content_hash,
            algorithm: kp.key_type().label().to_string(),
            signature: kp.sign(&proof.content_hash.to_bytes()),
        })
        .unwrap();
        let (env, proof) = envelope_with(peer, proof, mis_signed);

        let e = verify(
            &env,
            &proof,
            SessionRole::Initiator,
            kp.peer_id().as_str(),
            &h,
            &kp.public_key_bytes(),
            kp.key_type(),
        )
        .expect_err("signer must be the identity built from the presented key");
        assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
    }

    /// Structure failures are `400 invalid_request`, never `401` — the two say
    /// different things to a caller (§4.7 step 4 against §4.6 step 1).
    #[test]
    fn a_malformed_proof_is_structure_and_not_an_authentication_failure() {
        let missing = |entries: Vec<(entity_ecf::Value, entity_ecf::Value)>| {
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(entries));
            let e = Entity::new_with_format(
                TYPE_SESSION_PROOF,
                data,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .unwrap();
            SessionProofData::from_entity(&e).expect_err("a member is missing")
        };

        // Each member absent in turn.
        for e in [
            missing(vec![
                (
                    entity_ecf::text("binding"),
                    entity_ecf::Value::Bytes(vec![0; 32]),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text("2KZFx")),
            ]),
            missing(vec![
                (
                    entity_ecf::text("binding"),
                    entity_ecf::Value::Bytes(vec![0; 32]),
                ),
                (entity_ecf::text("role"), entity_ecf::text("initiator")),
            ]),
            missing(vec![
                (entity_ecf::text("peer_id"), entity_ecf::text("2KZFx")),
                (entity_ecf::text("role"), entity_ecf::text("initiator")),
            ]),
        ] {
            assert!(
                matches!(e, ProtocolError::InvalidRequest(_)),
                "an absent declared member is §4.7 step 4: {e:?}"
            );
        }

        // ⛔ **An unknown `role` is structure, and that is what keeps the
        // reflection check binary.** A third state reaching step 1 would be a
        // value neither `==` nor `!=` the expected role usefully.
        let e = missing(vec![
            (
                entity_ecf::text("binding"),
                entity_ecf::Value::Bytes(vec![0; 32]),
            ),
            (entity_ecf::text("peer_id"), entity_ecf::text("2KZFx")),
            (entity_ecf::text("role"), entity_ecf::text("Initiator")),
        ]);
        assert!(
            matches!(e, ProtocolError::InvalidRequest(_)),
            "the role spelling is exact — \"Initiator\" is not \"initiator\": {e:?}"
        );
        assert_eq!(SessionRole::from_label("INITIATOR"), None);
        assert_eq!(SessionRole::from_label("init"), None);
        assert_eq!(SessionRole::from_label(""), None);

        // And a member of the wrong declared type.
        let e = missing(vec![
            // binding as text rather than bytes
            (entity_ecf::text("binding"), entity_ecf::text("not bytes")),
            (entity_ecf::text("peer_id"), entity_ecf::text("2KZFx")),
            (entity_ecf::text("role"), entity_ecf::text("initiator")),
        ]);
        assert!(matches!(e, ProtocolError::InvalidRequest(_)), "{e:?}");
    }

    #[test]
    fn the_roles_counterpart_is_the_other_one() {
        assert_eq!(SessionRole::Initiator.counterpart(), SessionRole::Responder);
        assert_eq!(SessionRole::Responder.counterpart(), SessionRole::Initiator);
        assert_eq!(SessionRole::Initiator.label(), "initiator");
        assert_eq!(SessionRole::Responder.label(), "responder");
    }
}

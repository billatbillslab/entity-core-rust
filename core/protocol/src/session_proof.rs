//! Session proofs — §4.6 (`0.8.3.26`), the entity that replaced the issued
//! nonce.
//!
//! ```text
//! proof = Entity {
//!   type: "system/protocol/connect/session-proof",
//!   data: { role, peer_id, binding: <the binding value>, channel, declarations }
//! }
//! ```
//!
//! ⭐ **Three fields, three attacks, and none of them is decoration.** §4.6:
//! *"A proof cannot be reflected (`role`), replayed on another session
//! (`binding`), or claimed by another key (`peer_id`)."* Drop any one and the
//! other two keep working — which is exactly why [`verify`] takes all three
//! expectations as parameters and there is no way to call it with fewer.
//!
//! ⚠ **The binding is not a secret.** The binding value is computable from wire
//! bytes, so a proof is *"valid only on the connection whose binding value it
//! signs"* — on a secure binding the AEAD is what makes it unforgeable in
//! transit, not the obscurity of the value. And **freshness of the exchange is
//! that value**: there is no timestamp here and none is wanted, because each
//! end contributed fresh randomness to it (§4.0 C-0).
//!
//! ## K-1 and K-2 — two more fields, built as ONE change
//!
//! The channel proposal (DRAFT 4 §3, ruled 2026-10-15) adds both, and they are
//! one change because they are one entity and the handshake vectors are
//! regenerated once (§10 step 1).
//!
//! ⛔ **`channel` (K-1) — the proof names the binding its value came from.**
//! Without it the signature *"rests on two different bindings' 32-byte values
//! never colliding"*, which is an assumption nobody stated. This is the practice
//! of every channel-binding user: SCRAM-PLUS binds the binding's **type name**
//! into its proof beside the binding data (RFC 5802 §6).
//!
//! ⛔ **`declarations` (K-2) — the proof covers the declaration entity it
//! travels with**, so §4.6's *"It signs no declaration"* is **deleted**. It is
//! the content hash of the responder's `hello`, or of the initiator's
//! `authenticate` params. Before it, `protocols`, `hash_formats`, `key_types`,
//! `skew_ms` and `once_max_ms` were protected by C-1 **alone** — fine over
//! `ecs`, nothing at all over a binding that is not secure.
//!
//! ⚠ **The declarations hash is RECOMPUTED at the floor from the entity's type
//! and data, never read off its carried `content_hash`.** A sender chooses what
//! it puts in a `content_hash` field; comparing against that would compare a
//! value with itself. Same as go's `proofDeclarationsHold`.
//!
//! ⛔ **Emit first, enforce second, and the trigger is the binding** (DRAFT 4
//! §3, go A-79; the carried-request sibling's §3a follows the same one). A peer
//! **sends** both fields as soon as it builds them — which this module now does
//! unconditionally, because [`author`] cannot be called without them. Refusing
//! their **absence** is on from the first build over a binding that is not
//! secure, and from the fold over a secure one: *"an absent field cannot be
//! stripped from a signed proof by a party on the path, so accepting it admits
//! only a peer built to the landed text."* A proof naming **another** binding,
//! or whose `declarations` names another hash, is refused from the start — no
//! conformant peer sends one.

use entity_crypto::{peer_entity_from_components_with_key_type, IdentityKeypair, KeyType};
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
    /// The session's **binding value** (§4.0 C-0) — the only channel value
    /// layer A reads. `h` under `ecs`.
    pub binding: Vec<u8>,
    /// **K-1 — the name of the channel binding the value came from** (§3.8 as
    /// amended; channel proposal §3).
    ///
    /// ⛔ **`Option` IS THE RECEIVED FRAME'S THIRD STATE, NOT A TRANSITION —
    /// AND IT IS REFUSED** (§4.6 step 1, `0.8.3.29` §1.1). It was the receive
    /// side's F113 transition until the switch; absence is now `401
    /// authentication_failed` on **every** binding in [`verify`].
    ///
    /// ⚠ **Why it is still an `Option` after the switch, which is the part worth
    /// writing down.** `AGENTS.md`'s rule — *"a REQUIRED wire member is a
    /// non-`Option` field, and the type is the enforcement point"* — is about
    /// members this peer **emits**, and that enforcement point is [`author`],
    /// which takes both fields as required parameters so no construction of
    /// ours can omit either. Here the field is **parsed from an attacker's
    /// bytes**, and the peer must be able to represent *"absent"* in order to
    /// answer it with step 1's code: making this `String` would force the
    /// refusal into [`SessionProofData::from_entity`], whose other absences
    /// carry §4.7 step 4's `400 invalid_request`, and a `400` here is the wrong
    /// code for a §4.6 step 1 failure.
    pub channel: Option<String>,
    /// **K-2 — the content hash of the declaration entity this proof travels
    /// with**: the responder's `hello`, or the initiator's `authenticate`
    /// params (channel proposal §3, DRAFT 3).
    ///
    /// Same `Option` note as [`SessionProofData::channel`].
    pub declarations: Option<Hash>,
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
        let mut channel = None;
        let mut declarations = None;
        for (k, v) in map {
            match k.as_text() {
                Some("role") => role = v.as_text().map(|s| s.to_string()),
                Some("peer_id") => peer_id = v.as_text().map(|s| s.to_string()),
                Some("binding") => binding = v.as_bytes().map(|b| b.to_vec()),
                // K-1 / K-2. ⚠ **A member PRESENT but of the wrong type stays
                // `None` here and is then refused as ABSENT, not as a
                // mismatch** — fail-closed on every binding since the switch,
                // because absence is now refused everywhere. The alternative,
                // treating a malformed member as structure (`400`), would give
                // a party on the path a way to turn a conformant peer's proof
                // into a *structural* refusal, which is a different step.
                Some("channel") => channel = v.as_text().map(|s| s.to_string()),
                Some("declarations") => {
                    declarations = v.as_bytes().and_then(|b| Hash::from_bytes(b).ok())
                }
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
            channel,
            declarations,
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
        let mut entries = vec![(
            entity_ecf::text("binding"),
            entity_ecf::Value::Bytes(self.binding.clone()),
        )];
        // K-1 / K-2 (§3.8 as amended). **Optional fields SHOULD be absent, not
        // null** (`AGENTS.md`), so a proof built without them emits no key —
        // which is the shape a counterpart built to the landed text sends and
        // the shape [`verify`] tolerates on a secure binding until the fold.
        // Our own emissions always carry both: [`author`] requires them.
        if let Some(ref c) = self.channel {
            entries.push((entity_ecf::text("channel"), entity_ecf::text(c)));
        }
        if let Some(ref d) = self.declarations {
            entries.push((
                entity_ecf::text("declarations"),
                entity_ecf::Value::Bytes(d.to_bytes().to_vec()),
            ));
        }
        entries.push((entity_ecf::text("peer_id"), entity_ecf::text(&self.peer_id)));
        entries.push((
            entity_ecf::text("role"),
            entity_ecf::text(self.role.label()),
        ));
        let data_value = entity_ecf::Value::Map(entries);
        let data = entity_ecf::to_ecf(&data_value);
        Entity::new_with_format(TYPE_SESSION_PROOF, data, entity_hash::HASH_ALGORITHM_SHA256)
            .map_err(|e| ProtocolError::Invalid(e.to_string()))
    }
}

/// The **K-2 value** for a declaration entity: its content hash, recomputed at
/// the floor from its `type` and `data`.
///
/// ⛔ **Never `declared.content_hash` `[MUST]`.** The carried field is a value
/// its sender chose, so comparing a received proof's `declarations` against it
/// compares the sender's claim with the sender's claim. Recomputing is also what
/// makes the value agree across seats: §4.5a item 1b puts the whole of the
/// responder's first frame and `authenticate` at ECFv1-SHA-256, so the hash is
/// computed there whatever the peers later negotiate (go's
/// `proofDeclarationsHold` computes exactly this).
pub fn declarations_hash(declared: &Entity) -> Result<Hash, ProtocolError> {
    Entity::new_with_format(
        &declared.entity_type,
        declared.data.clone(),
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .map(|e| e.content_hash)
    .map_err(|e| ProtocolError::Invalid(e.to_string()))
}

/// Author this peer's proof for a session, and sign it.
///
/// Returns `(peer_entity, proof_entity, signature_entity)` — the three
/// `included` members §4.6 enumerates, ready to be keyed by their content
/// hashes.
///
/// ⚠ **`role` is THIS peer's own role**, not the counterpart's. The responder
/// signs `role: "responder"`; the initiator signs `role: "initiator"`.
///
/// ⛔ **`channel` and `declarations` are REQUIRED PARAMETERS, and that is K-1
/// and K-2's enforcement point at this seat** (*emit first, enforce second*).
/// The wire members are optional **on receive** only; making them optional here
/// would be the `hello.timestamp` defect again — six constructions, every one
/// passing `None`, invisible to a cohort whose own responder does not enforce
/// the member either.
///
/// `declared` is the entity this proof travels with: the `hello` for a
/// responder, the `authenticate` params for an initiator. **The caller cannot
/// pass the wrong one by accident in either direction**, because each of the two
/// builders has exactly one declaration to hand.
pub fn author(
    keypair: &IdentityKeypair,
    role: SessionRole,
    binding: &[u8],
    channel: &str,
    declared: &Entity,
) -> Result<(Entity, Entity, Entity), ProtocolError> {
    let peer_entity = keypair
        .peer_entity()
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let proof = SessionProofData {
        role,
        peer_id: keypair.peer_id().as_str().to_string(),
        binding: binding.to_vec(),
        channel: Some(channel.to_string()),
        declarations: Some(declarations_hash(declared)?),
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
///
/// ⛔ **`our_channel` and `declared` are the K-1 and K-2 expectations, and they
/// are parameters for the same reason the first three are.** `our_channel` is
/// **this peer's own** name for the binding the session runs over, never a value
/// read from the frame; `declared` is the declaration entity the proof arrived
/// with — the `hello` root at the initiator's leg, the `authenticate` params at
/// the responder's. A verifier that passed the wrong declaration would refuse
/// every conformant peer, and one that skipped the check would accept a
/// handshake whose declarations a party on the path had rewritten.
// ⛔ **Nine parameters, deliberately, and this is the one place in the tree
// where that count is the point.** Each is an expectation §4.6 gives a job —
// `role` defeats reflection, `binding` defeats replay, `peer_id` defeats a
// claim by another key, `our_channel` is K-1, `declared` is K-2 — and *"a
// verifier that checks two of three still passes every positive vector and
// every negative vector for the two it kept."* Collapsing them into an
// expectations struct would reintroduce exactly what this signature forbids: a
// construction with a field left at its default, which is the `hello.timestamp`
// shape (`AGENTS.md`). The lint is right in general and wrong here.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    envelope: &Envelope,
    proof_entity: &Entity,
    expected_role: SessionRole,
    expected_peer_id: &str,
    our_binding: &[u8],
    public_key: &[u8],
    key_type: KeyType,
    our_channel: &str,
    declared: &Entity,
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
            "session-proof.binding is not this session's binding value — a proof from \
             another session (§4.6 step 1)",
        ));
    }

    // ── K-1 — the proof names the binding it ran on ───────────────────────
    //
    // ⛔ **ABSENCE IS REFUSED ON EVERY BINDING, SECURE OR NOT `[MUST]`** (§4.6
    // step 1, as folded: *"A proof with no `channel` or no `declarations` fails
    // this step, on every binding (0.8.3.27)"*; `0.8.3.29` §1.1 throws the
    // switch). The `is_secure(our_channel)` guard this arm carried was F113's
    // *emit first, enforce second* transition — a peer built to the landed text
    // sent no `channel`, and over a secure binding that was still conformant.
    // It no longer is, and the guard is **deleted** rather than inverted.
    //
    // ⚠ **Both arms are `401 authentication_failed`, which is step 1's code and
    // not step 4's.** An absent declared member of the *proof* is not the
    // EXECUTE's structure: §4.6 step 1 names this failure itself, and §4.7
    // orders steps 4–7 (§4.6 step 0) ahead of it, so this call site sits after
    // them and the ordering is unchanged by the switch.
    //
    // ⚠ **Compared against OUR OWN channel name**, for the same reason the
    // binding value is: a name read from the frame is a name the sender chose.
    match proof.channel.as_deref() {
        Some(named) if named != our_channel => {
            return Err(ProtocolError::AuthenticationFailed(
                "session-proof.channel names a channel binding other than the one this \
                 session runs over (K-1, §4.6 step 1)",
            ));
        }
        None => {
            return Err(ProtocolError::AuthenticationFailed(
                "session-proof.channel is absent — a proof with no `channel` fails §4.6 \
                 step 1 on every binding, secure or not (K-1, 0.8.3.27)",
            ));
        }
        _ => {}
    }

    // ── K-2 — the proof covers the declarations it arrived with ───────────
    //
    // ⛔ **This is what deletes §4.6's *"It signs no declaration"*.** Until it,
    // `protocols`, `hash_formats`, `key_types`, `skew_ms` and `once_max_ms`
    // were protected by C-1 alone. Same two-step trigger as K-1 above.
    //
    // ⚠ **`declarations_hash` recomputes from type and data** — see its note on
    // why the carried `content_hash` is not the value to compare.
    match proof.declarations {
        Some(named) if named != declarations_hash(declared)? => {
            return Err(ProtocolError::AuthenticationFailed(
                "session-proof.declarations is not the content hash of the declaration \
                 this proof arrived with — the declarations were altered after it was \
                 made (K-2, §4.6 step 1)",
            ));
        }
        None => {
            return Err(ProtocolError::AuthenticationFailed(
                "session-proof.declarations is absent — a proof with no `declarations` \
                 fails §4.6 step 1 on every binding, so `protocols`, `hash_formats`, \
                 `key_types`, `skew_ms` and `once_max_ms` rest on nothing (K-2, 0.8.3.27)",
            ));
        }
        _ => {}
    }

    // ── §4.6 step 2: proof of possession ──────────────────────────────────
    // "An **absent** signature and an **invalid** one are both 401
    // `authentication_failed`" — one code, two inputs, deliberately.
    //
    // `signer` MUST be the content hash of the identity built from
    // `{public_key, key_type}` (§4.6 step 2). Built here from the components
    // the caller supplied, through the ONE derivation function §4.5a item 4
    // requires — `peer_entity_from_components_with_key_type`, which pins the
    // floor itself.
    let peer_entity = peer_entity_from_components_with_key_type(public_key, key_type)
        .map_err(|_| ProtocolError::AuthenticationFailed("public_key is not valid for key_type"))?;
    let identity_hash = peer_entity.content_hash;

    // ⛔ **ANY signature over the proof BY THE PRESENTED IDENTITY that
    // verifies suffices `[MUST]`** — F159's rule, at a site arch's four does
    // not name (`0.8.3.29`).
    //
    // ⭐ **This is the handshake, so it is the cheapest place the attack
    // runs.** The lookup was by **target alone**: one signature over the proof
    // by anybody, planted in `included`, made an honest `authenticate` fail
    // the signer comparison and answer `401 authentication_failed` — before
    // any session exists, from any party on the path over a binding that is
    // not secure, and `plain` is exactly such a binding. F159's four sites all
    // sit behind an established session; this one does not.
    //
    // ⚠ **It is also why the *order* here had to change.** The identity is now
    // derived first and the signature sought by it, so there is no step at
    // which a stranger's signature is the subject. The three refusals
    // (`public_key` invalid for `key_type`, no verifying signature) stay one
    // code, as §4.6 step 2 requires — the collapse is in the specification,
    // not a shortcut taken here.
    let verified = entity_handler::any_signature_verifies(
        envelope.included.values(),
        &proof_entity.content_hash,
        &identity_hash,
        &entity_types::PeerData::from_entity(&peer_entity).map_err(|_| {
            ProtocolError::AuthenticationFailed("public_key is not valid for key_type")
        })?,
    );
    if !verified {
        return Err(ProtocolError::AuthenticationFailed(
            "no signature over the session proof by the presented identity verifies \
             (§4.6 step 2)",
        ));
    }

    Ok(VerifiedProof {
        proof,
        identity_hash,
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

    /// The binding value for a test. Any 32 bytes: this module never computes
    /// one.
    fn binding(seed: u8) -> Vec<u8> {
        vec![seed; 32]
    }

    /// The channel binding every row here runs over unless it says otherwise.
    const ECS: &str = crate::channel::CHANNEL_ECS;

    /// A declaration entity for K-2 — a `hello` carrying `protocols`, so a row
    /// that alters a declaration has something to alter.
    ///
    /// ⚠ **Deterministic**, because the proof is authored over this value and
    /// verified against a freshly built one: a nondeterministic fixture would
    /// make every K-2 row fail for the wrong reason.
    fn declared(protocols: &[&str]) -> Entity {
        Entity::new_with_format(
            entity_types::TYPE_HELLO,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("protocols"),
                entity_ecf::Value::Array(protocols.iter().map(|p| entity_ecf::text(*p)).collect()),
            )])),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .unwrap()
    }

    fn hello() -> Entity {
        declared(&["entity-core/1.0"])
    }

    /// A proof-data fixture whose K-1 and K-2 members are set, for the rows
    /// that build the data rather than calling [`author`].
    fn proof_data(role: SessionRole, peer_id: &str, binding: Vec<u8>) -> SessionProofData {
        SessionProofData {
            role,
            peer_id: peer_id.to_string(),
            binding,
            channel: Some(ECS.to_string()),
            declarations: Some(declarations_hash(&hello()).unwrap()),
        }
    }

    /// Build the envelope shape §4.6 enumerates: the three `included` members
    /// keyed by content hash, rooted at the declaration the proof covers.
    fn envelope_with(peer: Entity, proof: Entity, sig: Entity) -> (Envelope, Entity) {
        let mut env = Envelope::new(hello());
        for e in [peer, proof.clone(), sig] {
            env.included.insert(e.content_hash, e);
        }
        (env, proof)
    }

    #[test]
    fn a_proof_round_trips_through_its_entity() {
        let p = proof_data(SessionRole::Responder, "2KZFresponder", binding(7));
        let e = p.to_entity().unwrap();
        assert_eq!(e.entity_type, TYPE_SESSION_PROOF);
        assert_eq!(SessionProofData::from_entity(&e).unwrap(), p);
    }

    /// ⛔ **The proof is authored at the floor whatever the process home is.**
    /// §4.5a item 1b — and the signature targets this content hash, so a
    /// home-format proof would be signed under a hash no counterparty computes.
    #[test]
    fn the_proof_is_authored_at_the_floor_even_on_a_sha384_home() {
        let p = proof_data(SessionRole::Initiator, "2KZFinit", binding(1));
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
            let (peer, proof, sig) = author(&kp, role, &h, ECS, &hello()).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);

            let v = verify(
                &env,
                &proof,
                role,
                kp.peer_id().as_str(),
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
                ECS,
                &hello(),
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
            let (peer, proof, sig) =
                author(&kp, SessionRole::Responder, &h, ECS, &hello()).unwrap();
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
                ECS,
                &hello(),
            )
            .expect_err("a reflected proof must not verify");
            assert!(
                matches!(e, ProtocolError::AuthenticationFailed(_)),
                "role is a 401 authentication_failed, not structure: {e:?}"
            );
        }

        // 2. REPLAY ONTO ANOTHER SESSION — a genuine proof from a different `h`.
        {
            let (peer, proof, sig) =
                author(&kp, SessionRole::Initiator, &other_h, ECS, &hello()).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);
            let e = verify(
                &env,
                &proof,
                SessionRole::Initiator,
                kp.peer_id().as_str(),
                &h, // our own session's h, which is not the one signed
                &kp.public_key_bytes(),
                kp.key_type(),
                ECS,
                &hello(),
            )
            .expect_err("a proof from another session must not verify");
            assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
        }

        // 3. CLAIMED BY ANOTHER KEY — a correctly signed, correctly bound proof
        //    naming a `peer_id` that is not the one being authenticated.
        {
            let (peer, proof, sig) =
                author(&kp, SessionRole::Initiator, &h, ECS, &hello()).unwrap();
            let (env, proof) = envelope_with(peer, proof, sig);
            let e = verify(
                &env,
                &proof,
                SessionRole::Initiator,
                "2KZFsomebodyelse",
                &h,
                &kp.public_key_bytes(),
                kp.key_type(),
                ECS,
                &hello(),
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
            let (peer, proof, _sig) =
                author(&kp, SessionRole::Responder, &h, ECS, &hello()).unwrap();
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
                ECS,
                &hello(),
            )
            .expect_err("an absent signature must not verify");
            assert!(matches!(e, ProtocolError::AuthenticationFailed(_)), "{e:?}");
        }

        // Invalid: the right shape over the wrong bytes. Signed by a second
        // key, so `signer` is also wrong — which is the realistic shape.
        {
            let other = keypair();
            let (_peer, proof, _sig) =
                author(&kp, SessionRole::Responder, &h, ECS, &hello()).unwrap();
            let (other_peer, _p2, _s2) =
                author(&other, SessionRole::Responder, &h, ECS, &hello()).unwrap();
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
                ECS,
                &hello(),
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
        let (peer, proof, _sig) = author(&kp, SessionRole::Initiator, &h, ECS, &hello()).unwrap();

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
            ECS,
            &hello(),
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

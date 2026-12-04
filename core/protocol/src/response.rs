//! Response builders for EXECUTE_RESPONSE entities.

use std::collections::HashMap;

use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_types::{TYPE_ERROR, TYPE_EXECUTE_RESPONSE};

use crate::ProtocolError;

/// Build an EXECUTE_RESPONSE envelope (§3.3).
///
/// The `result` field contains the result entity inline (as a CBOR map),
/// and the entity is also included in the envelope's `included` map.
pub fn build_execute_response(
    request_id: &str,
    status: u32,
    result_entity: Entity,
) -> Result<Envelope, ProtocolError> {
    build_execute_response_with_included(request_id, status, result_entity, HashMap::new())
}

/// Build an EXECUTE_RESPONSE envelope with extra included entities.
///
/// Like `build_execute_response`, but also includes additional entities
/// in the envelope (e.g., version entities referenced by hash in a log result).
pub fn build_execute_response_with_included(
    request_id: &str,
    status: u32,
    result_entity: Entity,
    extra_included: HashMap<Hash, Entity>,
) -> Result<Envelope, ProtocolError> {
    build_execute_response_full(request_id, status, result_entity, extra_included, None)
}

/// Build an EXECUTE_RESPONSE envelope carrying the durability verdict field
/// (EXTENSION-DURABILITY §5). `durability_cbor`, when `Some`, is the CBOR-
/// encoded value of the durability field — a bare map of
/// `{requested, applied, committed?, max_available?, reason?}`, NOT a
/// `{type, data, content_hash}` entity wrapper. That wire convention
/// matches the other typed-struct fields (`deliver_to` / `bounds`) and is
/// what the cross-impl validator decodes. When `None`, the response is
/// shaped exactly as before (durability-unaware consumers are unaffected).
pub fn build_execute_response_full(
    request_id: &str,
    status: u32,
    result_entity: Entity,
    extra_included: HashMap<Hash, Entity>,
    durability_cbor: Option<Vec<u8>>,
) -> Result<Envelope, ProtocolError> {
    // Encode the result entity as an inline CBOR map for the result field.
    let result_encoded = entity_wire::encode_entity(&result_entity);

    // Build EXECUTE_RESPONSE data manually to embed raw entity bytes.
    // ECF key ordering (by encoded key byte length, then lexicographic of the
    // encoded key bytes):
    //   "result"     (6 chars) -> 7 encoded bytes
    //   "status"     (6 chars) -> 7 encoded bytes   ("result" < "status" lex)
    //   "durability" (10 chars) -> 11 encoded bytes
    //   "request_id" (10 chars) -> 11 encoded bytes ("durability" < "request_id")
    let mut data = Vec::new();
    if durability_cbor.is_some() {
        data.push(0xA4); // map(4)
    } else {
        data.push(0xA3); // map(3)
    }

    // "result" — inline entity map
    entity_ecf::encode_cbor_text(&mut data, "result");
    data.extend_from_slice(&result_encoded);

    // "status" — integer
    entity_ecf::encode_cbor_text(&mut data, "status");
    entity_ecf::encode_cbor_uint(&mut data, status as u64);

    // "durability" — bare CBOR map (NOT entity-wrapped), EXTENSION-DURABILITY §5
    if let Some(dur_bytes) = &durability_cbor {
        entity_ecf::encode_cbor_text(&mut data, "durability");
        data.extend_from_slice(dur_bytes);
    }

    // "request_id" — text
    entity_ecf::encode_cbor_text(&mut data, "request_id");
    entity_ecf::encode_cbor_text(&mut data, request_id);

    let response_entity = Entity::new(TYPE_EXECUTE_RESPONSE, data)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    let mut envelope = Envelope::new(response_entity);
    envelope.include(result_entity);
    for (_, entity) in extra_included {
        envelope.include(entity);
    }

    Ok(envelope)
}

/// Build an error response envelope.
pub fn build_error_response(
    request_id: &str,
    status: u32,
    code: &str,
    message: &str,
) -> Result<Envelope, ProtocolError> {
    build_error_response_with_marker(request_id, status, code, message, None)
}

/// Build an error response envelope, optionally including the receiver-side
/// chain-error marker hash (EXTENSION-CONTINUATION v1.20 §3.10.4 mirror
/// pointer). The hash is included in `ErrorData.rejected_marker` so the
/// sender can bind a `lost`-variant mirror referencing the receiver's
/// `rejected`-variant marker. Additive optional field — callers/parsers
/// without it produce/consume valid envelopes.
pub fn build_error_response_with_marker(
    request_id: &str,
    status: u32,
    code: &str,
    message: &str,
    rejected_marker: Option<entity_hash::Hash>,
) -> Result<Envelope, ProtocolError> {
    // ECF key ordering: keys are sorted by encoded-key byte length, then
    // lexicographic. `code` (5) and `message` (8) come first; `rejected_marker`
    // (17) is last. `entity_ecf::to_ecf` handles the sort, so we can list
    // fields in any order here.
    let mut fields = vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ];
    if let Some(h) = rejected_marker {
        fields.push((
            entity_ecf::text("rejected_marker"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    let error_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));

    let error_entity =
        Entity::new(TYPE_ERROR, error_data).map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    build_execute_response(request_id, status, error_entity)
}

/// Extract `ErrorData.rejected_marker` from a parsed error result entity
/// (EXTENSION-CONTINUATION v1.20 §3.10.4 mirror pointer). Returns `None`
/// when the entity is not a `system/protocol/error` or the field is absent.
/// Senders inspect this on 403 responses to bind a mirroring `lost`-variant
/// chain-error marker per §3.10.2 cap-rejection mirror.
pub fn extract_rejected_marker(error_entity: &Entity) -> Option<entity_hash::Hash> {
    if error_entity.entity_type != TYPE_ERROR {
        return None;
    }
    let v: ciborium::Value = ciborium::from_reader(error_entity.data.as_slice()).ok()?;
    let map = v.as_map()?;
    for (k, val) in map {
        if k.as_text() == Some("rejected_marker") {
            if let ciborium::Value::Bytes(bytes) = val {
                return entity_hash::Hash::from_bytes(bytes).ok();
            }
        }
    }
    None
}

/// Parse an EXECUTE_RESPONSE envelope, extracting request_id, status, and result entity.
pub fn parse_execute_response(envelope: &Envelope) -> Result<ParsedResponse, ProtocolError> {
    if envelope.root.entity_type != TYPE_EXECUTE_RESPONSE {
        return Err(ProtocolError::Invalid(format!(
            "expected {}, got {}",
            TYPE_EXECUTE_RESPONSE, envelope.root.entity_type
        )));
    }

    let value: ciborium::Value = ciborium::from_reader(envelope.root.data.as_slice())
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("response data must be a map".into()))?;

    let mut request_id = None;
    let mut status = None;
    let mut durability = None;
    let mut request = None;

    for (k, v) in map {
        match k.as_text() {
            Some("request_id") => request_id = v.as_text().map(|s| s.to_string()),
            // §3a's `request` — the content hash of the EXECUTE answered
            // (carried-request DRAFT 3). Read here as well as by
            // `extract_response_request`, so a consumer holding a parsed
            // response does not have to go back to the root for it.
            Some("request") => request = v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()),
            Some("status") => status = v.as_integer().and_then(|i| u32::try_from(i).ok()),
            // `result` is handled OUTSIDE this loop, from the raw slice —
            // see below. An entity's `data` cannot come through a decoded
            // `Value` (§5.4).
            // EXTENSION-DURABILITY §5 — optional durability verdict. Bare
            // CBOR map of {requested, applied, committed?, max_available?,
            // reason?} (NOT an entity wrapper, same convention as
            // `deliver_to`/`bounds`).
            Some("durability") => {
                durability = Some(v.clone());
            }
            _ => {}
        }
    }

    // ⛔ **`result` comes from the RAW SLICE, never from the decoded `Value`.**
    // The scalars above (`request_id`, `status`) survive a decode; an entity's
    // `data` does not. This used to route through `decode_entity_from_value`,
    // which rebuilt `data` with `ciborium::into_writer` while keeping the
    // wire's `content_hash` — so a result entity whose bytes our own codec
    // would not have authored came back **self-inconsistent**, and the defect
    // surfaced downstream as `hash_mismatch` *about the entity* rather than as
    // the byte rewrite it was. This is the read half of
    // `build_execute_response_full`, which has always spliced with
    // `encode_entity`; the two were asymmetric and only the write half was
    // right. Measured by `core/peer`'s
    // `a_non_canonical_entity_survives_extract_then_merge_to_a_second_peer`.
    let result_entity = match entity_wire::cbor_map_field_raw(&envelope.root.data, "result") {
        // A bare CBOR null `result` is the 202-accepted async ack shape Go
        // emits (`make202Response` → `Result: []byte{0xf6}`), with no
        // `{type,data,content_hash}` wrapper. Rust emits its own 202 as a
        // `primitive/null` *entity* (`peer::connection::build_202_response`),
        // so a same-side round-trip never exercised the bare-null form — a
        // cross-impl gap that stranded Go's 202 ack in the reader. Tolerate it
        // (Postel / MUST-ignore spirit). Root-caused in the 2026-07-19 go↔rust
        // null-result validation run.
        Some([0xf6]) => Some(null_result_entity()),
        Some(raw) => Some(
            entity_wire::decode_entity(raw).map_err(|e| ProtocolError::Invalid(e.to_string()))?,
        ),
        None => None,
    };

    // PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §2 dispatch-surface
    // result-equivalence: a handler returning a `system/envelope` (or any
    // shape that bundles supporting entities) places them in
    // envelope.included. The remote-dispatch surface MUST preserve that
    // subtree so the consumer reading the result back sees what the
    // external caller would have seen.
    let included: std::collections::HashMap<entity_hash::Hash, Entity> = envelope
        .included
        .iter()
        .map(|(h, e)| (*h, e.clone()))
        .collect();

    Ok(ParsedResponse {
        request_id: request_id.ok_or(ProtocolError::MissingField("request_id"))?,
        status: status.ok_or(ProtocolError::MissingField("status"))?,
        result: result_entity.ok_or(ProtocolError::MissingField("result"))?,
        durability,
        included,
        request,
        root_content_hash: envelope.root.content_hash,
    })
}

/// The canonical "no result" payload for a 202-accepted async ack: a
/// `primitive/null` entity wrapping CBOR null. This is exactly what
/// `peer::connection::build_202_response` emits, so mapping an inbound bare
/// CBOR null `result` (Go's `make202Response` shape) to this entity makes
/// the two implementations' 202 acks equivalent on the read path.
fn null_result_entity() -> Entity {
    // 0xf6 = CBOR null. `Entity::new` computes the content hash.
    Entity::new("primitive/null", vec![0xf6]).expect("primitive/null is a valid entity")
}

/// Best-effort extract just the `request_id` from an EXECUTE_RESPONSE
/// envelope, independent of whether `status`/`result` parse. The multiplexed
/// reader uses this to fast-fail the matching in-flight request when a frame
/// is otherwise unparseable — rather than dropping the frame and stranding
/// the caller until its full request timeout. Returns `None` when the root
/// is not an EXECUTE_RESPONSE or `request_id` is absent/non-text.
pub fn extract_response_request_id(envelope: &Envelope) -> Option<String> {
    if envelope.root.entity_type != TYPE_EXECUTE_RESPONSE {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(envelope.root.data.as_slice()).ok()?;
    let map = value.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("request_id") {
            return v.as_text().map(|s| s.to_string());
        }
    }
    None
}

/// A parsed EXECUTE_RESPONSE.
pub struct ParsedResponse {
    pub request_id: String,
    pub status: u32,
    pub result: Entity,
    /// The durability verdict (EXTENSION-DURABILITY §5), present only when the
    /// request carried a durability marker. The value is the bare CBOR map
    /// `{requested, applied, committed?, max_available?, reason?}` — the
    /// same wire convention used for `deliver_to` and `bounds`.
    pub durability: Option<ciborium::Value>,
    /// Envelope `included` entities. PROPOSAL-CROSS-IMPL-STANDARDIZATION-
    /// CATCHUP §2: preserved on remote dispatch so the consumer reading the
    /// result back sees what an external caller would have seen.
    pub included: std::collections::HashMap<entity_hash::Hash, Entity>,
    /// **§3a's `request`** — the content hash of the EXECUTE this response
    /// answers (carried-request DRAFT 3). `None` in the two excepted cases:
    /// §4.11's uncorrelated refusal, and a refusal of a root that did not
    /// decode, which carries `request_id` alone (F114).
    pub request: Option<entity_hash::Hash>,
    /// The content hash of the EXECUTE_RESPONSE **root** entity this was parsed
    /// from. Retained for one reason: §6.5 ingestion MUST NOT bind a signature
    /// whose `target` is the envelope's own root (0.8.3.18), and the ingest call
    /// on the response surface needs the value to apply that rule. Without it
    /// the response carrier silently keeps the behaviour the revision forbids,
    /// because the root is consumed by this parse and nothing downstream can
    /// re-derive it (`data` does not survive a decode — see `result` above).
    pub root_content_hash: entity_hash::Hash,
}

// ===========================================================================
// §3a — every response is signed by its responder and names its request
// (carried-request proposal DRAFT 3 §3a, ruled 2026-10-15)
// ===========================================================================

/// ⛔ **The ONE place a response gains `request` and its signature.**
///
/// > *"Every EXECUTE_RESPONSE is signed by its responder `[MUST]`, with a
/// > `system/signature` over the response's content hash in `included`, found
/// > by target-matching exactly as an EXECUTE's is, and **carries `request`**,
/// > the content hash of the EXECUTE it answers."*
///
/// ⭐ **Why this closes a gap every version has had.** No response was ever
/// signed: before `0.8.3.26` a party on the path could alter one, and since
/// `0.8.3.26` only the channel prevents it. A response is *"the only statement
/// on the wire that claims an origin and verifies by nothing of its own"* — so
/// over a binding that is not secure it had no integrity at all, and over a
/// secure one an attacker who broke the channel could forge answers as well as
/// read them.
///
/// ⛔ **ONE CHOKE POINT, BECAUSE THE BYPASSES ARE THE DEFECT.** go built §3a
/// at its dispatcher and then found **five** refusals that never went through
/// it — its `503 session_closing` and four the connection reader builds itself
/// — each of which a `plain` caller discards, turning every one into a wait run
/// out to its deadline. Our equivalents are listed at the call sites in
/// `core/peer`, and `every_response_this_peer_sends_is_signed.rs` is the sweep.
///
/// `request` is `None` in **exactly two cases** and nowhere else (F112, F114):
/// §4.11's uncorrelated refusal, which answers a frame nothing could be read
/// from, and a pre-admission refusal of a root that did not decode, which
/// carries `request_id` alone.
///
/// ⚠ **The root is RE-AUTHORED, so the hash the signature targets is the one
/// the caller recomputes.** `result`'s bytes are spliced from the raw slice and
/// never re-encoded — an entity's `data` does not survive a decode (§5.4), and
/// this file's own read half records what happened the last time one did.
pub fn sign_response(
    keypair: &entity_crypto::IdentityKeypair,
    identity_hash: Hash,
    envelope: Envelope,
    request: Option<Hash>,
) -> Result<Envelope, ProtocolError> {
    if envelope.root.entity_type != TYPE_EXECUTE_RESPONSE {
        // Not a response: the responder's first frame is a `hello`, which
        // carries its own signature over its own proof (§4.6). Returned
        // unchanged rather than refused, so this function can sit on a path
        // that carries both.
        return Ok(envelope);
    }
    // ⛔ **THE SIGNED HASH IS RECOMPUTED HERE, IN BOTH ARMS `[MUST]`** (§7.3 /
    // S-11: *"a signer is never handed a bare hash: it obtains the entity,
    // decodes it, recomputes its content hash, checks its type, and decides
    // from the decoded fields"*). The `Some` arm recomputes by construction —
    // it re-authors the root — and the `None` arm would otherwise sign the
    // `content_hash` **field of the envelope it was handed**, which is the
    // oracle shape even when every caller today is this process.
    //
    // ⚠ **`signing_oracle.rs` caught this**, and it is the reason the gate
    // exists: the function read as safe, every caller was in-tree, and the
    // signed value was still a number someone else put in a struct.
    let with_request = match request {
        Some(h) => reauthor_response_with_request(&envelope.root, h)?,
        None => Entity::new_with_format(
            &envelope.root.entity_type,
            envelope.root.data.clone(),
            envelope.root.content_hash.algorithm,
        )
        .map_err(|e| ProtocolError::Invalid(e.to_string()))?,
    };

    let signature = keypair.sign(&with_request.content_hash.to_bytes());
    let sig_entity = entity_types::SignatureData {
        target: with_request.content_hash,
        signer: identity_hash,
        algorithm: keypair.key_type().label().to_string(),
        signature,
    }
    .to_entity()
    .map_err(|e| ProtocolError::Invalid(e.to_string()))?;

    let mut out = Envelope::new(with_request);
    for (_, e) in envelope.included {
        out.include(e);
    }
    out.include(sig_entity);
    Ok(out)
}

/// Rebuild a response root with `request` set, preserving every other member
/// byte-for-byte.
///
/// ⚠ **The ECF key order is computed, not guessed**: keys sort by encoded-key
/// byte length then lexicographically, which puts `request` (8 encoded bytes)
/// after `result` and `status` (7 each) and before `durability` and
/// `request_id` (11 each). Getting it wrong would produce non-canonical ECF
/// that every counterpart refuses at the decode boundary.
fn reauthor_response_with_request(root: &Entity, request: Hash) -> Result<Entity, ProtocolError> {
    let value: ciborium::Value = ciborium::from_reader(root.data.as_slice())
        .map_err(|e| ProtocolError::Invalid(format!("response does not decode: {e}")))?;
    let map = value
        .as_map()
        .ok_or_else(|| ProtocolError::Invalid("response data must be a map".into()))?;

    let mut request_id = None;
    let mut status = None;
    for (k, v) in map {
        match k.as_text() {
            Some("request_id") => request_id = v.as_text().map(|s| s.to_string()),
            Some("status") => status = v.as_integer().and_then(|i| u64::try_from(i).ok()),
            _ => {}
        }
    }
    let request_id = request_id.ok_or(ProtocolError::MissingField("request_id"))?;
    let status = status.ok_or(ProtocolError::MissingField("status"))?;
    // Raw slices: `result` is an entity and `durability` is a bare map, and
    // neither survives a decode intact.
    let result_raw = entity_wire::cbor_map_field_raw(&root.data, "result")
        .ok_or(ProtocolError::MissingField("result"))?;
    let durability_raw = entity_wire::cbor_map_field_raw(&root.data, "durability");

    let mut data = Vec::new();
    let n = 4 + usize::from(durability_raw.is_some());
    data.push(0xA0 | (n as u8)); // map(n), n ≤ 5 so the header is one byte

    entity_ecf::encode_cbor_text(&mut data, "result");
    data.extend_from_slice(result_raw);
    entity_ecf::encode_cbor_text(&mut data, "status");
    entity_ecf::encode_cbor_uint(&mut data, status);
    entity_ecf::encode_cbor_text(&mut data, "request");
    entity_ecf::encode_cbor_bstr(&mut data, &request.to_bytes());
    if let Some(dur) = durability_raw {
        entity_ecf::encode_cbor_text(&mut data, "durability");
        data.extend_from_slice(dur);
    }
    entity_ecf::encode_cbor_text(&mut data, "request_id");
    entity_ecf::encode_cbor_text(&mut data, &request_id);

    // ⛔ **Authored under the SAME format the response already had**, not the
    // process home: `Entity::new` reads the home, and this function re-authors
    // a frame that may be an `authenticate` response at the floor (§4.5a item
    // 1b). The `0.8.3.24` defect shape, in a place that re-encodes.
    Entity::new_with_format(TYPE_EXECUTE_RESPONSE, data, root.content_hash.algorithm)
        .map_err(|e| ProtocolError::Invalid(e.to_string()))
}

/// Read `request` off a response root — the content hash of the EXECUTE it
/// answers (§3a). `None` when the member is absent.
pub fn extract_response_request(envelope: &Envelope) -> Option<Hash> {
    if envelope.root.entity_type != TYPE_EXECUTE_RESPONSE {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(envelope.root.data.as_slice()).ok()?;
    for (k, v) in value.as_map()? {
        if k.as_text() == Some("request") {
            return v.as_bytes().and_then(|b| Hash::from_bytes(b).ok());
        }
    }
    None
}

/// Why a response was discarded (§3a's caller test).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseRejection {
    /// Neither a responder signature nor `request` — discarded on **every**
    /// binding since the `0.8.3.29` switch (there is no longer a connection
    /// where §3a is not enforced).
    Unsigned,
    /// No signature over this response by the responder verifies.
    BadSignature,
    /// `request` names another request, or a request already answered.
    WrongRequest,
    /// ⛔ **Validly signed and naming NO request — which ends nothing**
    /// (carried-request DRAFT 6 §3a).
    ///
    /// A responder issues no name whenever it could not establish that the name
    /// identifies the envelope: a non-canonical envelope (F118), a root failing
    /// its hash, a mis-keyed `included` entry, no `type`, no `content_hash`
    /// (F119), a format it does not run, an undefined wrapper key (F121).
    ///
    /// ⛔ **A caller DISCARDS it. Renamed from `IdOnly` because the arm it was
    /// named for is deleted:** nothing is matched by `request_id` alone, since a
    /// `request_id` is bound to nothing the responder judged. Every one of the
    /// shapes above can be made from an honest request by anyone on the path, so
    /// honouring one lets them end a wait they could not answer (F120). It MAY
    /// still carry a `request_id` for the caller's record; nothing depends on it.
    NoName,
}

/// ⛔ **§3a's CALLER TEST `[MUST]`.**
///
/// > *"A caller accepts a response only when its signature verifies under the
/// > identity key of the peer the request was sent to, and its `request` is the
/// > content hash of a request the caller sent and has not had answered. A
/// > response that fails either test is discarded, and the request it claims to
/// > answer stays outstanding; at the request's deadline it fails as §6.12's
/// > `recv_timeout`."*
///
/// ⭐ **The last clause is the property, not the test**: *a forged response must
/// not be able to end a wait it could not answer.* A caller that treated a
/// failed check as a failed request would hand an on-path party exactly the
/// denial it was reaching for.
///
/// ⛔ **THE SWITCH IS THROWN AND THE OFF ARM IS GONE `[MUST]`** (`0.8.3.29`
/// §1.1, folding `0.8.3.27` §3.3). *"Every response is signed and names the
/// envelope it answers… A response that fails either is discarded."* There is
/// **no binding on which an unsigned, unnamed response is heard**, and
/// `require_signed` — the F113 *emit first, enforce second* parameter that
/// carried the secure-binding transition — is deleted rather than defaulted.
///
/// ⚠ **Deleted, not defaulted to `true`, and that distinction is the
/// enforcement point.** A parameter left in place with a safe default is a
/// parameter a future call site can pass `false` to; the type is what makes the
/// off arm unreachable (`AGENTS.md`: *a REQUIRED wire member is a non-`Option`
/// field, and the type is the enforcement point* — the same argument one layer
/// up). The wire break is deliberate: a peer at `0.8.3.26` does not
/// interoperate with this one.
///
/// ⚠ **A response carrying EITHER field was always held to BOTH.** What changes
/// is only the response carrying *neither*: it is now `Unsigned` everywhere.
pub fn verify_response(
    envelope: &Envelope,
    responder_identity: &Entity,
    request: Hash,
) -> Result<(), ResponseRejection> {
    let named = extract_response_request(envelope);
    let sigs: Vec<entity_types::SignatureData> = envelope
        .included
        .values()
        .filter(|e| e.entity_type == entity_entity::TYPE_SIGNATURE)
        .filter_map(|e| entity_types::SignatureData::from_entity(e).ok())
        .filter(|sd| sd.target == envelope.root.content_hash)
        .collect();

    if sigs.is_empty() && named.is_none() {
        return Err(ResponseRejection::Unsigned);
    }

    let peer = entity_types::PeerData::from_entity(responder_identity)
        .map_err(|_| ResponseRejection::BadSignature)?;
    let key_type = entity_crypto::KeyType::from_label(&peer.key_type)
        .map_err(|_| ResponseRejection::BadSignature)?;
    // ⚠ **EVERY signature whose target is the root is tried, not the first.** A
    // verifier that took the first would let the sender choose which one is
    // checked — the same defect C-5 closed on the session proof.
    let verified = sigs.iter().any(|sd| {
        sd.signer == responder_identity.content_hash
            && entity_crypto::verify_for_key_type(
                key_type,
                &peer.public_key,
                &envelope.root.content_hash.to_bytes(),
                &sd.signature,
            )
            .is_ok()
    });
    if !verified {
        return Err(ResponseRejection::BadSignature);
    }
    match named {
        None => Err(ResponseRejection::NoName),
        Some(h) if h != request => Err(ResponseRejection::WrongRequest),
        Some(_) => Ok(()),
    }
}

//! Length-prefixed framing and envelope codec.
//!
//! Wire format per Entity Core Protocol v7.9 §1.6, §3.1:
//! - Frame: 4-byte big-endian length prefix + CBOR payload
//! - Envelope: `{root: Entity, included: Map<Hash, Entity>}`
//! - Only two message types: EXECUTE and EXECUTE_RESPONSE

use std::collections::BTreeMap;

use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

mod canonical;
pub use canonical::require_canonical_ecf;

/// Whether `e` is a §4.10(d) nesting-depth refusal. Before establishment that
/// refusal ends the session with no byte whatever the frame (`-41-B` G1,
/// DRAFT 6), so a caller must tell it from every other decode failure.
pub fn is_nesting_bound_error(e: &WireError) -> bool {
    matches!(e, WireError::CborDecode(m) if m.starts_with(canonical::NESTING_BOUND_MSG))
}

/// Default maximum frame size: 16 MiB (spec recommendation).
pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Framing (§1.6)
// ---------------------------------------------------------------------------

/// Write a length-prefixed frame — **in ONE write** (§1.6).
///
/// ⛔ **The prefix and the payload go out in a single `write_all`, and that is
/// not a micro-optimisation.** Above a §4.0 session this function's writer is
/// [`entity_session`]'s stream adapter, where **one `poll_write` becomes one
/// transport message**. Two writes therefore produced two messages per frame,
/// the first carrying nothing but the four length bytes — so `authenticate`,
/// every EXECUTE and every response cost twice the messages they need, and the
/// responder's first frame arrived as a 4-byte message followed by its hello.
///
/// ⭐ **Found by `entity-core-go`'s `plain_hello_is_first_frame_in_the_clear`,
/// and findable nowhere else in this tree.** It is legal under §4.0's *"a `DATA`
/// body is bytes of the §1.6 frame stream"* — a frame may span messages — which
/// is exactly why no row of ours could fail: the reader reassembles by `len16`
/// and every same-side test passed. On `ecs` go cannot see it either (it
/// decrypts and reassembles before matching), and on `tls13` its check asserts
/// an *absence*. Only `plain`'s positive assertion — *the first message is a
/// `DATA` carrying the hello* — reads the granularity. ⚠ **A frame spanning
/// messages stays legal on receive and this function no longer produces one**;
/// `one_write_per_frame_so_one_transport_message_per_frame` is the row.
///
/// ⚠ **It costs one copy of the payload**, which is the right trade: the
/// alternative is a vectored write, and the session adapter above cannot
/// implement `poll_write_vectored` without framing knowledge it deliberately
/// does not have.
#[tracing::instrument(level = "debug", skip_all, fields(bytes = payload.len()))]
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), WireError> {
    let len = payload.len() as u32;
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(payload);
    writer.write_all(&framed).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a length-prefixed frame.
///
/// Returns the payload bytes. Enforces `max_frame_size` to bound memory allocation.
///
/// # A clean EOF and a truncated frame are different facts (§4.11, 0.8.2.25)
///
/// `read_exact` reports both as [`std::io::ErrorKind::UnexpectedEof`], and the
/// caller cannot tell them apart afterwards — the phase is only knowable here.
/// §4.11 gives them **opposite dispositions**: EOF at a frame boundary is an
/// ordinary disconnect and owes nothing, while a frame that started and did not
/// finish is a pre-admission refusal owing a coded `400 invalid_request`. So the
/// prefix is read a byte at a time up to the first one rather than with
/// `read_exact`: reading **zero** bytes is the boundary, reading one to three is
/// a truncated prefix. Everything past that point is
/// [`WireError::TruncatedFrame`].
#[tracing::instrument(level = "debug", skip_all, fields(bytes = tracing::field::Empty))]
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_size: u32,
) -> Result<Vec<u8>, WireError> {
    let mut len_buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        // `read` rather than `read_exact`: a 0 return is EOF, and at got == 0
        // that is the clean frame boundary the caller must NOT answer.
        let n = reader.read(&mut len_buf[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Err(WireError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "clean EOF at frame boundary",
                )));
            }
            return Err(WireError::TruncatedFrame {
                phase: "length prefix",
                read: got,
                expected: 4,
            });
        }
        got += n;
    }
    let len = u32::from_be_bytes(len_buf);
    if len > max_frame_size {
        return Err(WireError::FrameTooLarge {
            size: len,
            max: max_frame_size,
        });
    }
    let mut payload = vec![0u8; len as usize];
    let mut filled = 0usize;
    while filled < payload.len() {
        let n = reader.read(&mut payload[filled..]).await?;
        if n == 0 {
            return Err(WireError::TruncatedFrame {
                phase: "payload",
                read: filled,
                expected: payload.len(),
            });
        }
        filled += n;
    }
    tracing::Span::current().record("bytes", len);
    Ok(payload)
}

// ---------------------------------------------------------------------------
// Entity codec
// ---------------------------------------------------------------------------

/// Encode an entity to CBOR bytes: `{type, data, content_hash}`.
///
/// The `data` field is embedded as raw CBOR bytes (not re-encoded)
/// to preserve byte fidelity for hash verification.
pub fn encode_entity(entity: &Entity) -> Vec<u8> {
    // Build manually to embed data as raw CBOR bytes (no re-encoding).
    let mut output = Vec::new();

    // Map with 3 items
    output.push(0xA3);

    // ECF key ordering: by encoded key byte length, then lexicographic.
    // "data" (5 encoded bytes) < "type" (5 bytes) lex < "content_hash" (13 bytes)

    // "data" key + raw value
    entity_ecf::encode_cbor_text(&mut output, "data");
    output.extend_from_slice(&entity.data);

    // "type" key + value
    entity_ecf::encode_cbor_text(&mut output, "type");
    entity_ecf::encode_cbor_text(&mut output, &entity.entity_type);

    // "content_hash" key + value (33-byte bstr)
    entity_ecf::encode_cbor_text(&mut output, "content_hash");
    entity_ecf::encode_cbor_bstr(&mut output, &entity.content_hash.to_bytes());

    output
}

/// Decode an entity from CBOR bytes.
///
/// **Byte fidelity (TODO-WIRE-CODEC-FLOAT-FIX, ENTITY-CBOR-ENCODING §4.2).**
/// The `data` field is captured as its **raw on-wire CBOR bytes**, not
/// decoded into a `ciborium::Value` and re-encoded. Any decode+re-encode
/// cycle would route through whichever encoder ciborium ships and risk
/// differing from the sender's canonical (ECF) output on edge cases —
/// notably non-minimal float encodings, multi-sig cap entities, and
/// anywhere an integer/float distinction or map-key ordering matters.
/// The mirrored extraction in `decode_envelope` preserves the same
/// fidelity for the wrapping envelope's root / included entries.
pub fn decode_entity(data: &[u8]) -> Result<Entity, WireError> {
    let (major, count, head_size) = parse_cbor_head(data, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR map for entity, got major={major}"
        )));
    }

    let mut entity_type: Option<String> = None;
    let mut entity_data: Option<Vec<u8>> = None;
    let mut content_hash: Option<Hash> = None;

    let mut cursor = head_size;
    for _ in 0..count {
        let (key, after_key) = decode_cbor_text(data, cursor)?;
        let value_start = after_key;
        let value_end = cbor_item_end(data, value_start)?;
        match key {
            "type" => {
                let (s, _) = decode_cbor_text(data, value_start)?;
                entity_type = Some(s.to_string());
            }
            "data" => {
                // Raw byte slice — no decode+re-encode round-trip.
                entity_data = Some(data[value_start..value_end].to_vec());
            }
            "content_hash" => {
                let (bytes, _) = decode_cbor_bytes(data, value_start)?;
                content_hash = Some(hash_from_wire(bytes)?);
            }
            _ => {} // unknown keys are tolerated
        }
        cursor = value_end;
    }

    let entity_type =
        entity_type.ok_or_else(|| WireError::CborDecode("missing 'type' field".into()))?;
    let data = entity_data.ok_or_else(|| WireError::CborDecode("missing 'data' field".into()))?;
    let content_hash =
        content_hash.ok_or_else(|| WireError::CborDecode("missing 'content_hash' field".into()))?;

    Ok(Entity {
        entity_type,
        data,
        content_hash,
    })
}

/// ⛔ **THE ENTITY TEST, WITHOUT THE FORMAT CAUSE — §4.11's cause ladder needs
/// the two apart `[MUST]`** (`0.8.3.29` §4.11, §6.5; D-4, D-12).
///
/// §4.11's causes run **cause-major**: *"Each cause over EVERY entity or hash
/// before the next."* The entity test asks *is this an entity map with `type`,
/// `data` and `content_hash`*; the **format** cause asks *is every hash under a
/// format this peer runs, and does it decode at all*. [`decode_entity`] answers
/// both at once, in one pass per entity, so a frame whose first entry fails the
/// entity test and whose second carries an unsupported format was refused by
/// whichever came first in **map order** — which is the sender's choice, and
/// exactly what the cause ladder exists to remove.
///
/// Returns `(type, data, the content_hash's RAW BYTES)`. The caller judges the
/// bytes in the format pass.
fn entity_test_raw(data: &[u8]) -> Result<(String, Vec<u8>, Vec<u8>), WireError> {
    let (major, count, head_size) = parse_cbor_head(data, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR map for entity, got major={major}"
        )));
    }
    let mut entity_type: Option<String> = None;
    let mut entity_data: Option<Vec<u8>> = None;
    let mut hash_bytes: Option<Vec<u8>> = None;
    let mut cursor = head_size;
    for _ in 0..count {
        let (key, after_key) = decode_cbor_text(data, cursor)?;
        let value_start = after_key;
        let value_end = cbor_item_end(data, value_start)?;
        match key {
            "type" => {
                let (t, _) = decode_cbor_text(data, value_start)?;
                entity_type = Some(t.to_string());
            }
            // Raw byte slice — no decode+re-encode round-trip (§5.4).
            "data" => entity_data = Some(data[value_start..value_end].to_vec()),
            "content_hash" => {
                let (b, _) = decode_cbor_bytes(data, value_start)?;
                hash_bytes = Some(b.to_vec());
            }
            _ => {}
        }
        cursor = value_end;
    }
    Ok((
        entity_type.ok_or_else(|| WireError::CborDecode("missing 'type' field".into()))?,
        entity_data.ok_or_else(|| WireError::CborDecode("missing 'data' field".into()))?,
        hash_bytes.ok_or_else(|| WireError::CborDecode("missing 'content_hash' field".into()))?,
    ))
}

/// ⛔ **WITHIN THE FORMAT CAUSE, A MALFORMED HASH WINS `[MUST]`** (`0.8.3.29`
/// §4.11, D-12): *"any hash that does not decode, or is the wrong width for a
/// format the peer runs → `invalid_request`; otherwise →
/// `unsupported_content_hash_format`."*
///
/// ⭐ **So the cause has two sub-passes over all its hashes, not one per
/// hash.** A frame carrying a key of a format nobody runs **beside** a SHA-256
/// key of the wrong width must answer `invalid_request` whichever way the two
/// sort — which is go's `session_amend_d12_malformed_hash_wins` row, driven
/// both ways on every run.
///
/// `true` when these bytes are *malformed* rather than *a code we do not run*.
fn hash_is_malformed(bytes: &[u8]) -> bool {
    match Hash::from_bytes(bytes) {
        Ok(_) => false,
        // *A code we do not run* — not malformed. These are the second
        // sub-pass's, and `hash_from_wire` maps them to
        // `unsupported_content_hash_format`.
        Err(entity_hash::HashError::UnsupportedAlgorithm(_))
        | Err(entity_hash::HashError::ReservedFormat(_)) => false,
        // Everything else: truncated, a non-minimal varint, the format byte
        // alone, or the wrong digest width for a code we DO run.
        Err(_) => true,
    }
}

/// Parse a `system/hash` off the wire, **keeping the two dispositions apart**
/// (carried-request DRAFT 7 §6.3 `put` step 1; core §1.2, §7.3).
///
/// ⛔ **A format code this peer does not run and a hash that does not decode get
/// DIFFERENT codes, so they cannot share an error variant.**
///
/// | shape | code |
/// |---|---|
/// | a code we do not run — reserved, unallocated, earmarked at any width | `400 unsupported_content_hash_format` |
/// | bytes that do not decode — truncated varint, non-minimal varint, the format byte alone, a digest of the wrong length for a code we DO run | `400 invalid_request` |
///
/// ⚠ **A reserved code's width is an earmark, not a fact about the code**
/// (arch, ruling DRAFT 7 against keystone's caveat). `0x02` carrying a 32-byte
/// digest is `unsupported_content_hash_format` and **not** a length complaint:
/// `0x09` and `0x0A`–`0x1F` have no width at all, so a width check on a code we
/// do not run is a check against a number we are not entitled to assume. This is
/// §1.2's `peer_id` rule (`0.8.3.25`) on the hash axis — the same shape as
/// `key_type_is_allocated` vs `classify_form`.
///
/// ⭐ **Measured, not reasoned: this flattened to `CborDecode` until DRAFT 7, so
/// a reserved code was answered `400 invalid_request` at every frame ingress.**
/// `Hash::from_bytes` already told the two apart; the `map_err(|e| ...to_string())`
/// one line up threw the distinction away, which is why no test saw it — the
/// refusal was right about *that the frame is bad* and wrong about *which remedy
/// the sender has*. §4.11's rule is that a code in the right family is still the
/// wrong code.
fn hash_from_wire(bytes: &[u8]) -> Result<Hash, WireError> {
    Hash::from_bytes(bytes).map_err(|e| match e {
        // The two members of *"a code we do not run"*. `ReservedFormat` is
        // `0xFF`'s own arm; `UnsupportedAlgorithm` is every other code with no
        // digest length in our table, which is exactly *we do not run it*.
        entity_hash::HashError::UnsupportedAlgorithm(code) => {
            WireError::UnsupportedContentHashFormat {
                code: code as u32,
                detail: e.to_string(),
            }
        }
        entity_hash::HashError::ReservedFormat(code) => WireError::UnsupportedContentHashFormat {
            code: code as u32,
            detail: e.to_string(),
        },
        // Everything else is *these bytes are not a `system/hash`*, which is the
        // framing arm's `invalid_request`.
        other => WireError::CborDecode(other.to_string()),
    })
}

/// Decode an entity's `(type, data)` parts **without** requiring (or trusting)
/// a `content_hash` field. Unlike [`decode_entity`], this tolerates both the
/// 3-key authored form `{data, type, content_hash}` and the 2-key
/// hash-addressed form `{data, type}` that `CONTENT_GET` serves
/// (`ecf_for_hash`). Any `content_hash` present on the wire is ignored.
///
/// This is the parse half of host-bytes-distrust (V7 §1.2): a content consumer
/// that fetched bytes by hash MUST recompute `Hash::compute_format(type, data,
/// expected_format)` and compare against the requested hash — never read a
/// host-supplied `content_hash`. The recompute (which needs the expected hash's
/// format code) is the caller's responsibility; this returns the raw material.
/// `data` is captured as its on-wire CBOR slice for byte fidelity.
pub fn decode_entity_parts(data: &[u8]) -> Result<(String, Vec<u8>), WireError> {
    let (major, count, head_size) = parse_cbor_head(data, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR map for entity, got major={major}"
        )));
    }

    let mut entity_type: Option<String> = None;
    let mut entity_data: Option<Vec<u8>> = None;

    let mut cursor = head_size;
    for _ in 0..count {
        let (key, after_key) = decode_cbor_text(data, cursor)?;
        let value_start = after_key;
        let value_end = cbor_item_end(data, value_start)?;
        match key {
            "type" => {
                let (s, _) = decode_cbor_text(data, value_start)?;
                entity_type = Some(s.to_string());
            }
            "data" => {
                entity_data = Some(data[value_start..value_end].to_vec());
            }
            _ => {} // content_hash and unknown keys are tolerated and ignored
        }
        cursor = value_end;
    }

    let entity_type =
        entity_type.ok_or_else(|| WireError::CborDecode("missing 'type' field".into()))?;
    let entity_data =
        entity_data.ok_or_else(|| WireError::CborDecode("missing 'data' field".into()))?;
    Ok((entity_type, entity_data))
}

// ---------------------------------------------------------------------------
// Envelope codec (§3.1)
// ---------------------------------------------------------------------------

/// Encode an envelope to CBOR bytes.
pub fn encode_envelope(envelope: &Envelope) -> Vec<u8> {
    let mut output = Vec::new();

    if envelope.included.is_empty() {
        // Map with 1 item (root only, omit empty included)
        output.push(0xA1);
    } else {
        // Map with 2 items
        output.push(0xA2);

        // ECF key ordering: "root" (5 encoded bytes) before "included" (9 encoded bytes)
    }

    // "root" key + entity value
    entity_ecf::encode_cbor_text(&mut output, "root");
    let root_bytes = encode_entity(&envelope.root);
    output.extend_from_slice(&root_bytes);

    if !envelope.included.is_empty() {
        // "included" key + map value
        entity_ecf::encode_cbor_text(&mut output, "included");
        entity_ecf::encode_head(&mut output, 5 << 5, envelope.included.len() as u64);

        for (hash, entity) in &envelope.included {
            // Key: hash as CBOR bstr (33 bytes)
            entity_ecf::encode_cbor_bstr(&mut output, &hash.to_bytes());
            // Value: encoded entity
            let entity_bytes = encode_entity(entity);
            output.extend_from_slice(&entity_bytes);
        }
    }

    output
}

/// Decode a **frame's** envelope — the closed wrapper (§3.1, carried-request
/// DRAFT 7 F121).
///
/// Uses byte-slice extraction throughout — root and each included entity
/// are passed to `decode_entity` as their on-wire slice, preserving the
/// sender's `data`-field encoding. See `decode_entity` for the rationale.
///
/// ⛔ **THE WIRE WRAPPER IS CLOSED `[MUST]`, AND THAT IS WHAT MAKES ONE NAME ONE
/// ENVELOPE** (§3.1; ECF §5.3; ruled F121 at carried-request DRAFT 7,
/// `entity-core-protocol` `96de1da` §12d). The envelope map holds `root` and,
/// **only when it has entries**, `included`, and nothing else; the root and each
/// `included` value hold `type`, `data` and `content_hash`, and nothing else.
/// Anything else is `400 invalid_request` with **no `request`**, and a response
/// whose wrapper breaks it is discarded by the caller.
///
/// ⭐ **Why this is a security check and not hygiene.** `request` (§3a) is
/// SHA-256 over the hashes the envelope carries, so *"two envelopes with one
/// name are one envelope"* — which is false for a key no hash covers. A copy of
/// an honest request with one extra key beside `root` is a different envelope
/// that earns the honest one's name: a decoder that drops the key runs it and
/// answers under that name, and **anyone on the path can make one.** Keystone
/// built five such shapes against go and every one earned the honest name. This
/// tree decoded all of them `Ok` until DRAFT 7 — measured, in
/// `closed_wire_wrapper.rs`'s probe, not inferred.
///
/// ⚠ **MUST-ignore was the rejected alternative, and the reason is worth
/// keeping** (§12d): tolerating the key makes *"one name, one judgment"* a claim
/// about **every seat's decoder**, so one strict decoder anywhere re-opens F120
/// by sending a refusal under the honest request's name. Closed makes it a check
/// at the one site that issues the name, run by the party the name protects.
///
/// ⛔ **This closes the FRAME ONLY, and the distinction is normative, not a
/// convenience.** §2.10's open types govern the fields in `data`, *because the
/// content hash covers them*; the wrapper is framing, which no hash covers. A
/// `system/envelope` or `core/entity` held **inside** `data` is content and
/// stays open — that is [`decode_content_envelope`], which has exactly one
/// caller. **Do not route a content envelope through this function to get one
/// check**, and do not "simplify" the two into one: refusing an extra key on a
/// stored envelope is a conformance defect in the other direction, and arch
/// ruled the open-type question explicitly rather than leaving it to a reader.
///
/// ⚠ **Closed is the DEFAULT here on purpose.** A new frame ingress path that
/// forgets which decoder it wanted gets the closed one and is safe; the open one
/// has to be asked for by name. The inverse — an opt-in `decode_frame_envelope`
/// — is go's own HTTP-live trap, where one receive path skipped the whole-frame
/// check and named envelopes it never established.
pub fn decode_envelope(data: &[u8]) -> Result<Envelope, WireError> {
    decode_envelope_inner(data, WrapperPolicy::ClosedFrame)
}

/// [`decode_envelope`] for an envelope that is **content**, not a frame — the
/// wrapper stays **open** (§2.10).
///
/// ⛔ **One caller, named here so a second one has to argue for itself:**
/// `core/tree`'s `ingest_source_envelope`, where a `system/envelope` arrives
/// inside a `params` field and never crossed a frame boundary. Arch ruled this
/// case by name at DRAFT 7 §12d — *"an open-type value inside `data`, a
/// `system/envelope` included, stays open"* — so refusing an unknown key here
/// would be over-enforcement, and it would reject a merge the spec admits.
///
/// Everything else [`decode_envelope`] checks still runs: the whole-frame
/// canonical pass, and §3.1's key-binds-value refusal on each `included` entry.
/// **Only the closed-wrapper arm differs.**
pub fn decode_content_envelope(data: &[u8]) -> Result<Envelope, WireError> {
    decode_envelope_inner(data, WrapperPolicy::OpenContent)
}

/// Which §3.1 reading applies — see [`decode_envelope`] for why there are two.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WrapperPolicy {
    /// A frame's own wrapper: closed (§3.1, F121).
    ClosedFrame,
    /// An envelope carried inside `data`: open, as content is (§2.10).
    OpenContent,
}

/// The keys §3.1 defines for an entity map **directly in a frame's envelope**.
const ENTITY_WRAPPER_KEYS: [&str; 3] = ["content_hash", "data", "type"];

/// Refuse an entity map, directly in a frame's envelope, that carries a key
/// §3.1 does not define (F121, shapes ② and ③).
///
/// ⚠ **Checked HERE and not in [`decode_entity`], which has eighteen callers
/// that decode CONTENT** — a published-root manifest, a poll body, a `params`
/// entity, a stored entity. Closing `decode_entity` would close all of them and
/// refuse open-typed content, which is the ruling's other half. The closed rule
/// is about position: *directly in the frame's envelope*, which only this
/// function knows.
fn require_closed_entity_map(data: &[u8], what: &str) -> Result<(), WireError> {
    let (major, count, head_size) = parse_cbor_head(data, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR map for {what}, got major={major}"
        )));
    }
    let mut cursor = head_size;
    for _ in 0..count {
        // ⚠ **Keys are matched as TEXT, which is the match on their encoded
        // bytes** (go's relay: *"a byte string or an integer spelling `root` is
        // not `root`"*). `decode_cbor_text` refuses a bstr or integer key
        // outright, so a second spelling of a defined key cannot slip past as
        // "unknown" — it is refused one layer down.
        let (key, value_start) = decode_cbor_text(data, cursor)?;
        let value_end = cbor_item_end(data, value_start)?;
        if !ENTITY_WRAPPER_KEYS.contains(&key) {
            return Err(WireError::ClosedWrapper {
                location: what.to_string(),
                key: key.to_string(),
            });
        }
        cursor = value_end;
    }
    Ok(())
}

/// One `included` entry, after the entity test and before the format cause —
/// its key's raw bytes, its `{type, data}`, and its `content_hash`'s raw bytes.
///
/// ⚠ **The hashes are still BYTES here, deliberately**: the format cause has
/// not run, and typing them as a `Hash` would mean judging the cause inside the
/// entity test, which is the interleaving D-4 forbids.
struct IncludedEntry {
    key_bytes: Vec<u8>,
    entity_type: String,
    entity_data: Vec<u8>,
    hash_bytes: Vec<u8>,
}

/// ⛔ **THE RECEIVE BOUNDARY, CAUSE BY CAUSE — AND EACH CAUSE RUNS OVER EVERY
/// ENTITY AND HASH BEFORE THE NEXT ONE DOES `[MUST]`** (`0.8.3.29` §4.11,
/// §6.5; D-4, D-12).
///
/// ```text
/// size → framing → depth → non-canonical ECF → the wrapper
///      → the entity test → hash format → the root's binding
///      → the `included` key bindings
/// ```
///
/// ⛔ **CAUSE-MAJOR, NOT ENTRY-MAJOR, AND THAT IS THE WHOLE OF D-4.** §4.11 as
/// folded: *"Each cause over EVERY entity or hash before the next."* This
/// function used to run one pass **per `included` entry** — closed-wrapper,
/// entity test, hash format, key binding, then the next entry — so a frame
/// whose entry A fails the entity test and whose entry B is mis-keyed was
/// refused by whichever sorted first in the map. `included` is a `BTreeMap`
/// keyed by content hash, so *the sender chooses the order* by choosing what it
/// puts in the frame: **one input, two codes, and the attacker picks.** go
/// measured the same shape on itself and answered *"either, by map order"*.
///
/// ⚠ **The pass structure IS the enforcement point.** A comment claiming the
/// order, over a loop that interleaves the causes, is what was here: the old
/// body named §4.11 in four places and implemented none of its ordering.
///
/// ⚠ **`WrapperPolicy::OpenContent` skips only the wrapper cause** (§2.10, arch
/// DRAFT 7 §12d). Every other cause runs for content too — an envelope inside
/// `data` still owes the entity test, the format cause and its key bindings.
fn decode_envelope_inner(data: &[u8], policy: WrapperPolicy) -> Result<Envelope, WireError> {
    // ⭐ **The admission boundary** (`ENTITY-CORE-PROTOCOL` §1.11; ECF §9.2
    // item 1; 0.8.2.27, 0.8.3.23). One total pass over the raw frame, before
    // any field is interpreted, refusing every member of the non-canonical
    // class at every position — including the envelope map's own keys, which
    // the hand-rolled walk below never presents to `cbor_item_end` as a group.
    //
    // Installed HERE rather than at the four ingress call sites (TCP,
    // http-live, http-connection, relay-forwarder) because every one of them
    // reaches this function, and a check that has to be remembered four times
    // is a check with three ways to go missing. See `canonical.rs` for the
    // `invalid_request` / `non_canonical_ecf` split.
    require_canonical_ecf(data)?;

    let (major, count, head_size) = parse_cbor_head(data, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR map for envelope, got major={major}"
        )));
    }

    // ── The walk: EXTENTS ONLY, no cause judged ───────────────────────────
    //
    // Nothing here refuses anything a later cause owns. What it may refuse is
    // *framing* — a key that is not text, an item whose extent does not close
    // — which is the cause above every one of them.
    let mut root_extent: Option<(usize, usize)> = None;
    let mut included_extents: Vec<(Vec<u8>, usize, usize)> = Vec::new();
    let mut unknown_envelope_key: Option<String> = None;
    let mut empty_included = false;
    let mut cursor = head_size;
    for _ in 0..count {
        let (key, after_key) = decode_cbor_text(data, cursor)?;
        let value_start = after_key;
        let value_end = cbor_item_end(data, value_start)?;
        match key {
            "root" => root_extent = Some((value_start, value_end)),
            "included" => {
                let (inc_major, inc_count, inc_head) = parse_cbor_head(data, value_start)?;
                if inc_major != 5 {
                    return Err(WireError::CborDecode(format!(
                        "envelope.included must be a CBOR map, got major={inc_major}"
                    )));
                }
                empty_included = inc_count == 0;
                let mut inc_cursor = value_start + inc_head;
                for _ in 0..inc_count {
                    let (hash_bytes, after_hash) = decode_cbor_bytes(data, inc_cursor)?;
                    let entity_start = after_hash;
                    let entity_end = cbor_item_end(data, entity_start)?;
                    included_extents.push((hash_bytes.to_vec(), entity_start, entity_end));
                    inc_cursor = entity_end;
                }
            }
            // F121 shape ①: a key in the envelope map beside `root` and
            // `included`. Recorded, judged in the wrapper cause below.
            other => unknown_envelope_key = Some(other.to_string()),
        }
        cursor = value_end;
    }

    // ── CAUSE: the wrapper (§3.1; F121) ───────────────────────────────────
    //
    // ⛔ **The frame's wrapper is CLOSED; an envelope inside `data` stays
    // OPEN** — `decode_envelope` against `decode_content_envelope`, and
    // closing both is the over-enforcement direction of one ruling.
    if policy == WrapperPolicy::ClosedFrame {
        if let Some(key) = unknown_envelope_key {
            return Err(WireError::ClosedWrapper {
                location: "envelope".to_string(),
                key,
            });
        }
        // ⛔ **`included` is present only WITH ENTRIES** (arch, found while
        // ruling F121). `{root}` and `{root, included: {}}` are two envelopes
        // with one name — the name is computed from the root hash and the
        // `included` KEYS, and an empty map contributes none — so the empty
        // form is the F121 attack with no extra key needed at all.
        //
        // ⛔ **ARCH'S STATED REASON FOR THIS RULE IS FALSE, AND THE RULE IS
        // STILL RIGHT — do not repeat the reason** (F122, found at
        // `entity-core-py`; go carries it to arch as Q-4). §12d says *"no
        // request meets it honestly, since every request carries its author's
        // signature in `included`."* **It does not.** `renew`, `ping` and an
        // unauthenticated read have **no author** and so nothing to carry, and
        // this peer sends all three — each as `{root}`, with the key absent.
        //
        // ⭐ **The sound reason is one value, one encoding** — ECF's own
        // principle applied to the wrapper. *Absent* and *empty* are the same
        // fact, so the wire gets one spelling for it; that is the same rule
        // this tree already follows for an optional array
        // (`a_node_serving_no_reflection_omits_the_key_entirely`). It holds
        // whether or not any honest request has an `included` map to carry,
        // which is why it survives the false premise intact.
        //
        // ⚠ **Recorded because a wrong reason propagates further than a wrong
        // rule.** It was copied from §12d into this comment, two gate rows and
        // a packet draft before py's finding caught it; go's own relay
        // (`-16-d` §1) had already stated it correctly, and the relay was the
        // better source than the ruling it relayed.
        if empty_included {
            return Err(WireError::ClosedWrapper {
                location: "envelope".to_string(),
                key: "included (present and empty)".to_string(),
            });
        }
        if let Some((start, end)) = root_extent {
            require_closed_entity_map(&data[start..end], "envelope.root")?;
        }
        for (_, start, end) in &included_extents {
            require_closed_entity_map(&data[*start..*end], "envelope.included entry")?;
        }
    }

    // ── CAUSE: the entity test (§3.1, §6.3 put step 1) ────────────────────
    //
    // The root first, then every `included` value, and **no hash is judged
    // yet** — `entity_test_raw` hands back the `content_hash`'s raw bytes.
    let (root_start, root_end) =
        root_extent.ok_or_else(|| WireError::CborDecode("missing 'root' field".into()))?;
    let (root_type, root_data, root_hash_bytes) = entity_test_raw(&data[root_start..root_end])?;
    let mut entries: Vec<IncludedEntry> = Vec::with_capacity(included_extents.len());
    for (key_bytes, start, end) in included_extents {
        let (ty, d, h) = entity_test_raw(&data[start..end])?;
        entries.push(IncludedEntry {
            key_bytes,
            entity_type: ty,
            entity_data: d,
            hash_bytes: h,
        });
    }

    // ── CAUSE: hash format, malformed first (§1.2; D-12) ──────────────────
    //
    // ⛔ **Two sub-passes over EVERY hash in the frame, in this order**: the
    // root's `content_hash`, each `included` KEY (a key is a `system/hash`
    // too, and *"a `content_hash` **or key** under a format you do not run"* is
    // the same refusal), and each entry's own `content_hash`.
    //
    // ⚠ **Sub-pass 1 is malformed, sub-pass 2 is unsupported, and collapsing
    // them is D-12's defect**: a frame carrying a key of a format nobody runs
    // beside a SHA-256 key of the wrong width would answer by map order.
    let all_hash_bytes = || {
        std::iter::once(&root_hash_bytes)
            .chain(entries.iter().flat_map(|e| [&e.key_bytes, &e.hash_bytes]))
    };
    for bytes in all_hash_bytes() {
        if hash_is_malformed(bytes) {
            // Produces the `CborDecode` arm → `400 invalid_request`.
            hash_from_wire(bytes)?;
        }
    }
    for bytes in all_hash_bytes() {
        // Anything left that still fails is *a code we do not run* →
        // `400 unsupported_content_hash_format`.
        hash_from_wire(bytes)?;
    }
    let root_hash = hash_from_wire(&root_hash_bytes)?;

    // ── CAUSE: the root's binding (§6.5; §1.8) ────────────────────────────
    //
    // ⛔ **The root is the one hash in the frame nothing else binds** — an
    // `included` entry is bound by its key below, and a root has no key. §6.5
    // places *Validate root entity hash → 400 hash_mismatch* at the boundary,
    // before anything in the request is read.
    //
    // ⚠ **It used to be judged in `verify_request` (step 2), which is AFTER
    // member types — so a frame that failed both answered member types' `400
    // invalid_request` where the boundary owes `400 hash_mismatch`.** The
    // no-name half was already right (`established_envelope_name` recomputes
    // the root and returns `None`), so what was wrong was the code alone,
    // which is the axis a status-only row cannot see.
    //
    // ⚠ **`RootHashMismatch` is a NEW `WireError` variant, and that is a
    // breaking change** — this enum is matched exhaustively downstream
    // (`AGENTS.md`). It earns a variant rather than folding into
    // `IncludedKeyMismatch` because the two carry the same code and *different
    // diagnostics*, and because folding them would make a root failure read as
    // an `included` one in every log and every refusal message.
    let recomputed =
        Hash::compute_format(&root_type, &root_data, root_hash.algorithm).map_err(|e| {
            WireError::CborDecode(format!("root content_hash cannot be recomputed: {e}"))
        })?;
    if recomputed != root_hash {
        return Err(WireError::RootHashMismatch {
            claimed: root_hash.to_string(),
            actual: recomputed.to_string(),
        });
    }

    // ── CAUSE: every `included` key binds its value (§1.8 item 1) ─────────
    //
    // ⛔ **The key IS the hash of the value — an `included` map is
    // content-addressed, and every downstream consumer uses the KEY as the
    // address.** Bound for every entry, **referenced or not** (`0.8.3.27`):
    // a mis-keyed entry is `400 hash_mismatch` with no `request`, which is one
    // mechanism rather than two.
    //
    // The attack this closes: file the attacker's own `system/peer` entity
    // under a victim's identity hash and `verify_capability_chain` returns
    // `Ok(())` on a delegation the victim never signed — the attacker needs no
    // key and no identity entity of the victim's, only the victim's identity
    // *hash*, which is the public `grantee` of any capability it presents
    // (`core/protocol/tests/included_key_binding.rs` drives it end to end).
    //
    // Refused rather than silently re-keyed: re-keying turns a forged lookup
    // into a `MissingEntity` further downstream, which is fail-closed but
    // reports the wrong defect — and this boundary has a caller to answer.
    //
    // ⚠ Equality is over the WHOLE `Hash`, format byte included, so this also
    // refuses an entity addressed under one `content_hash_format` while
    // carrying another. That is the intended reading of §5.5's per-chain
    // format freeze; if a cross-format addressing case is ever legitimate it
    // must be spelled as its own field, not as a key that does not match its
    // value.
    let mut included: BTreeMap<Hash, Entity> = BTreeMap::new();
    for entry in entries {
        let key = hash_from_wire(&entry.key_bytes)?;
        let carried = hash_from_wire(&entry.hash_bytes)?;
        if key != carried {
            // Typed, not stringly — the caller has to tell this apart from
            // un-parseable bytes to answer it. See
            // `WireError::IncludedKeyMismatch`.
            return Err(WireError::IncludedKeyMismatch {
                key: key.to_string(),
                actual: carried.to_string(),
            });
        }
        included.insert(
            key,
            Entity {
                entity_type: entry.entity_type,
                data: entry.entity_data,
                content_hash: carried,
            },
        );
    }

    Ok(Envelope::with_included(
        Entity {
            entity_type: root_type,
            data: root_data,
            content_hash: root_hash,
        },
        included,
    ))
}

// ---------------------------------------------------------------------------
// The envelope's name (§3a, carried-request DRAFT 6)
// ---------------------------------------------------------------------------

/// ⛔ **THE NAME OF AN ENVELOPE — what a response's `request` member carries
/// `[MUST]`** (§3a, carried-request DRAFT 6 §12c, `entity-core-protocol`
/// `96de1da`).
///
/// > *"`request` is SHA-256 over the ECF encoding of one array: the root's
/// > `content_hash`, then every key of `included` in the envelope's own
/// > canonical order, as a `system/hash` under format code `0x00`."*
///
/// ⭐ **It hashes the HASHES, never the content.** That is the whole reason this
/// shape was chosen over DRAFT 5's withdrawn `envelope_hash`, which re-hashed
/// the whole envelope and so re-introduced the second pass over every message
/// that `0.8.1` removed as redundant. Cost here is one SHA-256 over a few dozen
/// bytes per entity, whatever the envelope's size.
///
/// ⚠ **Always `0x00` (SHA-256), whatever format the root is under.** The name is
/// not the root's hash and does not inherit its format; a `sha384` root still
/// gets a `sha256` name, and its 49-byte `content_hash` is simply a longer
/// element in the array.
///
/// ⚠ **The order is ECF §1.3's — encoded length, then bytewise — and it is
/// spelled out here rather than inherited from `Hash`'s `Ord`.** The two agree
/// today, because `Hash` orders by format code then digest and our two formats
/// (`0x00`/33 bytes, `0x01`/49 bytes) happen to sort the same way round. That is
/// a coincidence of the table, not the rule: a third format with a width that
/// does not sort with its code would silently produce a name no other seat
/// computes, and a wrong name is a wait that never ends rather than a test that
/// fails. So the rule is applied where the rule lives.
///
/// [`envelope_name`] is the one function **both the caller and the peer use** —
/// a second implementation of this is two names.
pub fn envelope_name_from_parts(root_hash: &Hash, included_keys: &[Hash]) -> Hash {
    let mut keys: Vec<Vec<u8>> = included_keys.iter().map(|h| h.to_cbor()).collect();
    // ECF §1.3: shorter encoding first, then bytewise over the encoded bytes.
    keys.sort_by(|a, b| {
        a.len()
            .cmp(&b.len())
            .then_with(|| a.as_slice().cmp(b.as_slice()))
    });

    let mut preimage = Vec::new();
    // ECF array head: major type 4, definite length, minimal argument.
    entity_ecf::encode_head(&mut preimage, 4 << 5, (keys.len() + 1) as u64);
    // The root's `content_hash` first, as the CBOR byte string it appears as in
    // the envelope — not re-derived, not re-formatted.
    preimage.extend_from_slice(&root_hash.to_cbor());
    for k in &keys {
        preimage.extend_from_slice(k);
    }

    Hash::sha256_over_bytes(&preimage)
}

/// [`envelope_name_from_parts`] for an envelope in hand.
pub fn envelope_name(envelope: &Envelope) -> Hash {
    let keys: Vec<Hash> = envelope.included.keys().copied().collect();
    envelope_name_from_parts(&envelope.root.content_hash, &keys)
}

/// ⛔ **THE NAME A RESPONDER MAY ISSUE — `Some` exactly when §3a's test holds,
/// `None` otherwise, and `None` MEANS THE REFUSAL ENDS NOTHING `[MUST]`**
/// (§3a, carried-request DRAFT 6).
///
/// > *"A responder names an envelope only when it has established that the name
/// > identifies it: the envelope is canonical ECF and well-formed (§3.1: no key
/// > beside the ones the wrapper defines), the root is an entity by
/// > `core/entity`'s test (§6.3 `put` step 1), and the root's `content_hash` and
/// > every `included` key bind to what they label, under a format the responder
/// > runs. … Anything short of it gets no `request`."*
///
/// ⭐ **Why a refusal with no name is the SAFE answer and not a worse one.**
/// Every shape that fails this test — a non-canonical envelope (F118), a root
/// failing its hash, a mis-keyed entry, no `type`, no `content_hash` (F119), an
/// unrun format, an undefined wrapper key (F121) — **can be made from an honest
/// request by anyone on the path.** If such a refusal carried the honest
/// request's name, the on-path party gets to end the caller's wait with a
/// `401`/`400` the caller then believes: *the caller reads refused for a request
/// that ran.* That is F120. The cost is named honestly in §12c: a broken sender
/// waits to its deadline instead of being told why. Only a broken sender, or an
/// attacker, ever meets it.
///
/// ⚠ **This REPLACES F117's rule, which this tree shipped one day earlier.**
/// DRAFT 4 said *"a root whose hash can be computed is named by that hash,
/// whatever it is refused for"*; DRAFT 6 withdraws it, because the root's hash
/// does not cover `included`, and `included` carries what decides the answer —
/// the author's signature and its capability chain. **Two envelopes with one
/// root can earn different answers**, so a name that is only the root's names
/// the wrong thing. The citation here is the draft and the ruling, never the
/// validator row that was green on the day.
///
/// ⚠ **Most of the test is already discharged by [`decode_envelope`]** — the
/// canonical pass, the closed wrapper, and each `included` key binding to its
/// entity. What is left, and what this function actually checks, is the root:
/// `put` step 1's entity test, and the root's own `content_hash` binding, which
/// nothing upstream verifies because a root has no key to bind it against.
pub fn established_envelope_name(envelope: &Envelope) -> Option<Hash> {
    let root = &envelope.root;

    // §6.3 `put` step 1: a non-empty text `type`. (`data` present and a
    // well-formed `content_hash` under a format we run are already structural
    // preconditions of holding an `Envelope` at all — `decode_entity` requires
    // both fields, and `hash_from_wire` has refused any format we do not run.)
    if root.entity_type.is_empty() {
        return None;
    }

    // ⛔ **The root's `content_hash` must BIND — recomputed, never read.** This
    // is the one hash in the envelope nothing upstream checks: an `included`
    // entry is bound by its key, and a root has no key. A root that fails its
    // own hash is `400 hash_mismatch` with no name, and reading the carried
    // field here would hand that shape the honest name — which is precisely the
    // case the rule exists for, and the one where carried and recomputed differ.
    let recomputed = Entity::new_with_format(
        &root.entity_type,
        root.data.clone(),
        root.content_hash.algorithm,
    )
    .ok()?
    .content_hash;
    if recomputed != root.content_hash {
        return None;
    }

    Some(envelope_name(envelope))
}

/// Decode **only** an envelope's `root` entity, ignoring `included` entirely.
///
/// For one caller and one purpose: answering a [`WireError::IncludedKeyMismatch`]
/// with a coded response instead of a silent drop. §5.2a's decode-boundary
/// corollary says such a peer answers `400 hash_mismatch`, and an answer needs
/// the `request_id`, which lives in the root — the part of a mis-keyed envelope
/// that is *not* in question.
///
/// ⚠ **Not an alternative decode path, and deliberately not `pub`-adjacent to
/// one.** The root it returns has been through no security pass: `content_hash`
/// is verbatim from the wire (§5.4 byte fidelity) and nothing here validates it.
/// The only field any caller may read from it is `request_id`, to address a
/// refusal. Using it to *dispatch* would re-open the hole
/// [`decode_envelope`] closes, one function over.
pub fn decode_envelope_root(data: &[u8]) -> Result<Entity, WireError> {
    let (major, count, head_size) = parse_cbor_head(data, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR map for envelope, got major={major}"
        )));
    }
    let mut cursor = head_size;
    for _ in 0..count {
        let (key, value_start) = decode_cbor_text(data, cursor)?;
        let value_end = cbor_item_end(data, value_start)?;
        if key == "root" {
            return decode_entity(&data[value_start..value_end]);
        }
        cursor = value_end;
    }
    Err(WireError::CborDecode("missing 'root' field".into()))
}

/// Extract the raw on-wire CBOR byte slice of `key`'s value from a top-level
/// CBOR map, without decoding the value.
///
/// Preserves byte fidelity for nested entities / opaque payloads carried as
/// map fields — e.g. GUIDE-CONFORMANCE §7a.2a in-band cap-passing, where the
/// reentry capability / granter / signature ride as entity-CBOR inside a
/// `primitive/any` params map and MUST round-trip without a decode+re-encode
/// cycle. Returns `None` if `data` is not a definite-length CBOR map, has a
/// non-text key, or does not contain `key`.
pub fn cbor_map_field_raw<'a>(data: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let (major, count, head_size) = parse_cbor_head(data, 0).ok()?;
    if major != 5 {
        return None;
    }
    let mut cursor = head_size;
    for _ in 0..count {
        let (k, after_key) = decode_cbor_text(data, cursor).ok()?;
        let value_start = after_key;
        let value_end = cbor_item_end(data, value_start).ok()?;
        if k == key {
            return Some(&data[value_start..value_end]);
        }
        cursor = value_end;
    }
    None
}

/// Split a definite-length CBOR **array** into the raw on-wire byte slice of
/// each element, without decoding any of them.
///
/// The array counterpart of [`cbor_map_field_raw`], and it exists for the same
/// reason: GUIDE-CONFORMANCE §7a.1's reentry carriers went **plural** at
/// `0.8.2.19` (`reentry_granters` / `reentry_cap_signatures` are arrays, the
/// single-granter case being an array of one), and each element is a nested
/// entity whose `data` must survive without a decode+re-encode cycle.
///
/// Returns `None` if `data` is not a definite-length CBOR array, or if any
/// element is malformed. An **empty** array yields `Some(vec![])` — absent and
/// empty are the same fact for an optional array, and the caller decides.
pub fn cbor_array_elements_raw(data: &[u8]) -> Option<Vec<&[u8]>> {
    let (major, count, head_size) = parse_cbor_head(data, 0).ok()?;
    if major != 4 {
        return None;
    }
    let mut out = Vec::with_capacity(count as usize);
    let mut cursor = head_size;
    for _ in 0..count {
        let end = cbor_item_end(data, cursor).ok()?;
        out.push(&data[cursor..end]);
        cursor = end;
    }
    Some(out)
}

/// Rebuild a definite-length CBOR **map** with one text-keyed field set to
/// `value` **verbatim**, copying every other entry's key and value as their
/// on-wire byte slices. Output is in ECF key order (encoded-key length, then
/// lexicographic), so a map assembled this way is byte-identical to `to_ecf`
/// over the same logical value — except that no value is ever re-encoded.
///
/// ⛔ **This is the write half of `cbor_map_field_raw`, and it exists because
/// `entity_ecf::Value` cannot hold raw bytes.** An entity's `data` is a CBOR
/// *item*, so inlining an entity inside another entity's data (`{content_hash,
/// data, type}`) through a `Value` tree means a decode+re-encode cycle on
/// `data` — which §5.4 forbids and which silently re-addresses any entity
/// whose bytes our own encoder would not have produced. go gets this for free
/// because its `Entity.Data` is `cbor.RawMessage`; in this tree the splice has
/// to be explicit, and this is the function that makes it one line.
///
/// Errors if `map_bytes` is not a definite-length CBOR map with text keys.
/// Setting a key that is absent inserts it; setting one that is present
/// replaces its value.
pub fn cbor_map_set_raw(map_bytes: &[u8], key: &str, value: &[u8]) -> Result<Vec<u8>, WireError> {
    let (major, count, head_size) = parse_cbor_head(map_bytes, 0)?;
    if major != 5 {
        return Err(WireError::CborDecode(format!(
            "cbor_map_set_raw: expected CBOR map, got major={major}"
        )));
    }

    // (encoded key bytes, value bytes) — keys stay encoded so the ECF sort
    // below is over exactly the bytes that will be emitted.
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count as usize + 1);
    let mut cursor = head_size;
    for _ in 0..count {
        let (k, after_key) = decode_cbor_text(map_bytes, cursor)?;
        let value_end = cbor_item_end(map_bytes, after_key)?;
        if k != key {
            entries.push((
                map_bytes[cursor..after_key].to_vec(),
                map_bytes[after_key..value_end].to_vec(),
            ));
        }
        cursor = value_end;
    }

    let mut encoded_key = Vec::new();
    entity_ecf::encode_cbor_text(&mut encoded_key, key);
    entries.push((encoded_key, value.to_vec()));

    entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut out = Vec::new();
    entity_ecf::encode_head(&mut out, 5 << 5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    Ok(out)
}

/// Read one **text** value out of a CBOR map by key, **structurally** — by
/// walking item extents and decoding nothing but the value asked for.
///
/// ⛔ **This exists because `§4.11`'s correlation field was being recovered
/// with a decoder the refused frame could defeat, and that turned a coded
/// refusal back into a silent drop.** `connection.rs` recovered the
/// `request_id` of a frame it was about to refuse by running
/// `ciborium::from_reader::<Value>` over the whole root `data`. For the frames
/// most in need of an answer that decode **fails** — an unassigned simple value
/// anywhere in the root, including deep inside `params.data`, is a ciborium
/// error (*"invalid type: simple, expected known simple value"*) — so
/// `request_id` came back empty, the refusal went out **uncorrelated**, and the
/// caller's correlation map never matched it. The caller then blocked to its own
/// §6.11(c) deadline, which is indistinguishable from a dropped frame.
///
/// ⚠ **Measured, not reasoned about.** `entity-core-go` saw this as a 20-second
/// timeout against our live peer with `0xE0` in a merge leaf
/// (`merge_p6_unassigned_simple_refused`, `ROUTING-2026-10-05-a-…` §2), and it
/// reproduced here on the first attempt: `undefined` recovered its id (ciborium
/// decodes `0xF7`) and `0xE0` did not. **The input that defeats the decoder is
/// exactly the input being refused** — a recovery path that shares the
/// decoder's failure modes is a recovery path that fails when it is needed.
///
/// So this reads extents, never values: a nested item it cannot interpret is
/// *skipped by length*, not parsed. Tags are still refused by
/// [`cbor_item_end`], and a malformed head still errors — those are genuinely
/// unrecoverable and §4.11's uncorrelated best-effort frame is the right answer
/// for them.
///
/// `None` means *no such key, or the key's value is not text* — never *"the
/// frame had something else in it I could not read."*
pub fn cbor_map_get_text(map_bytes: &[u8], key: &str) -> Option<String> {
    let (major, count, head_size) = parse_cbor_head(map_bytes, 0).ok()?;
    if major != 5 {
        return None;
    }
    let mut cursor = head_size;
    for _ in 0..count {
        // A non-text key is skipped by extent rather than failing the read:
        // ECF allows mixed-major-type map keys (§1.3), and a map carrying one
        // must not hide a `request_id` sitting beside it.
        let after_key = cbor_item_end(map_bytes, cursor).ok()?;
        let this_key = decode_cbor_text(map_bytes, cursor)
            .ok()
            .map(|(k, _)| k.to_string());
        let value_end = cbor_item_end(map_bytes, after_key).ok()?;
        if this_key.as_deref() == Some(key) {
            return decode_cbor_text(map_bytes, after_key)
                .ok()
                .map(|(v, _)| v.to_string());
        }
        cursor = value_end;
    }
    None
}

// ---------------------------------------------------------------------------
// CBOR byte-range walker (ENTITY-CBOR-ENCODING §4.2 — definite-length only)
// ---------------------------------------------------------------------------
//
// Minimal CBOR parser whose job is to locate item boundaries without
// decoding values. Lets us preserve raw byte ranges for `data` fields
// (and entity-shaped values inside envelopes) end-to-end. ECF mandates
// definite-length encodings throughout, so indefinite-length / reserved
// argument bytes are spec violations and surface as decode errors.

/// Parse a CBOR head at `offset`. Returns `(major_type, argument_value, head_size)`.
/// Errors on indefinite-length or reserved argument bytes (ECF requires definite).
fn parse_cbor_head(data: &[u8], offset: usize) -> Result<(u8, u64, usize), WireError> {
    if offset >= data.len() {
        return Err(WireError::CborDecode(
            "unexpected EOF parsing CBOR head".into(),
        ));
    }
    let first = data[offset];
    let major = first >> 5;
    let ai = first & 0x1F;
    let (value, head_size) = match ai {
        n @ 0..=23 => (n as u64, 1usize),
        24 => {
            if offset + 2 > data.len() {
                return Err(WireError::CborDecode("EOF reading CBOR u8 argument".into()));
            }
            (data[offset + 1] as u64, 2)
        }
        25 => {
            if offset + 3 > data.len() {
                return Err(WireError::CborDecode(
                    "EOF reading CBOR u16 argument".into(),
                ));
            }
            let mut b = [0u8; 2];
            b.copy_from_slice(&data[offset + 1..offset + 3]);
            (u16::from_be_bytes(b) as u64, 3)
        }
        26 => {
            if offset + 5 > data.len() {
                return Err(WireError::CborDecode(
                    "EOF reading CBOR u32 argument".into(),
                ));
            }
            let mut b = [0u8; 4];
            b.copy_from_slice(&data[offset + 1..offset + 5]);
            (u32::from_be_bytes(b) as u64, 5)
        }
        27 => {
            if offset + 9 > data.len() {
                return Err(WireError::CborDecode(
                    "EOF reading CBOR u64 argument".into(),
                ));
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[offset + 1..offset + 9]);
            (u64::from_be_bytes(b), 9)
        }
        _ => {
            return Err(WireError::CborDecode(format!(
                "CBOR additional-info {ai} (indefinite-length / reserved); ECF requires \
                 definite-length encoding per ENTITY-CBOR-ENCODING §4.2"
            )));
        }
    };
    Ok((major, value, head_size))
}

/// Return the end offset (exclusive) of the CBOR item starting at `offset`.
///
/// ⛔ **Depth-bounded, and that bound is a LIVENESS control that was missing**
/// (§4.10(d)'s depth bound, P-7; `0.8.3.24`). This walk is recursive and runs on
/// attacker-supplied bytes, so without a bound a frame that is a few tens of
/// kilobytes of nested array heads — one byte per level — overflows the stack
/// and **aborts the process**. Measured, not inferred: 50 000 levels in a
/// 50 007-byte frame, `signal: 6, SIGABRT`.
///
/// ⚠ **`require_canonical_ecf` already had this bound and that is exactly why
/// this one was missed — the sibling walker looked covered.** It bounds *its
/// own* walk at [`MAX_DEPTH`] and refuses the frame, correctly. But
/// [`decode_envelope_root`] deliberately **does not run** the canonical walk —
/// it is called on a frame that has *just been refused*, to recover the
/// `request_id` for §4.11's coded refusal — and it reaches this function. So
/// the pre-authentication path that **emits the refusal** was the one that
/// killed the process: refusing the frame correctly and then dying while
/// addressing the refusal. Two walkers, one bound, and the unbounded one sat
/// downstream of the bounded one's error path.
///
/// Same class as the remote DoS `entity-core-py` reported on a null-byte path
/// (`ROUTING-2026-10-01-b`): cheap to send, fatal to receive, reachable before
/// any handshake. P-7's wording is *"the depth bound at **every** walk"* and
/// this is what the word *every* is for.
fn cbor_item_end(data: &[u8], offset: usize) -> Result<usize, WireError> {
    cbor_item_end_at(data, offset, 0)
}

fn cbor_item_end_at(data: &[u8], offset: usize, depth: usize) -> Result<usize, WireError> {
    if depth > canonical::MAX_DEPTH {
        return Err(WireError::CborDecode(format!(
            "{} of {}",
            canonical::NESTING_BOUND_MSG,
            canonical::MAX_DEPTH
        )));
    }
    let (major, value, head_size) = parse_cbor_head(data, offset)?;
    if let Some(e) = canonical::container_too_deep(major, depth) {
        return Err(e);
    }
    let after_head = offset + head_size;
    match major {
        0 | 1 => Ok(after_head), // uint / negative integer — head only
        2 | 3 => {
            // bytes / text — head + N bytes payload
            let end = after_head
                .checked_add(value as usize)
                .ok_or_else(|| WireError::CborDecode("CBOR string/bytes length overflow".into()))?;
            if end > data.len() {
                return Err(WireError::CborDecode(
                    "CBOR string/bytes runs past end".into(),
                ));
            }
            Ok(end)
        }
        4 => {
            // array — head + N child items
            let mut cursor = after_head;
            for _ in 0..value {
                cursor = cbor_item_end_at(data, cursor, depth + 1)?;
            }
            Ok(cursor)
        }
        5 => {
            // map — head + 2N child items
            let mut cursor = after_head;
            for _ in 0..value {
                cursor = cbor_item_end_at(data, cursor, depth + 1)?; // key
                cursor = cbor_item_end_at(data, cursor, depth + 1)?; // value
            }
            Ok(cursor)
        }
        6 => {
            // ⛔ **The tag-policy refusal, and it lives HERE rather than at N
            // call sites** (`ENTITY-CBOR-ENCODING` §6.3; §4.11 arm (5a),
            // 0.8.2.26). §6.3: *"Implementations MUST reject any received
            // protocol frame containing a CBOR tag on a data field … Detection
            // is at decode time … covers any CBOR major-type-6 item appearing
            // anywhere within an entity's `data` field at any nesting depth …
            // MUST NOT silently strip tags, MUST NOT preserve them through
            // forwarding, and MUST NOT attempt to interpret them."*
            //
            // This arm used to `cbor_item_end(data, after_head)` — walk past
            // the tag head and carry on — which is *"preserve"*, one of the two
            // dispositions that sentence forbids. Before the §5.4 byte-fidelity
            // fix (`23513a0`) the other one applied instead: `to_ecf`'s
            // `Value::Tag(_, inner)` arm dropped the tag on the forward path,
            // which is *"silently strip"*. **The tree has been on one side or
            // the other of that MUST NOT the whole time, and the §5.4 fix moved
            // us from the first to the second without touching this file.**
            //
            // ⭐ **Why this function and not a scan in `decode_entity`.** Every
            // inbound decode in the peer — TCP, http-live, http-connection,
            // relay-forwarder — reaches `decode_envelope` / `decode_entity`,
            // and both resolve each field's extent through *this* function,
            // recursing to the bottom of `data` already. So the check is
            // structural, total over every nesting depth §6.3 names, and costs
            // **no additional traversal**: the walk was happening regardless,
            // and only the disposition of one arm changes. A scan bolted onto
            // `decode_entity` would be a second walk, would have to be repeated
            // at each ingress, and is the shape §1.8 calls out as the one that
            // cannot be reviewed at a single site.
            //
            // ⚠ **Detection is wider than §6.3's "data-field position", and
            // that is §6.3's own instruction, not a liberty:** *"The envelope
            // and entity-wrapper CBOR shapes are fixed maps and contain no
            // positions where a tag could legally be placed; any tag
            // encountered in those structures is a structurally invalid frame
            // rejected by ordinary decoder validation."* There is no position
            // in a protocol frame where a tag is legal, so a total refusal is
            // the rule, not a superset of it.
            Err(WireError::CborTag { offset })
        }
        7 => {
            // float / simple — head_size already includes the float payload
            // (ai 25 → +2 bytes, ai 26 → +4, ai 27 → +8, ai 0..=23 → 0).
            Ok(after_head)
        }
        _ => Err(WireError::CborDecode(format!(
            "unknown CBOR major type {major}"
        ))),
    }
}

/// Decode a CBOR text item at `offset`. Returns `(borrowed_str, end_offset)`.
fn decode_cbor_text(data: &[u8], offset: usize) -> Result<(&str, usize), WireError> {
    let (major, len, head_size) = parse_cbor_head(data, offset)?;
    if major != 3 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR text, got major={major}"
        )));
    }
    let start = offset + head_size;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| WireError::CborDecode("CBOR text length overflow".into()))?;
    if end > data.len() {
        return Err(WireError::CborDecode("CBOR text runs past end".into()));
    }
    let s = std::str::from_utf8(&data[start..end])
        .map_err(|e| WireError::CborDecode(format!("CBOR text invalid utf-8: {e}")))?;
    Ok((s, end))
}

/// Decode a CBOR byte-string item at `offset`. Returns `(borrowed_slice, end_offset)`.
fn decode_cbor_bytes(data: &[u8], offset: usize) -> Result<(&[u8], usize), WireError> {
    let (major, len, head_size) = parse_cbor_head(data, offset)?;
    if major != 2 {
        return Err(WireError::CborDecode(format!(
            "expected CBOR bytes, got major={major}"
        )));
    }
    let start = offset + head_size;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| WireError::CborDecode("CBOR bytes length overflow".into()))?;
    if end > data.len() {
        return Err(WireError::CborDecode("CBOR bytes runs past end".into()));
    }
    Ok((&data[start..end], end))
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("frame too large: {size} bytes (max {max})")]
    FrameTooLarge { size: u32, max: u32 },

    #[error("CBOR decode error: {0}")]
    CborDecode(String),

    /// An `included` entry filed under a hash that is not its own — §1.8's
    /// resolution-integrity refusal, taken at the decode boundary (0.8.2.23).
    ///
    /// ⛔ **Typed, and separate from [`WireError::CborDecode`], because the
    /// two get different answers.** Un-parseable bytes have no `request_id` to
    /// reply to and the frame is dropped; a mis-keyed envelope is *structurally
    /// fine* — the root decodes, the request_id is right there — so §4.1's
    /// *"every EXECUTE receives a response"* binds, and §5.2a names the answer:
    /// a peer refusing at the decode boundary answers **`400 hash_mismatch`**.
    /// Folding this into the generic decode error is what made our refusal
    /// silent: fail-closed, and indistinguishable from a lost frame.
    #[error("envelope.included entry is filed under a hash that is not its own: key {key} vs entity {actual}")]
    IncludedKeyMismatch { key: String, actual: String },

    /// ⛔ **The ROOT entity's `content_hash` does not bind its `{type, data}`
    /// — `400 hash_mismatch`, with NO `request`** (§6.5's *Validate root
    /// entity hash*; §1.8; `0.8.3.29`).
    ///
    /// ⛔ **Typed, and not folded into [`WireError::IncludedKeyMismatch`]
    /// even though both answer `hash_mismatch`.** The root is the one hash in
    /// a frame nothing else binds — an `included` entry is bound by its key,
    /// and a root has no key — so the two failures are different facts with
    /// different diagnostics, and folding them would make every log line and
    /// every refusal message about a broken root say *"included entry"*.
    ///
    /// ⚠ **A NEW VARIANT IS A BREAKING CHANGE HERE** (`AGENTS.md`:
    /// `WireError` is matched exhaustively downstream, so adding **or**
    /// renaming a variant is breaking, and being a bug fix does not make it
    /// additive). Taken deliberately: this cause belongs at the boundary, and
    /// before this it was judged in `verify_request` — i.e. **after member
    /// types** — so a frame failing both answered `400 invalid_request` where
    /// §6.5 owes `400 hash_mismatch`.
    #[error("root entity content_hash does not bind its {{type, data}}: claimed {claimed} vs actual {actual}")]
    RootHashMismatch { claimed: String, actual: String },

    /// A key in a **frame's** envelope wrapper that §3.1 does not define —
    /// `400 invalid_request`, with **no `request`** (F121, carried-request
    /// DRAFT 7).
    ///
    /// ⛔ **Typed, and separate from [`WireError::CborDecode`], even though both
    /// answer `invalid_request`.** The code is the same and the *fact* is not:
    /// these bytes decode as CBOR, are canonical ECF, and are refused by a
    /// framing rule. A gate test that could only assert the status could not
    /// tell this refusal from a truncated frame — and this is the refusal that
    /// holds the name's security property, so it is the one that must be
    /// assertable by reason rather than by status. Same argument as
    /// [`WireError::CborTag`] one variant down.
    ///
    /// `location` is `envelope`, `envelope.root` or `envelope.included entry`.
    #[error("frame envelope wrapper is closed (§3.1): {location} carries undefined key `{key}`")]
    ClosedWrapper { location: String, key: String },

    /// A `system/hash` under a format code this peer does not run — reserved,
    /// unallocated, or earmarked at any width. **`400
    /// unsupported_content_hash_format`** (core §1.2; carried-request DRAFT 7).
    ///
    /// ⛔ **Typed because the CODE differs, which is the whole point.** This
    /// flattened into [`WireError::CborDecode`] until DRAFT 7 and was therefore
    /// answered `400 invalid_request` at every frame ingress — the right family
    /// and the wrong remedy. See [`hash_from_wire`] for the table and for why a
    /// reserved code's earmarked width is not checked.
    #[error("unsupported content hash format code {code}: {detail}")]
    UnsupportedContentHashFormat { code: u32, detail: String },

    /// A CBOR **major-type-6 (tag)** item inside a protocol frame — the
    /// tag-policy refusal, `400 non_canonical_ecf`
    /// (`ENTITY-CBOR-ENCODING` §6.3; `ENTITY-CORE-PROTOCOL` §4.11 arm (5a),
    /// 0.8.2.26).
    ///
    /// ⛔ **Typed, and separate from [`WireError::CborDecode`], because
    /// `0.8.2.26` `DR-3` partitions the input those two used to share.** The
    /// framing arm is *bytes that do not decode at all* → `400
    /// invalid_request`. These bytes **do** decode — a tag is well-formed CBOR
    /// — and are refused by policy, so the code is §6.3's and the caller's
    /// remedy is *re-encode without the tag*, not *your frame is broken*.
    /// §4.11's own rule is that a code merely in the right family is still the
    /// wrong code, because the code selects the remedy.
    ///
    /// Both are **pre-admission refusals** and both owe a coded frame; the
    /// stream is synchronized either way here, so the close stays the peer's
    /// choice (this is never the `(a2)` truncated shape).
    #[error("CBOR tag (major type 6) at byte {offset}: tags are not part of ECF (ENTITY-CBOR-ENCODING §6.3)")]
    CborTag { offset: usize },

    /// A frame that **decodes as CBOR and is not canonical ECF** in some way
    /// other than a tag — `400 non_canonical_ecf` (`ENTITY-CORE-PROTOCOL`
    /// §1.11, §4.7; `ENTITY-CBOR-ENCODING` §9.2; 0.8.2.27, 0.8.3.23).
    ///
    /// The members: a non-minimal integer argument, an indefinite length,
    /// map keys out of §1.3 order, a duplicate map key, a non-shortest float.
    /// [`WireError::CborTag`] is the sixth and keeps its own variant (see
    /// `canonical.rs` for why).
    ///
    /// ⛔ **Separate from [`WireError::CborDecode`] for the reason `0.8.3.23`
    /// pins:** these bytes decode, so *re-encode canonically* is the caller's
    /// remedy and `invalid_request` would send them to fix a frame that is not
    /// broken. §9's `CORE-PREADMISSION-REFUSAL-1` arm (a1) no longer says
    /// non-canonical contents are `invalid_request`.
    ///
    /// `reason` is `&'static str` rather than a nested enum on purpose: it is a
    /// diagnostic for a human reading a log, and the **code** — which is what a
    /// peer observes — is the same for every member.
    #[error("non-canonical ECF at byte {offset}: {reason}")]
    NonCanonicalEcf { offset: usize, reason: &'static str },

    /// EOF arrived **part-way through a frame** — after at least one byte of
    /// the length prefix, or with fewer than `expected` payload bytes read.
    ///
    /// ⛔ **Typed, and separate from [`WireError::Io`], because §4.11 gives the
    /// two opposite dispositions** (0.8.2.25). A clean EOF *at a frame
    /// boundary* is an ordinary disconnect and nothing is owed. A frame that
    /// started and did not finish is the **framing population** of the
    /// pre-admission refusal class: the caller owes a coded `400
    /// invalid_request` before it closes. `read_exact` reports both as
    /// `UnexpectedEof`, so the distinction cannot be recovered by the caller
    /// and has to be made here, where the phase is known.
    ///
    /// The stream is **desynchronized** when this fires (the frame the prefix
    /// promised never arrived), which is why its disposition is *answer, then
    /// close* rather than the `continue` that [`WireError::CborDecode`] gets.
    #[error("truncated frame: EOF after {read} of {expected} bytes ({phase})")]
    TruncatedFrame {
        phase: &'static str,
        read: usize,
        expected: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entity(type_str: &str, data_str: &str) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::text(data_str));
        Entity::new(type_str, data).unwrap()
    }

    // --- cbor_map_set_raw (§5.4 byte fidelity) ---

    /// The value goes in **verbatim**, including byte sequences no ECF encoder
    /// emits. This is the property the whole function exists for: an entity's
    /// `data` is a CBOR item, and carrying it through `ciborium::Value`
    /// normalizes non-minimal integer and length encodings, folds
    /// indefinite-length items to definite, sorts map keys and drops tags.
    ///
    /// The fixture is a non-minimal uint (`0x18 0x01` for `1`) because the
    /// alternative — a value our own codec authors — makes the broken and the
    /// fixed implementation byte-identical and the assertion a tautology.
    #[test]
    fn map_set_raw_splices_bytes_our_own_encoder_cannot_emit() {
        let noncanonical = [0xa1u8, 0x61, 0x76, 0x18, 0x01]; // {"v": 1}, 1 written long
        let base = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("type"),
            entity_ecf::text("test/x"),
        )]));

        let out = cbor_map_set_raw(&base, "data", &noncanonical).unwrap();
        assert_eq!(
            cbor_map_field_raw(&out, "data"),
            Some(&noncanonical[..]),
            "the spliced value is the caller's bytes, not a re-encoding of them"
        );
        assert_eq!(
            cbor_map_field_raw(&out, "type"),
            cbor_map_field_raw(&base, "type"),
            "untouched fields keep their own byte slices too"
        );

        // Control: a round trip through `Value` would have changed it, which is
        // what makes the assertion above worth making.
        let v: ciborium::Value = ciborium::from_reader(&noncanonical[..]).unwrap();
        let mut reencoded = Vec::new();
        ciborium::into_writer(&v, &mut reencoded).unwrap();
        assert_ne!(
            reencoded,
            noncanonical.to_vec(),
            "fixture must be a value the codec cannot author, or this test is a tautology"
        );
    }

    // --- tag policy (ENTITY-CBOR-ENCODING §6.3; §4.11 arm (5a), 0.8.2.26) ---

    /// Every one of §6.3's positions, refused with the **typed** error the
    /// caller needs in order to answer `400 non_canonical_ecf` rather than
    /// `400 invalid_request`.
    ///
    /// The four fixtures are the cohort's own `tag_reject` corpus shapes
    /// (`cmd/wire-conformance`'s F30 set), re-pointed at the production decoder
    /// instead of at `is_canonical_ecf` — which is the whole finding: that
    /// validator carries a complete major-6 arm and has **zero callers on any
    /// protocol boundary**, so the corpus scored a function the peer never ran.
    ///
    /// ⚠ **The last row is the one that fails a shallow implementation.** A
    /// check at the top of `data` — the natural reading of *"a data-field
    /// position"*, and the cheap one given that `decode_entity` holds `data` as
    /// a single opaque slice — passes rows 1–3 and misses row 4. §6.3 says
    /// *"any nesting depth"* and means it.
    #[test]
    fn a_cbor_tag_is_refused_at_every_position_in_a_frame() {
        // {"a": 0("x")}  — tag at the top of a data field.
        let shallow = [0xa1u8, 0x61, b'a', 0xc0, 0x61, b'x'];
        // 0({})  — tag wrapping the whole item (the `d9d9f7` self-describe shape).
        let wrapper = [0xc0u8, 0xa0];
        // ["x", 0("y")]  — tag as a later array element.
        let in_array = [0x82u8, 0x61, b'x', 0xc0, 0x61, b'y'];
        // {"a": [{"b": 0("x")}]}  — depth 4.
        let deep = [0xa1u8, 0x61, b'a', 0x81, 0xa1, 0x61, b'b', 0xc0, 0x61, b'x'];

        for (label, bytes) in [
            ("shallow", &shallow[..]),
            ("wrapper", &wrapper[..]),
            ("in_array", &in_array[..]),
            ("deep", &deep[..]),
        ] {
            let err = cbor_item_end(bytes, 0).expect_err(label);
            assert!(
                matches!(err, WireError::CborTag { .. }),
                "{label}: a tag MUST surface as the TYPED CborTag — folded into \
                 `CborDecode` it becomes the framing arm's `invalid_request`, \
                 which is the pre-fix answer and the wrong remedy: got {err:?}"
            );
        }
    }

    /// The control, and it is the half that makes the rows above mean anything:
    /// **an untagged twin of each fixture still decodes.** A refusal that fires
    /// on every input is not a tag check, and this is the assertion that fails
    /// if the `6 =>` arm is ever widened to a neighbouring major type.
    #[test]
    fn the_untagged_twins_still_decode() {
        for (label, bytes) in [
            ("shallow", &[0xa1u8, 0x61, b'a', 0x61, b'x'][..]),
            ("wrapper", &[0xa0u8][..]),
            ("in_array", &[0x82u8, 0x61, b'x', 0x61, b'y'][..]),
            (
                "deep",
                &[0xa1u8, 0x61, b'a', 0x81, 0xa1, 0x61, b'b', 0x61, b'x'][..],
            ),
        ] {
            assert_eq!(
                cbor_item_end(bytes, 0).expect(label),
                bytes.len(),
                "{label}: the twin differs from its fixture in the tag head and \
                 nothing else, so it must decode whole"
            );
        }
    }

    /// The finding, recorded as a row rather than as prose: **a tagged entity
    /// used to decode**, so the peer admitted a frame `ENTITY-CBOR-ENCODING`
    /// §6.3 obliges it to refuse, and answered on the frame's merits.
    ///
    /// This is the test whose pre-fix state is the measurement. Restoring
    /// `6 => cbor_item_end(data, after_head)` turns the `expect_err` into a
    /// successful decode and reddens exactly this row plus the two above —
    /// **and nothing else in the 133-suite set**, which is the other half of
    /// the finding: no in-tree row anywhere drove a tag through the production
    /// decoder.
    #[test]
    fn a_tagged_entity_does_not_decode_and_the_untagged_one_does() {
        let mk = |inner: &[u8]| {
            let base = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("a"),
                entity_ecf::text("placeholder"),
            )]));
            let data = cbor_map_set_raw(&base, "a", inner).unwrap();
            encode_entity(&Entity::new("test/v1", data).unwrap())
        };

        assert!(
            matches!(
                decode_entity(&mk(&[0xc0, 0x61, b'x'])),
                Err(WireError::CborTag { .. })
            ),
            "§6.3: a tag inside `data` is a decode-time rejection condition"
        );
        assert!(
            decode_entity(&mk(&[0x61, b'x'])).is_ok(),
            "control: the same entity without the tag head is ordinary ECF"
        );
    }

    /// Output is in ECF key order regardless of where the set key sorts, so a
    /// map assembled this way is byte-identical to `to_ecf` over the same
    /// logical value. Checked against `to_ecf` itself on an all-canonical map.
    #[test]
    fn map_set_raw_emits_ecf_key_order() {
        let base = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("source_prefix"), entity_ecf::text("a/")),
            (
                entity_ecf::text("strategy"),
                entity_ecf::text("source-wins"),
            ),
            (entity_ecf::text("target_prefix"), entity_ecf::text("b/")),
        ]));
        let env = entity_ecf::to_ecf(&entity_ecf::text("envelope-stand-in"));
        let out = cbor_map_set_raw(&base, "source_envelope", &env).unwrap();

        let expected = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("source_envelope"),
                entity_ecf::text("envelope-stand-in"),
            ),
            (entity_ecf::text("source_prefix"), entity_ecf::text("a/")),
            (
                entity_ecf::text("strategy"),
                entity_ecf::text("source-wins"),
            ),
            (entity_ecf::text("target_prefix"), entity_ecf::text("b/")),
        ]));
        assert_eq!(out, expected);
    }

    /// Setting a key that is already present replaces it rather than emitting
    /// a duplicate — a duplicate key is not a CBOR map.
    #[test]
    fn map_set_raw_replaces_an_existing_key() {
        let base = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("a"), entity_ecf::text("old")),
            (entity_ecf::text("b"), entity_ecf::text("keep")),
        ]));
        let new_val = entity_ecf::to_ecf(&entity_ecf::text("new"));
        let out = cbor_map_set_raw(&base, "a", &new_val).unwrap();
        let decoded: ciborium::Value = ciborium::from_reader(out.as_slice()).unwrap();
        let map = decoded.as_map().unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(cbor_map_field_raw(&out, "a"), Some(&new_val[..]));
    }

    #[test]
    fn map_set_raw_refuses_a_non_map() {
        let arr = entity_ecf::to_ecf(&entity_ecf::Value::Array(vec![entity_ecf::text("x")]));
        assert!(cbor_map_set_raw(&arr, "k", b"\x01").is_err());
    }

    // --- Framing tests ---

    #[tokio::test]
    async fn test_frame_roundtrip() {
        let payload = b"hello world";
        let mut buf = Vec::new();
        write_frame(&mut buf, payload).await.unwrap();
        assert_eq!(buf.len(), 4 + payload.len());
        // First 4 bytes are big-endian length
        assert_eq!(&buf[..4], &(payload.len() as u32).to_be_bytes());

        let mut cursor = std::io::Cursor::new(buf);
        let read_back = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap();
        assert_eq!(read_back, payload);
    }

    #[tokio::test]
    async fn test_frame_empty_payload() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"").await.unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        let read_back = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap();
        assert!(read_back.is_empty());
    }

    #[tokio::test]
    async fn test_frame_too_large() {
        let mut buf = Vec::new();
        let big_payload = vec![0u8; 1000];
        write_frame(&mut buf, &big_payload).await.unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        let result = read_frame(&mut cursor, 100).await;
        assert!(matches!(result, Err(WireError::FrameTooLarge { .. })));
    }

    #[tokio::test]
    async fn test_multiple_frames() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"first").await.unwrap();
        write_frame(&mut buf, b"second").await.unwrap();

        let mut cursor = std::io::Cursor::new(buf);
        let f1 = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap();
        let f2 = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap();
        assert_eq!(f1, b"first");
        assert_eq!(f2, b"second");
    }

    // --- Entity codec tests ---

    #[test]
    fn test_entity_encode_decode() {
        let entity = make_entity("test/type", "hello");
        let encoded = encode_entity(&entity);
        let decoded = decode_entity(&encoded).unwrap();
        assert_eq!(decoded.entity_type, entity.entity_type);
        assert_eq!(decoded.content_hash, entity.content_hash);
    }

    #[test]
    fn test_entity_hash_preserved() {
        let entity = make_entity("test/type", "hello");
        let encoded = encode_entity(&entity);
        let decoded = decode_entity(&encoded).unwrap();
        // The decoded entity should validate (hash matches)
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn test_entity_encode_deterministic() {
        let entity = make_entity("test/type", "hello");
        let e1 = encode_entity(&entity);
        let e2 = encode_entity(&entity);
        assert_eq!(e1, e2);
    }

    // --- Byte-fidelity regression tests (TODO-WIRE-CODEC-FLOAT-FIX) ---
    //
    // These lock in that `decode_entity` / `decode_envelope` preserve the
    // sender's `data`-field bytes exactly — no ciborium round-trip on the
    // hashed payload. The earlier impl decoded `data` to a `ciborium::Value`
    // and re-encoded it, which differs from the ECF canonical form on
    // floats and on any future encoder divergence between Rust and other
    // impls. Cross-impl symptom: hashes computed by Go/Python over their
    // canonical encoding didn't validate after Rust's decode+re-encode.

    #[test]
    fn test_decode_entity_preserves_float_data_bytes() {
        // ECF Rule 4 / 4a (ENTITY-CBOR-ENCODING): shortest float encoding
        // preserving value; ±0.0, ±Inf, NaN canonicalized to float16.
        for v in [
            0.0_f64,
            -0.0,
            1.0,
            1.5,
            65504.0, // f16 max-normal
            1.1,     // not representable in f16/f32 — falls through to f64
            0.333333,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("v"),
                entity_ecf::Value::Float(v),
            )]));
            let entity = Entity::new("test/float", data).unwrap();
            let encoded = encode_entity(&entity);
            let decoded = decode_entity(&encoded).unwrap();
            assert_eq!(
                decoded.data, entity.data,
                "data bytes must round-trip exactly for float {v}"
            );
            assert!(
                decoded.validate().is_ok(),
                "content_hash must still validate after wire decode for float {v}"
            );
        }
    }

    #[test]
    fn test_decode_envelope_preserves_root_data_bytes() {
        // Same property on the envelope path — root entity's data bytes
        // must arrive untouched through decode_envelope.
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("v"),
            entity_ecf::Value::Float(1.5),
        )]));
        let root = Entity::new("test/float", data).unwrap();
        let envelope = Envelope::new(root.clone());
        let encoded = encode_envelope(&envelope);
        let decoded = decode_envelope(&encoded).unwrap();
        assert_eq!(decoded.root.data, root.data);
        assert!(decoded.root.validate().is_ok());
    }

    #[test]
    fn test_decode_envelope_preserves_included_data_bytes() {
        // Same property for included entries (load-bearing for the
        // cross-peer mirror recipe: include_payload + deref_included).
        let root = make_entity("test/root", "r");
        let payload_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("created_at"),
                entity_ecf::integer(1_700_000_000),
            ),
            (entity_ecf::text("ratio"), entity_ecf::Value::Float(1.5)),
        ]));
        let payload = Entity::new("test/cap", payload_data).unwrap();
        let payload_hash = payload.content_hash;
        let mut envelope = Envelope::new(root);
        envelope.include(payload.clone());
        let encoded = encode_envelope(&envelope);
        let decoded = decode_envelope(&encoded).unwrap();
        let decoded_payload = decoded
            .included
            .get(&payload_hash)
            .expect("included payload missing after decode");
        assert_eq!(decoded_payload.data, payload.data);
        assert!(decoded_payload.validate().is_ok());
    }

    // --- Envelope codec tests ---

    #[test]
    fn test_envelope_roundtrip_root_only() {
        let root = make_entity("test/root", "root data");
        let envelope = Envelope::new(root.clone());
        let encoded = encode_envelope(&envelope);
        let decoded = decode_envelope(&encoded).unwrap();
        assert_eq!(decoded.root.entity_type, "test/root");
        assert_eq!(decoded.root.content_hash, root.content_hash);
        assert!(decoded.included.is_empty());
    }

    #[test]
    fn test_envelope_roundtrip_with_included() {
        let root = make_entity("test/root", "root");
        let extra = make_entity("test/extra", "extra");
        let extra_hash = extra.content_hash;
        let mut envelope = Envelope::new(root);
        envelope.include(extra);
        let encoded = encode_envelope(&envelope);
        let decoded = decode_envelope(&encoded).unwrap();
        assert!(decoded.included.contains_key(&extra_hash));
        assert_eq!(decoded.included[&extra_hash].entity_type, "test/extra");
    }

    #[test]
    fn test_execute_response_result_is_inline_entity() {
        // Verify the result field in EXECUTE_RESPONSE data contains an inline
        // entity map, not just a content hash byte string.
        //
        // Build the response data the same way protocol::build_execute_response does:
        // result = inline entity, not hash reference.
        let result_entity = make_entity("system/protocol/connect/hello", "hello");
        let result_encoded = encode_entity(&result_entity);

        // Build response data with inline entity in result field
        let mut data = Vec::new();
        data.push(0xA3); // map(3)
                         // "result" (7 encoded bytes) < "status" (7) lex, then "request_id" (11)
                         // text(6) "result"
        data.extend_from_slice(&[0x66, b'r', b'e', b's', b'u', b'l', b't']);
        data.extend_from_slice(&result_encoded);
        // text(6) "status"
        data.extend_from_slice(&[0x66, b's', b't', b'a', b't', b'u', b's']);
        data.push(0x18);
        data.push(200); // uint 200
                        // text(10) "request_id"
        data.extend_from_slice(&[
            0x6A, b'r', b'e', b'q', b'u', b'e', b's', b't', b'_', b'i', b'd',
        ]);
        data.extend_from_slice(&[0x65, b'r', b'e', b'q', b'-', b'1']); // text(5) "req-1"

        let resp_entity = Entity::new("system/protocol/execute_response", data).unwrap();
        let mut envelope = Envelope::new(resp_entity);
        envelope.include(result_entity);

        let encoded = encode_envelope(&envelope);

        // Decode and check the result field is an inline entity map
        let v: ciborium::Value = ciborium::from_reader(encoded.as_slice()).unwrap();
        let top_map = v.as_map().expect("envelope must be a map");

        for (k, val) in top_map {
            if k.as_text() == Some("root") {
                let root_map = val.as_map().expect("root must be entity map");
                for (rk, rv) in root_map {
                    if rk.as_text() == Some("data") {
                        let resp_map = rv.as_map().expect("response data must be a map");
                        for (dk, dv) in resp_map {
                            if dk.as_text() == Some("result") {
                                assert!(
                                    dv.as_map().is_some(),
                                    "result must be an inline entity map, got: {:?}",
                                    dv
                                );
                                assert!(
                                    dv.as_bytes().is_none(),
                                    "result must NOT be a byte string (hash reference)"
                                );
                                let ent_map = dv.as_map().unwrap();
                                let keys: Vec<_> =
                                    ent_map.iter().filter_map(|(k, _)| k.as_text()).collect();
                                assert!(keys.contains(&"type"));
                                assert!(keys.contains(&"data"));
                                assert!(keys.contains(&"content_hash"));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_envelope_validate_after_decode() {
        let root = make_entity("test/root", "root");
        let extra = make_entity("test/extra", "extra");
        let mut envelope = Envelope::new(root);
        envelope.include(extra);
        let encoded = encode_envelope(&envelope);
        let decoded = decode_envelope(&encoded).unwrap();
        assert!(decoded.validate_all().is_ok());
    }

    // --- Full wire roundtrip ---

    #[tokio::test]
    async fn test_full_wire_roundtrip() {
        let root = make_entity("system/protocol/execute", "request");
        let sig = make_entity("system/signature", "sig");
        let mut envelope = Envelope::new(root.clone());
        envelope.include(sig);

        let payload = encode_envelope(&envelope);
        let mut buf = Vec::new();
        write_frame(&mut buf, &payload).await.unwrap();

        let mut cursor = std::io::Cursor::new(buf);
        let read_payload = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE)
            .await
            .unwrap();
        let decoded = decode_envelope(&read_payload).unwrap();

        assert_eq!(decoded.root.content_hash, root.content_hash);
        assert_eq!(decoded.included.len(), 1);
        assert!(decoded.validate_all().is_ok());
    }
}

#[cfg(test)]
mod ecs_offer_on_a_pre_session_listener {
    use super::*;

    /// ⛔ **A listener that does not implement `ecs` yet MUST refuse an `ecs`
    /// offer cleanly, and this is why it does.**
    ///
    /// `0.8.3.26` §4.3 rules that a bare `host:port` address means the `ecs`
    /// binding, and §4.0 says an `ecs` *responder* refuses a non-`ecs` stream at
    /// its first byte. **Nothing specifies the converse** — what a peer that has
    /// not built the session must do with an `ecs` offer — and for the
    /// transition window every `entity-core-rust` and `entity-core-py` peer is
    /// exactly that listener (our `ROUTING-2026-10-14-a-…` §5 `CH-R6`).
    ///
    /// An offer opens `"ECS" 0x01`, which this reader consumes as its 4-byte
    /// big-endian length prefix: `0x45435301` = **1,162,040,065 bytes, 1.16
    /// GB.** The bound is checked **before** the allocation, so the answer is
    /// `FrameTooLarge` and not a 1.16 GB `vec![0u8; len]`.
    ///
    /// ⚠ **The ORDER is the whole property, and it is one line apart in this
    /// function.** `len > max_frame_size` sits above `vec![0u8; len as usize]`;
    /// swapped, an unauthenticated peer dialing us with four bytes of a
    /// *conformant* handshake would be a pre-auth memory exhaustion. That makes
    /// this a positional rule, and `AGENTS.md`'s own lesson applies: *a rule
    /// whose correctness is a position in a sequence needs the position written
    /// down.*
    #[tokio::test]
    async fn an_ecs_offer_is_refused_as_an_oversized_frame_before_anything_is_allocated() {
        // Flight 1 as §4.0 specifies it: "ECS" 0x01, n = 1, then the suite name.
        const SUITE: &[u8] = b"Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256";
        let mut offer = Vec::new();
        offer.extend_from_slice(b"ECS");
        offer.push(0x01);
        offer.push(0x01);
        offer.push(SUITE.len() as u8);
        offer.extend_from_slice(SUITE);

        let claimed = u32::from_be_bytes([b'E', b'C', b'S', 0x01]);
        assert_eq!(
            claimed, 1_162_040_065,
            "the first four bytes of an offer read as this length; if the \
             constant moves, the bound below must still exceed nothing"
        );
        assert!(
            claimed > DEFAULT_MAX_FRAME_SIZE,
            "an `ecs` offer MUST read as larger than the frame bound, else a \
             pre-session listener would try to buffer 1.16 GB of suite names"
        );

        let mut cursor = std::io::Cursor::new(offer);
        match read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE).await {
            Err(WireError::FrameTooLarge { size, max }) => {
                assert_eq!(size, claimed);
                assert_eq!(max, DEFAULT_MAX_FRAME_SIZE);
            }
            other => panic!(
                "an `ecs` offer at a pre-session listener must be refused \
                 `FrameTooLarge` — cleanly, and before the allocation. Got {other:?}"
            ),
        }
    }
}

//! Content hash: `content_hash_format` varint + variable-length digest.
//!
//! Wire format: `varint(format_code) || digest` inside a CBOR byte string.
//! For the active tier (V7 §8.2) the format code is a single byte:
//! `0x00` ECFv1-SHA-256 (32-byte digest, 33-byte wire) and `0x01`
//! ECFv1-SHA-384 (48-byte digest, 49-byte wire). Hash input is
//! ECF-encoded `{data, type}` — only those two fields — identical across
//! formats; only the digest algorithm differs.
//!
//! **v7.69 unification.** [`Hash`] is the single production content-hash
//! type. It is a `Copy` value type backed by a fixed [`HASH_MAX_DIGEST_LEN`]
//! inline buffer with a logical `len`, so it stays usable as a `HashMap`
//! key and is passed by value throughout the crate DAG, the SDK, bindings,
//! and cap chains — while carrying any allocated `content_hash_format`.
//! This replaces the v7.67 Phase-1 split where a parallel fixed-shape
//! SHA-256 `Hash` coexisted with a `Vec`-backed `MultiHash`; the focused
//! migration the `MultiHash` module docstring anticipated (MATRIX-M3) is
//! this change. Per-connection format selection lands at the authoring
//! sites (V7 §4.5a); this type provides the format-aware compute, encode,
//! decode, and equality primitives those sites build on.

// `HashError::HashMismatch` inlines two full `Hash` values (each a
// 64-byte [`HASH_MAX_DIGEST_LEN`] buffer, sized for the reserved
// SHA-512 format), putting the Err variant past clippy's 128-byte
// `result_large_err` threshold. Hash errors are cold paths, and boxing
// (or shrinking the buffer) would trade the `Copy`-value design the
// v7.69 unification is built on for a lint budget — suppressed instead.
#![allow(clippy::result_large_err)]

use sha2::{Digest, Sha256, Sha384};
use thiserror::Error;

/// ECFv1-SHA-256 `content_hash_format` code (V7 §8.2 — Required floor).
pub const HASH_ALGORITHM_SHA256: u8 = 0x00;

/// ECFv1-SHA-384 `content_hash_format` code (V7 §8.2 — Validated, v7.67).
pub const HASH_ALGORITHM_SHA384: u8 = 0x01;

/// Reserved `content_hash_format` value (v7.67 §5.3): integer 255 (`0xFF`)
/// SHALL NOT be allocated; decoders MUST reject it.
pub const HASH_ALGORITHM_RESERVED_FF: u8 = 0xFF;

/// Process-wide **home** `content_hash_format` — the format a peer authors
/// its own persistent content and substrate under (V7 §1.2 / §1.2a / v7.70).
///
/// This is the single source for "the format I author under when no
/// connection-bound active format applies": stored entities, trie/location
/// nodes, revision entries, handler results, locally-persisted caps, the
/// peer's own identity entity, and the format-relative deletion marker
/// (§4.9). `Entity::new` and the bare `to_entity()` / `peer_entity()`
/// home-authoring helpers route through [`default_hash_format`]; explicit
/// connection authoring (V7 §4.5a active format) keeps using the
/// `*_with_format` variants and is unaffected.
///
/// Defaults to the SHA-256 floor; `PeerBuilder::build()` sets it from the
/// peer's configured `home_hash_format`. A SHA-256 deployment (and every
/// test that never sets a home format) keeps the floor — no behavior
/// change. The per-process model matches Go's `SetDefaultHashAlgorithm`:
/// one home format per process. Running peers with *different* home formats
/// in one process is the experimental cross-format case (V7 §1.5) — the
/// last writer wins this global; document it where you do it.
static DEFAULT_HASH_FORMAT: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(HASH_ALGORITHM_SHA256);

/// The process home `content_hash_format` (see [`DEFAULT_HASH_FORMAT`]).
pub fn default_hash_format() -> u8 {
    DEFAULT_HASH_FORMAT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Set the process home `content_hash_format` (see [`DEFAULT_HASH_FORMAT`]).
/// Call once at peer construction, before any home authoring.
pub fn set_default_hash_format(format_code: u8) {
    DEFAULT_HASH_FORMAT.store(format_code, std::sync::atomic::Ordering::Relaxed);
}

/// SHA-256 digest length (bytes).
pub const SHA256_DIGEST_LEN: usize = 32;

/// SHA-384 digest length (bytes), per FIPS 180-4 / RFC 6234.
pub const SHA384_DIGEST_LEN: usize = 48;

/// SHA-256 digest length — retained name for the many sites that mean
/// "a SHA-256 digest is 32 bytes". Equal to [`SHA256_DIGEST_LEN`].
pub const HASH_DIGEST_LEN: usize = SHA256_DIGEST_LEN;

/// SHA-256 wire length: 1 format byte + 32-byte digest = 33. Retained as
/// the SHA-256 convenience constant; the wire length of a non-SHA-256
/// hash is `1 + digest_len_for_format(code)`.
pub const HASH_WIRE_LEN: usize = 1 + HASH_DIGEST_LEN;

/// Inline digest buffer ceiling. Covers every allocated and reserved
/// format in V7 §8.2 / §1.2: SHA-256 (32), SHA-384 (48), reserved
/// SHA-512 (64), BLAKE3-256 (32). Sized so [`Hash`] stays `Copy` without
/// heap allocation for any digest the spec can name.
pub const HASH_MAX_DIGEST_LEN: usize = 64;

/// Digest length for a supported `content_hash_format` code, or `None`
/// for an unallocated/unsupported code (the call site SHALL surface
/// `400 unsupported_content_hash_format`, V7 §4.7).
pub const fn digest_len_for_format(format_code: u8) -> Option<usize> {
    match format_code {
        HASH_ALGORITHM_SHA256 => Some(SHA256_DIGEST_LEN),
        HASH_ALGORITHM_SHA384 => Some(SHA384_DIGEST_LEN),
        _ => None,
    }
}

/// Map a V7 §8.2 hello `content_hash_format` string to its format code.
/// The hello negotiation (§4.5) exchanges these strings; the wire authors
/// the code. This is the single source for that mapping.
pub fn format_code_for_string(s: &str) -> Option<u8> {
    match s {
        "ecfv1-sha256" => Some(HASH_ALGORITHM_SHA256),
        "ecfv1-sha384" => Some(HASH_ALGORITHM_SHA384),
        _ => None,
    }
}

/// Map a `content_hash_format` code to its V7 §8.2 hello string.
pub fn format_string_for_code(code: u8) -> Option<&'static str> {
    match code {
        HASH_ALGORITHM_SHA256 => Some("ecfv1-sha256"),
        HASH_ALGORITHM_SHA384 => Some("ecfv1-sha384"),
        _ => None,
    }
}

/// Content hash: `content_hash_format` code + variable-length digest over
/// a fixed inline buffer (so the type is `Copy`).
///
/// On the wire this is a CBOR byte string `varint(algorithm) || digest`.
/// Equality, ordering, and hashing are over `(algorithm, digest[..len])` —
/// the unused buffer tail never participates.
#[derive(Clone, Copy)]
pub struct Hash {
    /// `content_hash_format` identifier (`0x00` = SHA-256, `0x01` = SHA-384).
    pub algorithm: u8,
    /// Logical digest length; `digest` bytes beyond this are zero padding.
    len: u8,
    /// Digest bytes, zero-padded past `len`.
    digest: [u8; HASH_MAX_DIGEST_LEN],
}

/// The digest of `ecf_for_hash(entity_type, data)`, fed in three parts so the
/// body is hashed in place: building the ECF bytes first copied every entity's
/// body once per hash (`B-153` P3, measured on the upload path).
fn digest_entity<D: Digest>(entity_type: &str, data: &[u8]) -> sha2::digest::Output<D> {
    let (prefix, suffix) = entity_ecf::ecf_for_hash_parts(entity_type);
    let mut hasher = D::new();
    hasher.update(&prefix);
    hasher.update(data);
    hasher.update(&suffix);
    hasher.finalize()
}

/// A content hash computed over a body fed in pieces: the same digest as
/// [`Hash::compute_format`] over the concatenation of every [`update`](Self::update).
///
/// For a reader that must hash a body it does not hold whole — a store
/// validating a record on disk through a bounded window (`entity-store`'s OPFS
/// journal resync, `B-153`) — where reading it into one buffer first is the
/// unbounded allocation the reader exists to avoid.
pub struct ContentHasher {
    state: HasherState,
    suffix: Vec<u8>,
}

enum HasherState {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl ContentHasher {
    /// Start hashing an entity of `entity_type` under `format_code`.
    /// `UnsupportedAlgorithm` for an unallocated format, as
    /// [`Hash::compute_format`].
    pub fn new(entity_type: &str, format_code: u8) -> Result<Self, HashError> {
        let (prefix, suffix) = entity_ecf::ecf_for_hash_parts(entity_type);
        let mut state = match format_code {
            HASH_ALGORITHM_SHA256 => HasherState::Sha256(Sha256::new()),
            HASH_ALGORITHM_SHA384 => HasherState::Sha384(Sha384::new()),
            other => return Err(HashError::UnsupportedAlgorithm(other)),
        };
        state.update(&prefix);
        Ok(Self { state, suffix })
    }

    /// The next piece of `data`.
    pub fn update(&mut self, piece: &[u8]) {
        self.state.update(piece);
    }

    /// The content hash of everything fed.
    pub fn finish(mut self) -> Hash {
        let suffix = std::mem::take(&mut self.suffix);
        self.state.update(&suffix);
        match self.state {
            HasherState::Sha256(h) => Hash::new(HASH_ALGORITHM_SHA256, h.finalize()),
            HasherState::Sha384(h) => Hash::new(HASH_ALGORITHM_SHA384, h.finalize()),
        }
    }
}

impl HasherState {
    fn update(&mut self, bytes: &[u8]) {
        match self {
            HasherState::Sha256(h) => h.update(bytes),
            HasherState::Sha384(h) => h.update(bytes),
        }
    }
}

impl Hash {
    /// Construct from a format code and digest bytes. Low-level: trusts the
    /// caller that `digest` is the correct length for `algorithm`. The wire
    /// decode path ([`Hash::from_bytes`]) enforces length; internal callers
    /// that already hold a known-good digest use this. Digests longer than
    /// [`HASH_MAX_DIGEST_LEN`] are truncated (no allocated format exceeds it).
    pub fn new(algorithm: u8, digest: impl AsRef<[u8]>) -> Self {
        let digest = digest.as_ref();
        let len = digest.len().min(HASH_MAX_DIGEST_LEN);
        let mut buf = [0u8; HASH_MAX_DIGEST_LEN];
        buf[..len].copy_from_slice(&digest[..len]);
        Self {
            algorithm,
            len: len as u8,
            digest: buf,
        }
    }

    /// The logical digest bytes (length determined by the format code).
    pub fn digest(&self) -> &[u8] {
        &self.digest[..self.len as usize]
    }

    /// This hash's `content_hash_format` byte — the leading varint that is
    /// intrinsic to the hash (V7 §1.2, v7.67).
    ///
    /// Exposed so a caller that must **recompute** a hash over the same content
    /// can do it under the format the hash already declares, rather than under
    /// the process default. The one caller that needs this is
    /// `Envelope::include`, which keys the `included` map by a recomputed hash
    /// per §3.1's sender MUST (0.8.2.23); keying under `default_hash_format()`
    /// there would silently re-address every entity on a SHA-384 connection.
    pub fn format_code(&self) -> u8 {
        self.algorithm
    }

    /// Whether this hash's `content_hash_format` is one this build supports.
    /// V7 §1.2 (v7.67 format-code interpretation): the leading varint is
    /// intrinsic to the hash. Sites finding an unsupported format MUST
    /// return `unsupported_content_hash_format` (V7 §4.7).
    pub fn is_supported_format(&self) -> bool {
        digest_len_for_format(self.algorithm).is_some()
    }

    /// SHA-256 over **raw bytes**, wrapped as a `system/hash` under `0x00`.
    ///
    /// ⛔ **NOT a content hash, and the difference is the point.**
    /// [`Hash::compute`] hashes the ECF encoding of `{type, data}` — an
    /// entity's identity. This hashes the bytes it is given, with no entity
    /// wrapper, for the one construction in the protocol that is a digest over
    /// something that is not an entity: **an envelope's name** (§3a,
    /// carried-request DRAFT 6), which is SHA-256 over the ECF array of the
    /// hashes the envelope carries.
    ///
    /// ⚠ **Do not reach for this to hash an entity.** An entity hashed this way
    /// gets an address no other seat computes, and the two are indistinguishable
    /// by type. Every caller needs a reason in a specification: today
    /// `entity_wire::envelope_name` (above), and a consumer's digest over
    /// a field that is not an entity — e.g. `PROPOSAL-APP-CONVENTION-APPLICATION`
    /// R12's per-app key segment, SHA-256 over a release's `publisher` bytes.
    /// Call this rather than hand-rolling a second SHA-256.
    pub fn sha256_over_bytes(bytes: &[u8]) -> Self {
        let digest: [u8; SHA256_DIGEST_LEN] = Sha256::digest(bytes).into();
        Self::new(HASH_ALGORITHM_SHA256, digest)
    }

    /// Compute the content hash under the SHA-256 floor (`0x00`). Infallible.
    ///
    /// ⚠ **The floor, NOT the home format.** Home authoring (stored content,
    /// descriptors, handler results) is [`default_hash_format`], reached
    /// through `Entity::new` or `compute_format(.., default_hash_format())`;
    /// connection-bound authoring is the active format (V7 §4.5a). Reach for
    /// this only for a value the spec pins to the floor (`system/peer`, a
    /// derive-to-meet segment). Every production call site is a closed list in
    /// `core/hash/tests/floor_constructor_sites.rs`.
    pub fn compute(entity_type: &str, data: &[u8]) -> Self {
        let digest: [u8; SHA256_DIGEST_LEN] = digest_entity::<Sha256>(entity_type, data).into();
        Self::new(HASH_ALGORITHM_SHA256, digest)
    }

    /// Compute the content hash under an explicit `content_hash_format`.
    /// Hash input is the same ECF-encoded `{data, type}` as [`Hash::compute`];
    /// only the digest algorithm differs (V7 §1.4). Returns
    /// `UnsupportedAlgorithm` for an unallocated format code.
    pub fn compute_format(
        entity_type: &str,
        data: &[u8],
        format_code: u8,
    ) -> Result<Self, HashError> {
        let digest: Vec<u8> = match format_code {
            HASH_ALGORITHM_SHA256 => digest_entity::<Sha256>(entity_type, data).to_vec(),
            HASH_ALGORITHM_SHA384 => digest_entity::<Sha384>(entity_type, data).to_vec(),
            other => return Err(HashError::UnsupportedAlgorithm(other)),
        };
        Ok(Self::new(format_code, &digest))
    }

    /// Validate that a claimed hash matches the recomputed hash for the
    /// given entity, recomputing under the claimed hash's own format code
    /// (V7 §1.8 validate-on-receipt). An unsupported claimed format is a
    /// validation failure (`unsupported_content_hash_format`).
    pub fn validate(entity_type: &str, data: &[u8], claimed: &Hash) -> Result<(), HashError> {
        let actual = Self::compute_format(entity_type, data, claimed.algorithm)?;
        if actual != *claimed {
            return Err(HashError::HashMismatch {
                expected: *claimed,
                actual,
            });
        }
        Ok(())
    }

    /// Decode from wire bytes: `varint(format_code) || digest`. Reads the
    /// LEB128 format varint (multi-byte capable per v7.67 §5.4), looks up
    /// the digest length for the format, and is length-strict. Rejects the
    /// `0xFF` reservation and unallocated codes with `UnsupportedAlgorithm`.
    ///
    /// ⛔ **Malformed wins, whatever the code** (`-41-C` G9, `-41-B` G4 DRAFT
    /// 6, §4.11): a format code with no digest after it (`h'00'`, `h'02'`,
    /// `h'ff'`) does not decode, so it is `InvalidFormat` — never
    /// `UnsupportedAlgorithm` or `ReservedFormat`, which a caller answers with
    /// the named `400 unsupported_content_hash_format`. The format test reaches
    /// only a hash that decodes. Every caller maps those two variants to the
    /// named code and every other to its malformed code, so this is the one
    /// place the order is decided.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HashError> {
        let (format_value, consumed) = read_varint_u32(bytes)?;
        if bytes.len() == consumed {
            return Err(HashError::InvalidFormat(
                "a format code with no digest does not decode".into(),
            ));
        }
        if format_value == HASH_ALGORITHM_RESERVED_FF as u32 {
            return Err(HashError::ReservedFormat(HASH_ALGORITHM_RESERVED_FF));
        }
        let algorithm: u8 = format_value
            .try_into()
            .map_err(|_| HashError::UnsupportedAlgorithm(0xFE))?;
        let expected =
            digest_len_for_format(algorithm).ok_or(HashError::UnsupportedAlgorithm(algorithm))?;
        let total = consumed + expected;
        if bytes.len() != total {
            return Err(HashError::InvalidLength {
                expected: total,
                actual: bytes.len(),
            });
        }
        Ok(Self::new(algorithm, &bytes[consumed..total]))
    }

    /// Encode to wire bytes: `varint(format_code) || digest`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.len as usize);
        push_varint_u32(&mut out, self.algorithm as u32);
        out.extend_from_slice(self.digest());
        out
    }

    /// Encode to a CBOR byte string wrapping the wire form.
    pub fn to_cbor(&self) -> Vec<u8> {
        let wire = self.to_bytes();
        let mut out = Vec::with_capacity(2 + wire.len());
        if wire.len() < 24 {
            out.push(0x40 | wire.len() as u8); // bstr, length in initial byte
        } else {
            out.push(0x58); // bstr, 1-byte length follows
            out.push(wire.len() as u8);
        }
        out.extend_from_slice(&wire);
        out
    }

    /// Decode from a CBOR byte string (the inverse of [`Hash::to_cbor`]).
    pub fn from_cbor(cbor: &[u8]) -> Result<Self, HashError> {
        if cbor.is_empty() {
            return Err(HashError::InvalidFormat("empty CBOR for hash".into()));
        }
        let (content_off, content_len) = match cbor[0] {
            0x58 => {
                if cbor.len() < 2 {
                    return Err(HashError::InvalidFormat("CBOR too short for hash".into()));
                }
                (2usize, cbor[1] as usize)
            }
            b @ 0x40..=0x57 => (1usize, (b - 0x40) as usize),
            other => {
                return Err(HashError::InvalidFormat(format!(
                    "expected CBOR bstr header, got {:02x}",
                    other
                )));
            }
        };
        if cbor.len() != content_off + content_len {
            return Err(HashError::InvalidLength {
                expected: content_off + content_len,
                actual: cbor.len(),
            });
        }
        Self::from_bytes(&cbor[content_off..])
    }

    /// Parse from display format: `"<format-string>:<hex digest>"`, e.g.
    /// `"ecfv1-sha256:<64 hex>"` or `"ecfv1-sha384:<96 hex>"`.
    pub fn from_display(s: &str) -> Result<Self, HashError> {
        let (tag, hex) = s.split_once(':').ok_or_else(|| {
            HashError::InvalidFormat(format!("expected '<format>:<hex>', got {:?}", s))
        })?;
        let algorithm = format_code_for_string(tag)
            .ok_or_else(|| HashError::InvalidFormat(format!("unknown format tag {:?}", tag)))?;
        let expected =
            digest_len_for_format(algorithm).ok_or(HashError::UnsupportedAlgorithm(algorithm))?;
        if hex.len() != expected * 2 {
            return Err(HashError::InvalidFormat(format!(
                "expected {} hex chars for {}, got {}",
                expected * 2,
                tag,
                hex.len()
            )));
        }
        let mut digest = vec![0u8; expected];
        for i in 0..expected {
            digest[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| {
                HashError::InvalidFormat(format!("invalid hex at position {}", i * 2))
            })?;
        }
        Ok(Self::new(algorithm, &digest))
    }

    /// The SHA-256 zero hash (all-zero 32-byte digest).
    pub fn zero() -> Self {
        Self::new(HASH_ALGORITHM_SHA256, [0u8; SHA256_DIGEST_LEN])
    }

    /// Whether this is the SHA-256 zero hash.
    pub fn is_zero(&self) -> bool {
        self.algorithm == HASH_ALGORITHM_SHA256 && self.digest().iter().all(|&b| b == 0)
    }

    /// Lowercase hex of the full wire form (format varint + digest). This is
    /// the `{content_hash_hex}` segment of the V7 §3.5 invariant pointer
    /// path — 66 chars for SHA-256 (`00`-prefixed), 98 for SHA-384. The
    /// format byte is part of the address (V7 §1.2). Distinct from
    /// [`Display`](Hash#impl-Display), which hexes only the digest.
    pub fn to_hex(&self) -> String {
        hex_str(&self.to_bytes())
    }
}

impl PartialEq for Hash {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && self.digest() == other.digest()
    }
}

impl Eq for Hash {}

impl std::hash::Hash for Hash {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.algorithm.hash(state);
        self.digest().hash(state);
    }
}

impl PartialOrd for Hash {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Hash {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.algorithm
            .cmp(&other.algorithm)
            .then_with(|| self.digest().cmp(other.digest()))
    }
}

/// The V7 §3.5 invariant signature pointer path:
/// `/{signer_peer_id}/system/signature/{target_hex}`.
///
/// **Single source (V7 §3.5 v7.45 "Discovery locality").** Every site that
/// *binds* or *resolves* a detached signature in the tree MUST construct the
/// path here — bind and resolve cannot drift, and there is exactly one
/// V7-general constructable path (no extension-private scheme). `signer` is
/// the signing peer's base58 peer id; `target` is the content hash of the
/// signed entity. Per V7 §3.5 v7.44, an extension that locally mints a
/// chain-participating capability MUST bind its signature here.
pub fn invariant_signature_path(signer_peer_id: &str, target: &Hash) -> String {
    format!("/{}/system/signature/{}", signer_peer_id, target.to_hex())
}

// ---------------------------------------------------------------------------
// S-7 / S-9 / S-14 — the grow-only reserved subtrees, and their paths
// ---------------------------------------------------------------------------

/// §5.1 `marker_exists` — revocation markers, the **sole revocation
/// authority** under S-7 (post-`0.8.3.25`).
pub const REVOCATIONS_PREFIX: &str = "system/capability/revocations/";

// ⛔ **THREE OF THE FOUR RESERVED SUBTREES ARE DELETED, and the reservation
// itself is withdrawn** (revision 12, `entity-core-protocol` `d46f852`):
//
// - `system/capability/withdrawals/` — withdrawals are withdrawn with the held
//   group and the multi-granter `audience` rule (landed M6 stands);
// - `system/peer/revocations/` and `system/peer/deny/` — **S-9 is withdrawn
//   entirely**. Revision 12 §0.4: *"A stolen identity key is that identity.
//   What it holds beyond any fresh identity is exactly what policy entries and
//   tokens grant it"* — so the operator withdraws the policy entry and
//   `revoke`s the tokens, and a broadcast self-revocation belongs in
//   `EXTENSION-IDENTITY` if anywhere;
// - `system/peer/successions/` — **S-14 is withdrawn**; a key type is proposed
//   on its own analysis.
//
// ⚠ **And the grow-only RESERVATION is gone too, not just these members.**
// Revision 12 deleted it, and revision 14's S-7 says what replaced it: *"raw
// `tree:put` there is allowed as everywhere, and unbinding a marker restores
// what it revoked"* — with the risk named in prose instead, *"write authority
// over `system/capability/revocations/` is authority to restore anything
// revoked"* (A-52, revision 14 `360dbc7`). That is a documentation rule, not an
// enforcement point, and it is arch's deliberate choice.

// ⛔ **`GROW_ONLY_PREFIXES` IS DELETED — revision 12 withdrew the grow-only
// reservation, and revision 14 is explicit about what stands in its place.**
//
// S-7 (revision 14): *"A marker is written by `revoke` under the capability
// handler's own grant; **raw `tree:put` there is allowed as everywhere**, and
// unbinding a marker restores what it revoked."* And A-52's sentence in §6.2:
// *"Write authority over `system/capability/revocations/` is authority to
// restore anything revoked. Grant it as you would grant administration."*
// **No content check is added to `tree:put`.**
//
// ⚠ **That trades an enforcement point for a sentence, and it is arch's call,
// not a gap at this seat.** We raised the un-revocation hole ourselves and go
// raised it as its `-10-11-a` §4 item 2; arch answered it with prose in
// revision 14 rather than with a reservation. Our two `path_is_storable` layers
// now reserve nothing, so **a capability covering
// `system/capability/revocations/*` can unbind a marker and restore a revoked
// chain**. That is conformant to revision 14 and is named in our report.
//
// ⚠ **The *other* exclusion set is NOT this one and it stays** — see
// `REVISION_EXCLUDED_PREFIXES` below. A checkout that restored an older
// signature slot would displace a verified binding, which S-10 forbids
// outright, and that is independent of the grow-only reservation. The two sets
// were one line apart and only one of them went.

// ⛔ **`MULTI_GRANTERS_PREFIX` is DELETED — revision 12 withdrew the held
// group**, together with S-11's type list and its co-sign exception. Revision
// 14's S-11 is one sentence about a key's *use* — *"an identity key signs only
// (a) the content hash of an ECF entity it has decoded and decided to sign, and
// (b) the domain-tagged inputs a specification names"* — and says nothing about
// holding a group. Landed M6's multi-granter `audience` rule stands on its own
// and needs no subtree here.

/// The §3.5 invariant-pointer segment for a signature slot.
pub const SIGNATURE_SEGMENT: &str = "system/signature/";

/// ⛔ **Every subtree a revision operation LEAVES AS IT IS `[MUST]`** (S-7 rev
/// 6 #10 — the widened form of our own A-1).
///
/// checkout, revert and merge exclude all of these, **in both directions**:
/// they neither bind what a snapshot carries nor unbind what the live tree
/// holds. *"A revision snapshot is not a delivery path for a statement."*
///
/// ⚠ **This is NOT `GROW_ONLY_PREFIXES`, and the difference is the finding.**
/// Signature slots are not grow-only — S-10's reclaim of a slot holding a
/// signature that does not verify is a legitimate overwrite — but a checkout
/// that restored an **older** slot would displace a **verified** binding, which
/// S-10 forbids outright. Our A-1 asked whether (a) routing these writes
/// through the tree handler sufficed; arch ruled **(b), widened**: it does not,
/// because a merge through the tree handler would then bind the *other
/// branch's* signatures and two peers would hold different slots after the same
/// merge.
///
/// ⛔ **FIVE OF THE SIX MEMBERS ARE GONE AND ONLY THE SIGNATURE SLOT REMAINS**
/// (revision 12, which deleted *"the grow-only reservation **and revision's
/// revocation exclusions**"*).
///
/// Out: the revocation subtrees (S-7's reservation is withdrawn), the
/// withdrawal subtree, S-9's and S-14's subtrees, and the held group's.
///
/// ⚠ **Deleting the revocation exclusion opens un-revocation by checkout, and
/// revision 14 knows.** go raised it (`-10-11-a` §4 item 2: *"one covering
/// `system/` can check out a revision from before a revocation"*), we raised
/// the `tree:put` half, and arch answered **both with one sentence of prose**
/// rather than a reservation — A-52, revision 14's §6.2 edit: *"Write
/// authority over `system/capability/revocations/` is authority to restore
/// anything revoked. Grant it as you would grant administration."* So this is
/// conformant and it is a real loss of an enforcement point; it is named in our
/// report rather than quietly kept.
///
/// **Why the signature slot survives when the revocation subtree does not.** It
/// is not a reservation at all: S-10 says *"a verified binding is never
/// displaced"*, and a checkout restoring an **older** slot displaces one. That
/// is a standing MUST in revision 14, untouched by revision 12. Our A-1 asked
/// whether routing these writes through the tree handler sufficed; arch ruled
/// it does not, because a merge through the tree handler would bind the *other
/// branch's* signatures and two peers would hold different slots after the same
/// merge.
pub const REVISION_EXCLUDED_PREFIXES: &[&str] = &[SIGNATURE_SEGMENT];

/// Does `path` fall in a subtree a revision operation must leave alone?
///
/// Takes a **full** path (`/{peer}/...`) or any suffix of one: the test is
/// `contains`, because a signature slot's peer segment is the **signer's**,
/// never the local peer's, so a `starts_with("/{local}/…")` test would miss
/// every foreign signer's slot — which is all of them but ours.
pub fn path_is_revision_reserved(path: &str) -> bool {
    REVISION_EXCLUDED_PREFIXES.iter().any(|p| path.contains(p))
}

// ⛔ **`multi_granter_group_path` is DELETED with the held group** (revision
// 12). Nothing locates a group definition any more, because no rule asks
// whether this peer holds one.

/// `/{peer}/system/capability/revocations/{hex(target)}` — §5.1's marker path.
pub fn revocation_marker_path(local_peer_id: &str, target: &Hash) -> String {
    format!(
        "/{}/{}{}",
        local_peer_id,
        REVOCATIONS_PREFIX,
        target.to_hex()
    )
}

/// -K (post-`0.8.3.33`, DRAFT 1) §5.1 — issuance records. A root this peer
/// signed is honored here only while `/{peer}/system/capability/issued/{hex(h)}`
/// is bound to `h`.
pub const ISSUED_PREFIX: &str = "system/capability/issued/";

/// `/{peer}/system/capability/issued/{hex(root)}` — -K §5.1's record path.
pub fn issuance_record_path(local_peer_id: &str, root: &Hash) -> String {
    format!("/{}/{}{}", local_peer_id, ISSUED_PREFIX, root.to_hex())
}

impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hash({})", self)
    }
}

impl std::fmt::Display for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tag = format_string_for_code(self.algorithm).unwrap_or("ecfv1-unknown");
        write!(f, "{}:{}", tag, hex_str(self.digest()))
    }
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// LEB128 varint encoder for u32 (V7 §7.3 / v7.67 §5.4). Codes `< 0x80`
/// emit a single byte.
fn push_varint_u32(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// LEB128 varint decoder for u32 (V7 §7.3 / v7.67 §5.4). Returns
/// `(value, bytes_consumed)`. Multi-byte capable even though no current
/// allocation exceeds `0x7F`.
///
/// ⛔ **One encoding per varint `[MUST]` (Y-2, post-`0.8.3.25` §3).** In a
/// `content_hash` a non-minimal varint *"is not a hash: 400
/// `invalid_request`"* — a format code with two encodings gives one content
/// hash two byte strings, and every map key, invariant pointer and tree path
/// keyed on `Hash::to_bytes` then has two spellings for one entity.
fn read_varint_u32(bytes: &[u8]) -> Result<(u32, usize), HashError> {
    let mut value: u32 = 0;
    let mut shift: u32 = 0;
    let mut consumed: usize = 0;
    for &b in bytes {
        consumed += 1;
        if shift >= 28 && (b & 0x80) != 0 {
            return Err(HashError::InvalidFormat("varint exceeds u32".into()));
        }
        value |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            // Y-2: more than one byte and the final byte is `0x00` — the
            // continuation bytes before it contributed nothing, so this is a
            // second encoding of a value that already had one.
            if consumed > 1 && b == 0x00 {
                return Err(HashError::InvalidFormat(
                    "non-minimal varint (final byte 0x00) — one encoding per varint (Y-2)".into(),
                ));
            }
            return Ok((value, consumed));
        }
        shift += 7;
        if consumed >= 5 {
            return Err(HashError::InvalidFormat("varint exceeds 5 bytes".into()));
        }
    }
    Err(HashError::InvalidFormat("truncated varint".into()))
}

#[derive(Debug, Error)]
pub enum HashError {
    #[error("invalid hash length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },

    #[error("unsupported hash algorithm: {0:#04x}")]
    UnsupportedAlgorithm(u8),

    /// v7.67 §5.3: integer value 255 is reserved on the
    /// `content_hash_format` axis and SHALL NOT be allocated. A stronger
    /// guarantee than mere "unallocated" — decoders MUST reject it.
    #[error("content_hash_format {0:#04x} is reserved (v7.67 §5.3)")]
    ReservedFormat(u8),

    #[error("hash mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: Hash, actual: Hash },

    #[error("invalid hash format: {0}")]
    InvalidFormat(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The streamed hash is the one-shot hash, whatever the pieces, under both
    /// allocated formats; an unallocated format is refused as `compute_format` does.
    #[test]
    fn a_content_hash_fed_in_pieces_is_the_one_shot_hash() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 253) as u8).collect();
        for format in [HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384] {
            let whole = Hash::compute_format("test/type", &data, format).unwrap();
            for piece in [1usize, 7, 4096, data.len()] {
                let mut h = ContentHasher::new("test/type", format).unwrap();
                for p in data.chunks(piece) {
                    h.update(p);
                }
                assert_eq!(h.finish(), whole, "format {format}, pieces of {piece}");
            }
            assert_eq!(
                ContentHasher::new("test/type", format).unwrap().finish(),
                Hash::compute_format("test/type", &[], format).unwrap()
            );
        }
        assert!(matches!(
            ContentHasher::new("test/type", 0x7e),
            Err(HashError::UnsupportedAlgorithm(0x7e))
        ));
    }

    #[test]
    fn test_compute_deterministic() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello"));
        let h1 = Hash::compute("test/type", &data);
        let h2 = Hash::compute("test/type", &data);
        assert_eq!(h1, h2);
        assert_eq!(h1.algorithm, HASH_ALGORITHM_SHA256);
        assert!(!h1.is_zero());
    }

    #[test]
    fn test_compute_different_type_different_hash() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello"));
        let h1 = Hash::compute("type/a", &data);
        let h2 = Hash::compute("type/b", &data);
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_compute_different_data_different_hash() {
        let d1 = entity_ecf::to_ecf(&entity_ecf::text("hello"));
        let d2 = entity_ecf::to_ecf(&entity_ecf::text("world"));
        let h1 = Hash::compute("test/type", &d1);
        let h2 = Hash::compute("test/type", &d2);
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_validate_success() {
        let data = entity_ecf::to_ecf(&entity_ecf::integer(42));
        let hash = Hash::compute("test/type", &data);
        assert!(Hash::validate("test/type", &data, &hash).is_ok());
    }

    #[test]
    fn test_validate_failure() {
        let data = entity_ecf::to_ecf(&entity_ecf::integer(42));
        let hash = Hash::compute("test/type", &data);
        let other_data = entity_ecf::to_ecf(&entity_ecf::integer(99));
        let result = Hash::validate("test/type", &other_data, &hash);
        assert!(matches!(result, Err(HashError::HashMismatch { .. })));
    }

    #[test]
    fn test_bytes_roundtrip() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("test"));
        let hash = Hash::compute("test/type", &data);
        let bytes = hash.to_bytes();
        assert_eq!(bytes.len(), HASH_WIRE_LEN);
        assert_eq!(bytes[0], HASH_ALGORITHM_SHA256);
        let recovered = Hash::from_bytes(&bytes).unwrap();
        assert_eq!(hash, recovered);
    }

    #[test]
    fn test_from_bytes_wrong_length() {
        // varint 0x00 (SHA-256) wants 32 digest bytes; only 9 follow.
        assert!(matches!(
            Hash::from_bytes(&[0u8; 10]),
            Err(HashError::InvalidLength {
                expected: 33,
                actual: 10
            })
        ));
    }

    #[test]
    fn test_cbor_roundtrip() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("test"));
        let hash = Hash::compute("test/type", &data);
        let cbor = hash.to_cbor();
        assert_eq!(cbor[0], 0x58);
        assert_eq!(cbor[1], 0x21);
        assert_eq!(cbor.len(), 35); // 2 header + 33 wire
        let recovered = Hash::from_cbor(&cbor).unwrap();
        assert_eq!(hash, recovered);
    }

    #[test]
    fn test_cbor_wire_format() {
        let hash = Hash::zero();
        let cbor = hash.to_cbor();
        assert_eq!(cbor[0], 0x58); // byte string, 1-byte length
        assert_eq!(cbor[1], 0x21); // length = 33
        assert_eq!(cbor[2], 0x00); // algorithm
        assert_eq!(&cbor[3..], &[0u8; 32]); // zero digest
    }

    #[test]
    fn test_from_cbor_invalid_header() {
        assert!(Hash::from_cbor(&[0x24, 0x21]).is_err());
    }

    #[test]
    fn test_display_format() {
        let hash = Hash::zero();
        let s = hash.to_string();
        assert!(s.starts_with("ecfv1-sha256:"));
        assert_eq!(
            s,
            "ecfv1-sha256:0000000000000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn test_display_roundtrip() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("roundtrip"));
        let hash = Hash::compute("test/type", &data);
        let s = hash.to_string();
        let recovered = Hash::from_display(&s).unwrap();
        assert_eq!(hash, recovered);
    }

    #[test]
    fn test_from_display_invalid_prefix() {
        assert!(Hash::from_display("sha256:abcd").is_err());
    }

    #[test]
    fn test_from_display_invalid_length() {
        assert!(Hash::from_display("ecfv1-sha256:abcd").is_err());
    }

    #[test]
    fn test_zero_hash() {
        let z = Hash::zero();
        assert!(z.is_zero());
        let data = entity_ecf::to_ecf(&entity_ecf::text("not zero"));
        let h = Hash::compute("test", &data);
        assert!(!h.is_zero());
    }

    #[test]
    fn test_ord_impl() {
        let d1 = entity_ecf::to_ecf(&entity_ecf::text("aaa"));
        let d2 = entity_ecf::to_ecf(&entity_ecf::text("bbb"));
        let h1 = Hash::compute("test", &d1);
        let h2 = Hash::compute("test", &d2);
        let mut hashes = [h2, h1];
        hashes.sort();
        assert_eq!(hashes[0], std::cmp::min(h1, h2));
    }

    #[test]
    fn test_debug_format() {
        let hash = Hash::zero();
        let debug = format!("{:?}", hash);
        assert!(debug.starts_with("Hash(ecfv1-sha256:"));
    }

    // --- v7.69: SHA-384 through the unified Hash type ---

    #[test]
    fn hashing_in_parts_is_hashing_the_ecf_bytes() {
        for (ty, data) in [
            ("test/x", vec![0xa0u8]),
            ("system/content/chunk", vec![0x5a; 70_000]),
            (
                "a/type/name/that/is/longer/than/twenty-three/bytes",
                vec![0x41, 0x00],
            ),
        ] {
            let ecf = entity_ecf::ecf_for_hash(ty, &data);
            let want = Hash::new(HASH_ALGORITHM_SHA256, Sha256::digest(&ecf));
            assert_eq!(Hash::compute(ty, &data), want, "{ty}");
            let want384 = Hash::new(HASH_ALGORITHM_SHA384, Sha384::digest(&ecf));
            assert_eq!(
                Hash::compute_format(ty, &data, HASH_ALGORITHM_SHA384).unwrap(),
                want384,
                "{ty}"
            );
        }
    }

    #[test]
    fn sha384_compute_wire_round_trip() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello v7.69"));
        let h = Hash::compute_format("test/type", &data, HASH_ALGORITHM_SHA384).unwrap();
        assert_eq!(h.algorithm, HASH_ALGORITHM_SHA384);
        assert_eq!(h.digest().len(), SHA384_DIGEST_LEN);
        let wire = h.to_bytes();
        assert_eq!(wire.len(), 1 + SHA384_DIGEST_LEN); // 49 bytes
        assert_eq!(wire[0], 0x01);
        let h2 = Hash::from_bytes(&wire).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn sha384_cbor_round_trip() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("cbor 384"));
        let h = Hash::compute_format("test/type", &data, HASH_ALGORITHM_SHA384).unwrap();
        let cbor = h.to_cbor();
        assert_eq!(cbor[0], 0x58);
        assert_eq!(cbor[1], 0x31); // 49
        let h2 = Hash::from_cbor(&cbor).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn sha256_sha384_distinct_under_same_input() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("same input"));
        let a = Hash::compute_format("t", &data, HASH_ALGORITHM_SHA256).unwrap();
        let b = Hash::compute_format("t", &data, HASH_ALGORITHM_SHA384).unwrap();
        assert_ne!(a, b);
        assert_eq!(a, Hash::compute("t", &data)); // SHA-256 parity
    }

    #[test]
    fn sha384_display_round_trip() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("disp 384"));
        let h = Hash::compute_format("t", &data, HASH_ALGORITHM_SHA384).unwrap();
        let s = h.to_string();
        assert!(s.starts_with("ecfv1-sha384:"));
        assert_eq!(s.len(), "ecfv1-sha384:".len() + SHA384_DIGEST_LEN * 2);
        assert_eq!(Hash::from_display(&s).unwrap(), h);
    }

    #[test]
    fn unsupported_format_rejected() {
        let data = entity_ecf::to_ecf(&entity_ecf::text("x"));
        assert!(matches!(
            Hash::compute_format("t", &data, 0x7E),
            Err(HashError::UnsupportedAlgorithm(0x7E))
        ));
    }

    #[test]
    fn from_bytes_multibyte_varint_then_unallocated() {
        // varint(128) = [0x80, 0x01] + 32-byte digest; 128 is unallocated.
        let mut wire = vec![0x80, 0x01];
        wire.extend_from_slice(&[0u8; 32]);
        assert!(matches!(
            Hash::from_bytes(&wire),
            Err(HashError::UnsupportedAlgorithm(0x80))
        ));
    }

    #[test]
    fn from_bytes_reserved_ff_rejected() {
        // varint(255) = [0xFF, 0x01] + digest.
        let mut wire = vec![0xFF, 0x01];
        wire.extend_from_slice(&[0u8; 32]);
        assert!(matches!(
            Hash::from_bytes(&wire),
            Err(HashError::ReservedFormat(0xFF))
        ));
    }

    #[test]
    fn format_string_code_mapping() {
        assert_eq!(format_code_for_string("ecfv1-sha256"), Some(0x00));
        assert_eq!(format_code_for_string("ecfv1-sha384"), Some(0x01));
        assert_eq!(format_code_for_string("ecfv1-bogus"), None);
        assert_eq!(format_string_for_code(0x00), Some("ecfv1-sha256"));
        assert_eq!(format_string_for_code(0x01), Some("ecfv1-sha384"));
    }
}

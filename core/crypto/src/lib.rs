//! Ed25519 keypair, PeerID, sign/verify.
//!
//! Identity is an Ed25519 keypair. PeerID = Base58(varint(key_type) ||
//! varint(hash_type) || digest) per V7 §1.5 / §7.3 (v7.66 LEB128
//! multicodec varint encoding; v7.64 identity-multihash bundle).
//! `hash_type = 0x00` (identity multihash, recommended for Ed25519) makes
//! the PeerID self-resolving: the digest IS the public_key. `hash_type =
//! 0x01` (SHA-256) is the legacy fingerprint form, retained on the
//! wire-acceptance decode side per V7 §1.5 v7.65 Amendment 4 but no longer
//! constructible from raw components per v7.66 §3.
//!
//! **Two-surface `key_type` (v7.66 §2 errata).** `key_type` appears on two
//! structurally distinct surfaces:
//!
//! - **Binary peer_id wire-format prefix** — a multicodec LEB128 varint
//!   per V7 §1.5 / §7.3. For codes 0–127 this is a single byte; for codes
//!   ≥128 (e.g., `0xFE`) it extends to a 2-byte LEB128 sequence. Encoded
//!   via [`PeerId::from_public_key_with_key_type`] / decoded by
//!   [`PeerId::decode`].
//! - **`system/peer.data.key_type` entity-data field** — a primitive
//!   string. Canonical: `"ed25519"` for Ed25519, `"experimental-test"` for
//!   `0xFE`. Encoded via [`peer_entity_from_components_with_key_type`].
//!
//! `content_hash(system/peer)` is a pure function of the entity-data
//! string surface (per v7.65 §3 P×I primitive discipline); the binary
//! varint surface is presentation/routing only. The two MUST NOT be
//! conflated. See [`KeyType`] for the central allocation table.

use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::Signer;
use entity_entity::Entity;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Mode for a persisted private key: owner read/write, nothing for group or
/// other. Matches `entity-core-go`'s `core/crypto/keypair.go` (`0600`,
/// documented there as such) — an independent implementation that got this
/// right deliberately.
#[cfg(unix)]
const PRIVATE_KEY_MODE: u32 = 0o600;

/// Write PEM private-key material to `path` with owner-only permissions.
///
/// **The single writer for every private key this crate persists.** Both
/// [`Keypair::save_to_file`] and [`IdentityKeypair::save_to_file`]'s Ed448 arm
/// route through here; a second `std::fs::write` of `to_pem()` output anywhere
/// in the tree is the defect this function exists to make unrepresentable
/// (B-1, arch `COHORT-OPEN-ITEMS` §0b — the Ed25519 arm was found first and the
/// Ed448 arm had the identical defect, so fixing one site would have left every
/// Ed448 key world-readable).
///
/// **Mode is set at creation, not chmod-ed afterwards.** A `fs::write` followed
/// by `set_permissions` leaves a window in which the key exists on disk at
/// `0644` — small, but the whole content of the file is the secret.
///
/// The explicit `set_permissions` on the open handle is the *second* half and
/// covers a different case: `OpenOptions::mode` applies only when the file is
/// created, so re-minting over an existing `0644` key would otherwise keep the
/// old mode. It operates on the fd, not the path, so it cannot be raced onto a
/// substituted file — and it runs **before** the write, so the bytes never land
/// in a world-readable inode.
///
/// Non-unix targets (including `wasm32`, where a browser peer keeps key
/// material in OPFS and never reaches this path) fall back to a plain write:
/// there is no portable mode to set, and silently pretending otherwise would be
/// worse than the platform's own default.
fn write_private_key_file(path: &Path, pem: &str) -> Result<(), CryptoError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(PRIVATE_KEY_MODE)
            .open(path)
            .map_err(|e| CryptoError::IoError(e.to_string()))?;
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_KEY_MODE))
            .map_err(|e| CryptoError::IoError(e.to_string()))?;
        file.write_all(pem.as_bytes())
            .map_err(|e| CryptoError::IoError(e.to_string()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, pem).map_err(|e| CryptoError::IoError(e.to_string()))
    }
}

/// Key type identifier for Ed25519 (production allocation per V7 §1.5).
pub const KEY_TYPE_ED25519: u8 = 0x01;

/// Key type identifier for Ed448 (V7 §1.5 / v7.67 §3 allocation, Phase 1
/// validation). Classical-stronger same-family successor to Ed25519. Raw
/// 57-byte pubkey exceeds the v7.65 §4 informative substrate floor, so the
/// canonical form is SHA-256-form (`hash_type = 0x01`).
pub const KEY_TYPE_ED448: u8 = 0x02;

/// Key type identifier for the v7.66 §4 experimental-test allocation.
/// **NOT for production use.** Exists solely to exercise the
/// per-`key_type` agility code paths cross-impl. Fixed 64-byte synthetic
/// `public_key` (`0xAA` × 64); canonical form is SHA-256 (`hash_type =
/// 0x01`), forced by size. No sign/verify semantics — impls SHALL refuse
/// signature operations with [`CryptoError::UnsupportedKeyType`].
pub const KEY_TYPE_EXPERIMENTAL_TEST: u8 = 0xFE;

/// Hash type identifier for identity multihash (digest IS the public_key).
/// V7 §1.5 v7.64 recommended default for short key types (Ed25519, secp256k1, X25519).
pub const HASH_TYPE_IDENTITY: u8 = 0x00;

/// Hash type identifier for SHA-256 (fingerprint form). Canonical for
/// `0xFE` per v7.66 §4; legacy-decode-only for Ed25519 per v7.65 §1.5
/// Amendment 4.
pub const HASH_TYPE_SHA256: u8 = 0x01;

/// Raw public key length for Ed25519.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Raw public key length for Ed448 (RFC 8032). 57 bytes; exceeds the v7.65
/// §4 substrate floor so canonical form is SHA-256-form.
pub const ED448_PUBLIC_KEY_LEN: usize = 57;

/// Raw signature length for Ed448 (RFC 8032). Detached signatures are 114
/// bytes — 2× Ed25519's 64 — relevant for cap-chain size budgets in
/// v7.67 Phase 2's MATRIX-M2/M6 vectors.
pub const ED448_SIGNATURE_LEN: usize = 114;

/// Raw secret seed length for Ed448 (RFC 8032). 57 bytes.
pub const ED448_SECRET_KEY_LEN: usize = 57;

/// Raw public key length for `KEY_TYPE_EXPERIMENTAL_TEST` per v7.66 §4.2.
/// Sized above Ed25519's 32 bytes to force SHA-256-form canonical
/// selection (identity-form would exceed substrate-compatibility floors).
pub const EXPERIMENTAL_TEST_PUBLIC_KEY_LEN: usize = 64;

/// Length of an Ed25519 PeerID's raw bytes (both identity- and SHA-256-form):
/// varint(key_type)=1 byte (Ed25519's 0x01 fits) + varint(hash_type)=1 byte
/// (0x00 and 0x01 both fit) + digest=32 bytes. For codes ≥128 this is
/// 2+2+digest; see [`PeerId::decode`].
pub const PEER_ID_BYTE_LEN: usize = 34;

// ---------------------------------------------------------------------------
// §1.5's TABLES, as protocol facts — the half that is NOT about this peer
// ---------------------------------------------------------------------------

/// §1.5's seed-table allocation status `[MUST]` (`0.8.3.24`): true when `code`
/// is listed with a status **other than Reserved**.
///
/// ⛔ **This is not [`KeyType::from_byte`], and conflating the two is the
/// defect `X-5` rules out.** `from_byte` answers *does THIS peer implement
/// it*; this answers *does the PROTOCOL VERSION allocate it*. §5.2's
/// `is_canonical_peer_id` comment pins the split in terms: the predicate is
/// *"a function of §1.5's tables and the value, never of the algorithms the
/// evaluating peer implements … two peers MUST decide one grant's readability
/// identically."* Decide readability from local support and two conformant
/// peers compute different authority from the same signed bytes — a
/// cross-peer ALLOW split on identical input, which is the thing readability
/// exists to remove.
///
/// Allocated: `0x01` (Production), `0x02` (Validated), `0x03` (Allocated),
/// `0xF0`–`0xFD` (Experimental range, deployment-local), `0xFE`
/// (Experimental). Everything else in the 8-bit space is **Reserved**,
/// including `0x00` and `0xFF`, and §1.2's `Status` force — which §1.5 says
/// governs its table too — makes a Reserved code one no peer supports.
pub const fn key_type_is_allocated(code: u8) -> bool {
    matches!(code, 0x01 | 0x02 | 0x03 | 0xF0..=0xFE)
}

/// §5.2's `has_declared_form` `[MUST]` (`0.8.3.24`) — *"true exactly for the
/// codes in §1.5's canonical-form table of the protocol version implemented —
/// **reserved codes included**, since the table fixes their form in advance."*
///
/// ⚠ **Reserved-included is the counter-intuitive half and it is deliberate.**
/// §1.5 fixes the canonical form of reserved codes *"in advance so that
/// allocation needs no second decision"*, so `0x09` has a declared form and is
/// not allocated. The two predicates are therefore independent: a peer-id
/// needs **both** (`is_canonical_peer_id`), while §5.4's path clause needs
/// only this one — *"a `key_type` with no declared form is left addressable,
/// because the universal address space addresses identities this peer cannot
/// verify (§1.4)"*. The experimental range `0xF0`–`0xFD` is the opposite
/// corner: allocated, no declared form, so no value under it is a peer-id.
pub const fn has_declared_form(code: u8) -> bool {
    canonical_hash_type_of(code).is_some()
}

/// The one `hash_type` §1.5's canonical-form table declares for `code`, or
/// `None` when the code is not in that table.
///
/// Transcribed from §1.5's canonical-form table, **not** from
/// [`KeyType::canonical_hash_type`]: that method covers the three codes this
/// peer implements, and the table covers eleven. The size-cutoff principle
/// §1.5 states — identity-form for raw public keys ≤ 32 bytes, SHA-256-form
/// above it — is the *rationale* for these values and is not re-derived here,
/// because a future allocation declares its form at allocation time and the
/// table is the authority.
pub const fn canonical_hash_type_of(code: u8) -> Option<u8> {
    match code {
        0x01 => Some(HASH_TYPE_IDENTITY), // Ed25519, 32 B
        0x02 => Some(HASH_TYPE_SHA256),   // Ed448, 57 B
        0x03 => Some(HASH_TYPE_SHA256),   // ML-DSA-65, 1952 B
        0x04 => Some(HASH_TYPE_IDENTITY), // SLH-DSA-SHA2-128s, 32 B
        0x05 => Some(HASH_TYPE_SHA256),   // ML-DSA-44, 1312 B
        0x06 => Some(HASH_TYPE_SHA256),   // ML-DSA-87, 2592 B
        0x07 => Some(HASH_TYPE_SHA256),   // FALCON-512, 897 B
        0x08 => Some(HASH_TYPE_SHA256),   // SLH-DSA-SHA2-192s, 48 B
        0x09 => Some(HASH_TYPE_IDENTITY), // secp256k1, 33 B compressed
        0x0A => Some(HASH_TYPE_IDENTITY), // P-256, 33 B compressed
        0xFE => Some(HASH_TYPE_SHA256),   // experimental-test, 64 B synthetic
        _ => None,
    }
}

/// §5.2's `declared_digest_length` `[MUST]` (`0.8.3.24`, given a definition by
/// `X-8`) — *"the public-key size for identity-multihash, 32 bytes for
/// SHA-256-form"*, the public-key sizes being §1.5's canonical-form table's
/// `Pubkey` column.
///
/// `None` exactly when [`has_declared_form`] is false.
pub const fn declared_digest_length(code: u8) -> Option<usize> {
    match canonical_hash_type_of(code) {
        Some(HASH_TYPE_SHA256) => Some(32),
        Some(_) => match code {
            0x01 => Some(32),        // Ed25519 raw public key
            0x04 => Some(32),        // SLH-DSA-SHA2-128s raw public key
            0x09 | 0x0A => Some(33), // secp256k1 / P-256, compressed point
            _ => None,
        },
        None => None,
    }
}

/// `N` bytes from the operating system's cryptographically secure source
/// (`OsRng`; `getrandom`'s `js` backend on wasm32). Panics if the source
/// cannot supply them: a caller that needs unpredictable bytes has no safe
/// fallback (-K §3.4's nonce is the first such caller).
pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// §5.2's `in_declared_form` `[MUST]` (`0.8.3.24`) — *"the one form §1.5's
/// canonical-form table declares for `key_type`: its canonical `hash_type`,
/// and the digest length that `hash_type` fixes … A digest of any other
/// length names no key."*
///
/// False for a `key_type` with no declared form: there is no form to be in.
pub fn in_declared_form(key_type: u8, hash_type: u8, digest_len: usize) -> bool {
    canonical_hash_type_of(key_type) == Some(hash_type)
        && declared_digest_length(key_type) == Some(digest_len)
}

/// Central allocation table for `key_type` per V7 §1.5 v7.66 reserved-range
/// table. Codifies the two-surface mapping (varint byte / entity-data
/// string), the canonical `hash_type`, the expected `public_key` length,
/// and signature support — eliminating per-callsite hardcoding.
///
/// ⚠ **This enum is the LOCAL-SUPPORT half of §1.5 and names three codes;
/// the protocol allocates more.** Where a question is *"is this a peer-id"* —
/// grant readability, a `peers` value, a policy `peer_pattern`, a path's first
/// segment — the authority is [`key_type_is_allocated`] /
/// [`in_declared_form`], never this enum. Where a question is *"must I verify
/// this identity"* — a `peer_id` field at `hello` or `authenticate`, a
/// signature — it is this enum, and refusing an allocated code we do not
/// implement is then conformant (§1.5 *Where this binds*).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    /// Production Ed25519 — V7 §1.5 / canonical `hash_type = 0x00`
    /// identity-multihash per v7.65 §4.
    Ed25519,
    /// v7.67 §3 Ed448 (`0x02`). Phase 1 validation allocation —
    /// classical-stronger same-family successor to Ed25519. Canonical
    /// `hash_type = 0x01` SHA-256-form (57-byte raw pubkey exceeds the
    /// v7.65 §4 substrate floor). 114-byte signatures. Full sign/verify
    /// semantics via [`Ed448Keypair`].
    Ed448,
    /// v7.66 §4 experimental-test (`0xFE`). NOT for production. Canonical
    /// `hash_type = 0x01` SHA-256-form. 64-byte synthetic `public_key`.
    /// No sign/verify semantics.
    ExperimentalTest,
}

impl KeyType {
    /// Binary peer_id wire-format prefix value (decoded from the varint
    /// per V7 §1.5). Single byte 0–255.
    pub const fn byte(self) -> u8 {
        match self {
            Self::Ed25519 => KEY_TYPE_ED25519,
            Self::Ed448 => KEY_TYPE_ED448,
            Self::ExperimentalTest => KEY_TYPE_EXPERIMENTAL_TEST,
        }
    }

    /// Canonical `system/peer.data.key_type` entity-data string per V7
    /// §3.5 (v7.66 pin — no longer "e.g.").
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Ed448 => "ed448",
            Self::ExperimentalTest => "experimental-test",
        }
    }

    /// Canonical `hash_type` per v7.65 §4 / v7.66 §4.2 / v7.67 §3.2.
    pub const fn canonical_hash_type(self) -> u8 {
        match self {
            Self::Ed25519 => HASH_TYPE_IDENTITY,
            Self::Ed448 => HASH_TYPE_SHA256,
            Self::ExperimentalTest => HASH_TYPE_SHA256,
        }
    }

    /// Expected raw `public_key` byte length.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_PUBLIC_KEY_LEN,
            Self::Ed448 => ED448_PUBLIC_KEY_LEN,
            Self::ExperimentalTest => EXPERIMENTAL_TEST_PUBLIC_KEY_LEN,
        }
    }

    /// Whether the `key_type` has sign/verify semantics defined. `0xFE`
    /// is wire/path/canonical-form test-only — impls SHALL refuse
    /// signature operations.
    pub const fn supports_signing(self) -> bool {
        match self {
            Self::Ed25519 => true,
            Self::Ed448 => true,
            Self::ExperimentalTest => false,
        }
    }

    /// Decode from the binary prefix byte (post-varint). Returns
    /// [`CryptoError::UnsupportedKeyType`] for unallocated codes — V7
    /// §4.7 `400 unsupported_key_type` surface.
    ///
    /// v7.67 §5 reservation: integer value `255` (`0xFF`) is reserved on
    /// the `key_type` axis and SHALL NOT be allocated to any algorithm.
    /// Falls through to the `UnsupportedKeyType` arm.
    pub fn from_byte(b: u8) -> Result<Self, CryptoError> {
        match b {
            KEY_TYPE_ED25519 => Ok(Self::Ed25519),
            KEY_TYPE_ED448 => Ok(Self::Ed448),
            KEY_TYPE_EXPERIMENTAL_TEST => Ok(Self::ExperimentalTest),
            other => Err(CryptoError::UnsupportedKeyType(other)),
        }
    }

    /// Decode from the `system/peer.data.key_type` entity-data string.
    pub fn from_label(s: &str) -> Result<Self, CryptoError> {
        match s {
            "ed25519" => Ok(Self::Ed25519),
            "ed448" => Ok(Self::Ed448),
            "experimental-test" => Ok(Self::ExperimentalTest),
            other => Err(CryptoError::InvalidPeerId(format!(
                "unknown key_type label: {:?}",
                other
            ))),
        }
    }
}

/// Verify a detached signature, dispatching the algorithm on `key_type`
/// (v7.67 Phase 2 — MATRIX-M2 cross-key handshake). The verifier decodes
/// `key_type` from the signer's `system/peer` entity (`PeerData.key_type`)
/// or peer_id wire-prefix, then routes to the matching scheme. `public_key`
/// length MUST match `key_type.public_key_len()`.
///
/// Returns [`CryptoError::UnsupportedKeyType`] for key_types without
/// sign/verify semantics (e.g. `experimental-test`) — V7 §4.7
/// `400 unsupported_key_type`.
pub fn verify_for_key_type(
    key_type: KeyType,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    match key_type {
        KeyType::Ed25519 => {
            let pk: [u8; ED25519_PUBLIC_KEY_LEN] = public_key
                .try_into()
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            Keypair::verify(&pk, message, signature)
        }
        KeyType::Ed448 => {
            let pk: [u8; ED448_PUBLIC_KEY_LEN] = public_key
                .try_into()
                .map_err(|_| CryptoError::InvalidPublicKey)?;
            Ed448Keypair::verify(&pk, message, signature)
        }
        KeyType::ExperimentalTest => Err(CryptoError::UnsupportedKeyType(key_type.byte())),
    }
}

/// LEB128 multicodec varint encoder for u8 values per V7 §1.5 / §7.3.
/// Values 0–127 encode as a single byte (no continuation); values ≥128
/// encode as 2 bytes (`0x80 | low7`, then `value >> 7`).
fn push_varint_u8(out: &mut Vec<u8>, v: u8) {
    if v < 0x80 {
        out.push(v);
    } else {
        out.push(0x80 | (v & 0x7F));
        out.push(v >> 7);
    }
}

/// LEB128 multicodec varint decoder for u8 values. Returns `(value,
/// bytes_consumed)`. Rejects 3+ byte sequences (overflow beyond u8),
/// truncated continuations, **and non-minimal encodings**.
///
/// ⛔ **One encoding per varint `[MUST]` (Y-2, post-`0.8.3.25` §3).** *"A
/// varint of more than one byte whose final byte is `0x00` … is malformed. In
/// a `peer_id` it does not decode (§7.4: 400 `invalid_request`)."*
///
/// This decoder accepted `0x81 0x00` as `1`, so **one identity had two
/// `peer_id` strings** — and the damage is not cosmetic. A `peers` scope
/// matches by byte equality (§5.2), so the second spelling fails to exclude
/// its own peer at a verifier that compares bytes and excludes it at one that
/// decodes first: *a cross-peer split on an exclusion*, which is the class
/// §5.2 pins rather than leaves open. The same argument makes the rule belong
/// in the **decoder** rather than at the `peer_id` field: a non-minimal varint
/// that any call site decodes is a second name for an identity, wherever it
/// was read.
fn read_varint_u8(bytes: &[u8]) -> Result<(u8, usize), CryptoError> {
    if bytes.is_empty() {
        return Err(CryptoError::InvalidPeerId("varint: empty input".into()));
    }
    let b0 = bytes[0];
    if b0 < 0x80 {
        return Ok((b0, 1));
    }
    if bytes.len() < 2 {
        return Err(CryptoError::InvalidPeerId(
            "varint: truncated continuation".into(),
        ));
    }
    let b1 = bytes[1];
    if b1 & 0x80 != 0 {
        return Err(CryptoError::InvalidPeerId(
            "varint: value exceeds u8 (3+ byte sequence)".into(),
        ));
    }
    // Y-2 minimality: a continuation byte that contributes nothing is a second
    // encoding of a value that already had one. Stated as Y-2 states it — the
    // *final* byte is `0x00` — rather than as "the value fits in one byte", so
    // the rule reads the same here as in a 9-byte u64 decoder.
    if b1 == 0x00 {
        return Err(CryptoError::InvalidPeerId(
            "varint: non-minimal encoding (final byte 0x00) — one encoding per \
             varint (Y-2)"
                .into(),
        ));
    }
    let value = ((b0 & 0x7F) as u16) | ((b1 as u16) << 7);
    if value > 255 {
        return Err(CryptoError::InvalidPeerId(format!(
            "varint: value {} exceeds u8",
            value
        )));
    }
    Ok((value as u8, 2))
}

/// The point a 32-byte Ed25519 encoding names, **only if the encoding is the
/// canonical one** (C §2 item 7): `y < p`, and not `x = 0` with the sign bit
/// set. Decompression reduces `y` mod `p` and negates a zero `x` to itself, so
/// both non-canonical forms decompress — and re-compress to different bytes,
/// which is the test. An encoding that decodes to no point is `None` too.
fn ed25519_canonical_point(bytes: &[u8; 32]) -> Option<curve25519_dalek::edwards::EdwardsPoint> {
    let point = curve25519_dalek::edwards::CompressedEdwardsY(*bytes).decompress()?;
    (point.compress().as_bytes() == bytes).then_some(point)
}

/// Entity type for peer (keypair) entities. PR-1 (PROPOSAL-SYSTEM-PEER-RENAME):
/// V7 type tag renamed `system/identity` → `system/peer`.
pub const TYPE_PEER: &str = "system/peer";

/// An Ed25519 keypair for signing and identity.
pub struct Keypair {
    inner: ed25519_dalek::SigningKey,
}

impl Keypair {
    /// Generate a new random keypair.
    pub fn generate() -> Self {
        use rand::rngs::OsRng;
        Self {
            inner: ed25519_dalek::SigningKey::generate(&mut OsRng),
        }
    }

    /// Create a keypair from a 32-byte seed (deterministic).
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            inner: ed25519_dalek::SigningKey::from_bytes(&seed),
        }
    }

    /// Sign a message, returning a 64-byte Ed25519 signature.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.inner.sign(message).to_bytes()
    }

    /// Verify a signature against a public key (static method).
    ///
    /// ⛔ **Strict, and exactly strict** (post-`0.8.3.30` C §2 item 7, §7.3
    /// `[MUST]`): RFC 8032 §5.1.7 refusing exactly `S ≥ L`; a non-canonical
    /// or point-less encoding of `A` or `R`; `A` or `R` of small order; and
    /// the cofactorless equation failing. A **mixed-order** `A` whose
    /// cofactorless equation holds is ACCEPTED — no subgroup check, which
    /// would refuse more than the set. Two peers must agree on the same bytes.
    ///
    /// `ed25519_dalek`'s lenient `verify` accepted a non-canonical `A`
    /// (`VerifyingKey::from_bytes` decompresses without a canonical test and
    /// hashes the bytes as given) and small-order points. Its `verify_strict`
    /// refuses `S ≥ L`, small-order `A`/`R` and — because it compares the
    /// recomputed `R` by its canonical encoding — a non-canonical `R`; the
    /// canonical test on `A` is ours. Instrument: keystone's
    /// `ed25519-strict` corpus, `test-vectors/ed25519-strict/`.
    pub fn verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mut r_bytes = [0u8; 32];
        r_bytes.copy_from_slice(&sig_bytes[..32]);
        let a = ed25519_canonical_point(public_key).ok_or(CryptoError::InvalidSignature)?;
        let r = ed25519_canonical_point(&r_bytes).ok_or(CryptoError::InvalidSignature)?;
        if a.is_small_order() || r.is_small_order() {
            return Err(CryptoError::InvalidSignature);
        }
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(public_key)
            .map_err(|_| CryptoError::InvalidSignature)?;
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Get the raw 32-byte public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.inner.verifying_key().to_bytes()
    }

    /// The [`KeyType`] this keypair signs under — `Ed25519`. Single source
    /// of truth for the `system/peer` / authenticate `key_type` entity-data
    /// string (v7.67 Phase 2 — no hardcoded `"ed25519"` literal on the wire).
    pub const fn key_type(&self) -> KeyType {
        KeyType::Ed25519
    }

    /// Get the verifying (public) key.
    pub fn public_key(&self) -> ed25519_dalek::VerifyingKey {
        self.inner.verifying_key()
    }

    /// Derive the PeerID for this keypair — canonical form per V7 §1.5
    /// v7.65 (Ed25519 → `hash_type=0x00` identity-multihash).
    pub fn peer_id(&self) -> PeerId {
        PeerId::from_public_key(&self.public_key_bytes())
    }

    /// Derive the PeerID with explicit `hash_type` — Ed25519
    /// construction gate. Under V7 §1.5 v7.65 the only canonical form
    /// for Ed25519 is `HASH_TYPE_IDENTITY`; this method refuses
    /// `HASH_TYPE_SHA256` for fresh construction per Amendment 3
    /// (canonical-form mandate). The legacy live-mint
    /// `from_public_key_sha256` helper was removed in v7.66 §3; tests
    /// that need SHA-256-form fixtures synthesize them via raw varint +
    /// digest assembly (the wire-acceptance decode path remains
    /// permissive — see [`PeerId::decode`]).
    pub fn peer_id_with_hash_type(&self, hash_type: u8) -> Result<PeerId, CryptoError> {
        PeerId::from_public_key_with_hash_type(&self.public_key_bytes(), hash_type)
    }

    /// Get the raw 32-byte secret key (seed).
    ///
    /// **Use sparingly.** This is the single point through which raw
    /// secret bytes leave the type. Every materialization downstream of
    /// this method is auditable as a keystore-boundary surface.
    /// For in-process duplication of a Keypair, prefer
    /// [`Self::clone_inner`] — it clones the internal Ed25519 state
    /// without exposing seed bytes to caller code.
    pub fn secret_key_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// Duplicate this keypair in-process without materializing the seed.
    ///
    /// Equivalent to `Keypair::from_seed(self.secret_key_bytes())`
    /// but never exposes a raw `[u8; 32]` to caller code; the secret
    /// material stays inside the `ed25519_dalek::SigningKey` clone.
    /// Use this anywhere a Keypair needs to be moved into a sibling
    /// struct (e.g. building a `PeerShared` from an existing `Peer`).
    ///
    /// `Keypair` deliberately does not implement `Clone` so that
    /// duplication is always an explicit, audit-visible act — see
    /// the audit doc cited on [`Self::secret_key_bytes`].
    pub fn clone_inner(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }

    /// Get the public key as a base64 string.
    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public_key_bytes())
    }

    /// Encode the private key as a PEM string. Same format as
    /// [`Self::save_to_file`] but without the IO — used by the SDK's
    /// `IdentityBundle` to ship keypair material as bytes regardless
    /// of consumer storage backend (filesystem / OPFS / IPC / etc.).
    pub fn to_pem(&self) -> String {
        let encoded = BASE64.encode(self.inner.to_bytes());
        format!(
            "-----BEGIN ENTITY PRIVATE KEY-----\n{}\n-----END ENTITY PRIVATE KEY-----\n",
            encoded
        )
    }

    /// Decode a keypair from a PEM string produced by [`Self::to_pem`]
    /// (or by [`Self::save_to_file`]).
    pub fn from_pem(pem: &str) -> Result<Self, CryptoError> {
        let b64 = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        let decoded = BASE64
            .decode(b64.trim())
            .map_err(|e| CryptoError::IoError(format!("base64 decode: {}", e)))?;
        let seed: [u8; 32] = decoded
            .try_into()
            .map_err(|_| CryptoError::IoError("private key must be 32 bytes".into()))?;
        Ok(Self::from_seed(seed))
    }

    /// Save the keypair to a file (PEM-wrapped private key + `.pub` file).
    ///
    /// The private key is written `0600` via [`write_private_key_file`]; the
    /// `.pub` sidecar is deliberately left at the process umask, because it is
    /// public by construction.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CryptoError> {
        let pem = self.to_pem();
        write_private_key_file(path, &pem)?;

        // Write public key file
        let pub_path = path.with_extension("pub");
        let pub_line = format!(
            "entity-ed25519 {} {}\n",
            self.public_key_base64(),
            self.peer_id()
        );
        std::fs::write(pub_path, pub_line).map_err(|e| CryptoError::IoError(e.to_string()))?;

        Ok(())
    }

    /// Load a keypair from a PEM-wrapped private key file.
    pub fn load_from_file(path: &Path) -> Result<Self, CryptoError> {
        let contents =
            std::fs::read_to_string(path).map_err(|e| CryptoError::IoError(e.to_string()))?;
        Self::from_pem(&contents)
    }

    /// Check if a keypair file exists at the given path.
    pub fn exists_at(path: &Path) -> bool {
        path.exists()
    }

    /// Create a `system/peer` entity for this keypair.
    ///
    /// V7 §3.5 v7.65: data is ECF-encoded `{key_type, public_key}` only;
    /// `peer_id` is NOT part of the hashable basis (Amendment 1+2 — P×I
    /// primitive discipline). `content_hash(system/peer)` is a pure function
    /// of `(public_key, key_type)` and invariant under wire-form `peer_id`
    /// choice. Pinned `key_type` string is `"ed25519"` per V7 §3.5 v7.66
    /// (no longer "e.g.").
    pub fn peer_entity(&self) -> Result<Entity, CryptoError> {
        peer_entity_from_components(&self.public_key_bytes())
    }

    /// Compute `content_hash(system/peer)` for this keypair — V7 §1.4 path
    /// segment value at non-universal-root positions. Under v7.65 this is
    /// the unique cryptographic identity per `(public_key, key_type)`.
    pub fn peer_identity_hash(&self) -> entity_hash::Hash {
        self.peer_entity()
            .expect("system/peer entity for own keypair is always constructible")
            .content_hash
    }
}

/// Construct a `system/peer` entity for an Ed25519 keypair — V7 §3.5
/// v7.65 / v7.66 §3.5 pin.
///
/// Convenience wrapper around [`peer_entity_from_components_with_key_type`]
/// for the production Ed25519 path. Data is ECF-encoded `{key_type,
/// public_key}` only with `key_type = "ed25519"` (canonical entity-data
/// string per V7 §3.5 v7.66). `peer_id` is NOT a hashable field
/// (v7.65 Amendment 1+2 — P×I primitive discipline). The resulting
/// `content_hash` is a pure function of `(public_key, key_type)` and
/// invariant under wire-form `peer_id` choice; cap chains, signatures,
/// and identity bindings inherit this invariance.
pub fn peer_entity_from_components(public_key: &[u8; 32]) -> Result<Entity, CryptoError> {
    peer_entity_from_components_with_key_type(public_key, KeyType::Ed25519)
}

/// Construct a `system/peer` entity from raw components for any
/// allocated `key_type` per V7 §1.5 v7.66 reserved-range table —
/// **always at the ECFv1-SHA-256 floor**
/// (V7 §4.5a item 1a, v7.77).
///
/// There is deliberately **no format parameter**. `system/peer` is the one
/// entity on the wire/identity surface with no author-chosen content: its data
/// is wholly recoverable from the public peer-id, so every consumer *derives*
/// its hash rather than fetching it (`SPECIFICATION-FORMAT.md` §8.4.6
/// `[derive-to-meet]`). Pinning it to the floor makes the identity hash the
/// same bytes on every connection in the network rather than merely within
/// one, so `signature.signer`, cap `granter`/`grantee`, and the `{peer_id_hex}`
/// path segment are **one value** instead of two that coincide only while the
/// active format happens to be the floor.
///
/// It is the single exception to §1.2's "a peer's persistent state is uniformly
/// its home format": a non-floor-home peer stores its own `system/peer` entity
/// at its floor hash, and nothing else changes. §4.5a item 4 names *two
/// derivation functions* as the defect this prevents — an impl that derives an
/// identity hash for a path segment and authors one for an equality check is
/// using **one** function, and that is the conformant shape.
pub fn peer_entity_from_components_with_key_type(
    public_key: &[u8],
    key_type: KeyType,
) -> Result<Entity, CryptoError> {
    if public_key.len() != key_type.public_key_len() {
        return Err(CryptoError::InvalidPublicKey);
    }
    let data_value = entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("key_type"),
            entity_ecf::text(key_type.label()),
        ),
        (
            entity_ecf::text("public_key"),
            entity_ecf::Value::Bytes(public_key.to_vec()),
        ),
    ]);
    let data = entity_ecf::to_ecf(&data_value);
    // The floor, unconditionally — NOT `default_hash_format()`. The home
    // format must not reach this call: that is what item 1a excepts.
    Entity::new_with_format(TYPE_PEER, data, entity_hash::HASH_ALGORITHM_SHA256)
        .map_err(|e| CryptoError::IdentityError(e.to_string()))
}

/// Compute `content_hash(system/peer)` for an Ed25519 peer with known
/// `public_key`. V7 §1.4 v7.65: pure function of `public_key` (and
/// key_type, fixed to Ed25519). Single cryptographic identity per keypair.
pub fn peer_identity_hash(public_key: &[u8; 32]) -> Result<entity_hash::Hash, CryptoError> {
    Ok(peer_entity_from_components(public_key)?.content_hash)
}

/// Compute `content_hash(system/peer)` for any allocated `key_type`.
/// v7.66 §4 / agility-validation surface 4 (P×I primitive discipline
/// applies uniformly).
pub fn peer_identity_hash_with_key_type(
    public_key: &[u8],
    key_type: KeyType,
) -> Result<entity_hash::Hash, CryptoError> {
    Ok(peer_entity_from_components_with_key_type(public_key, key_type)?.content_hash)
}

/// Synthesize a PeerID for a fixture with arbitrary `key_type` /
/// `hash_type` / `digest` bytes. Used to exercise wire-decode paths
/// (AGILITY-UNKNOWN-1 regression guards, length-agnostic decoder tests)
/// where the test deliberately constructs a peer_id with a `key_type`
/// outside the impl's supported set to verify the rejection surface
/// (`400 unsupported_key_type`).
///
/// **Do NOT call from production paths.** Mint paths must derive
/// canonical form via [`PeerId::from_public_key`] /
/// [`PeerId::from_public_key_with_key_type`].
pub fn synthesize_peer_id_for_fixture(key_type: u8, hash_type: u8, digest: &[u8]) -> PeerId {
    let mut raw = Vec::with_capacity(4 + digest.len());
    push_varint_u8(&mut raw, key_type);
    push_varint_u8(&mut raw, hash_type);
    raw.extend_from_slice(digest);
    PeerId(bs58::encode(&raw).into_string())
}

/// §5.4's `validate_absolute_path` **`.21` clause** `[MUST]` (0.8.3.21): *"a
/// segment that decodes as a peer-id in a form §1.5 does not admit names no
/// peer"* → the path fails validation, `400 invalid_path`.
///
/// Run **after** [`entity_entity::EntityUri::validate_absolute_path`], which
/// owns the structural half (absolute, no empty segments, first segment
/// syntactically a peer-id). This is the semantic half and it is a separate
/// function for a reason that is structural, not stylistic:
///
/// ⛔ **`entity-entity` CANNOT host this check — `entity-crypto` depends on
/// `entity-entity`, so the reverse edge is a cycle.** §1.5's form table needs
/// Base58 + the varint `key_type`/`hash_type` decode + the per-key-type
/// canonical-form map, all of which live here. Restating that table one crate
/// down would be a second copy of the table `0.8.3.16` consolidated, and the
/// copy drifts silently: a `key_type` allocated here and not there admits a
/// form at the path boundary that the handshake refuses.
///
/// ⚠ **Residual, stated because a partial check reads exactly like a total
/// one.** The `.21` clause is installed at the boundaries that are above
/// `entity-crypto` in the DAG and that answer a caller — the wire dispatch
/// path in `core/peer/connection.rs` and capability scope validation. The
/// `core/store` and `core/tree` path validators still run the structural half
/// only, because neither crate depends on `entity-crypto`. That is sound
/// today — nothing reaches them without passing a boundary that does run this
/// — and it is exactly the shape that stops being sound the moment a new
/// ingress lands. The real fix is to move `KeyType` and the §1.5 table below
/// both crates; that is a refactor, not this unit.
///
/// `Ok(())` for a path whose first segment is canonical, and for any input
/// the structural validator would have rejected anyway (this function does not
/// re-litigate structure).
pub fn check_path_peer_id_form(path: &str) -> Result<(), String> {
    let after_slash = match path.strip_prefix('/') {
        Some(rest) => rest,
        None => return Ok(()),
    };
    let first = match after_slash.find('/') {
        Some(idx) => &after_slash[..idx],
        None => after_slash,
    };

    // "if decode_peer_id(segments[0]) DECODES and not is_canonical_peer_id(…)"
    // — a segment that does not decode at all is the structural validator's
    // business (`is_peer_id`), not this clause's.
    let Ok(dec) = PeerId::from(first).decode() else {
        return Ok(());
    };
    // ⭐ **§5.4's clause is `has_declared_form(kt) and not
    // in_declared_form(kt, ht, digest)` — the TABLES, not what we implement
    // `[MUST]` (`0.8.3.24`).** The pseudocode spells both halves:
    //
    // ```
    // if decode_peer_id(segments[0]) decodes as (kt, ht, digest)
    //    and has_declared_form(kt) and not in_declared_form(kt, ht, digest):
    //   return error("non-canonical peer_id segment")
    // ```
    //
    // ⚠ **The ARM below was right and the PREDICATE under it was wrong, which
    // is the harder half to see** (`X-5`). This site already argued that
    // *"the literal reading conflates ALLOCATED with IMPLEMENTED"* and left an
    // unallocated `key_type` addressable — and `0.8.3.24` then wrote that
    // reading into the pseudocode as `has_declared_form`, confirming it. But
    // the test was `classify_form`, so **implemented** stood in for
    // **has a declared form**, and the two differ on eight codes: a
    // non-canonical `0x03` (ML-DSA-65, which HAS a declared form) was let
    // through as *"addressable"* when §5.4 refuses it, and so were `0x04`–`0x0A`.
    // A correct arm reached through the wrong predicate reads exactly like a
    // correct check.
    //
    // The narrower reading's own justification is unchanged and is now the
    // spec's: §1.5 (`0.8.3.24`) — *"a `key_type` with no declared form is left
    // addressable, because the universal address space addresses identities
    // this peer cannot verify (§1.4), and refusing them would make an older
    // peer refuse every path rooted at a future algorithm's peer-ids."* It
    // also keeps go's `universal_address_space` fixture (`key_type 0x00`,
    // `hash_type 0x38`) green, which is how we measured the question in the
    // first place. `0x00` is Reserved AND has no declared form, so it is left
    // to the `is_peer_id` shape check under either predicate.
    if !has_declared_form(dec.key_type) {
        return Ok(());
    }
    if in_declared_form(dec.key_type, dec.hash_type, dec.digest.len()) {
        return Ok(());
    }
    Err(format!(
        "first segment '{}' decodes as a peer-id in a form §1.5 does not admit \
         (key_type {:#04x} / hash_type {:#04x}, {}-byte digest; the declared form is \
         hash_type {:#04x} with a {}-byte digest) — it names no peer (§5.4, 0.8.3.21)",
        first,
        dec.key_type,
        dec.hash_type,
        dec.digest.len(),
        canonical_hash_type_of(dec.key_type).unwrap_or_default(),
        declared_digest_length(dec.key_type).unwrap_or_default(),
    ))
}

/// Construct a legacy SHA-256-form Ed25519 PeerID **for wire-acceptance
/// decode-parity fixtures only** per v7.66 §3.4.
///
/// ⚠ **`0.8.3.21` changed what this fixture IS.** It used to build a value the
/// wire-acceptance carve-out required decoders to accept and canonicalize on
/// storage. §1.5 no longer admits the form, so what it builds is now a
/// **non-peer-id**, and its only remaining use is as the negative fixture that
/// drives the refusals — at `hello`, at a `peers` value, and as a path's first
/// segment. Kept for exactly that.
///
/// **Do NOT call from production mint paths.** This function exists
/// only to keep conformance fixtures shippable; if you find yourself
/// reaching for it outside a test or fixture-corpus utility, you almost
/// certainly want [`PeerId::from_public_key`] instead.
pub fn legacy_sha256_peer_id_fixture(public_key: &[u8; 32]) -> PeerId {
    let digest = Sha256::digest(public_key).to_vec();
    let mut raw = Vec::with_capacity(2 + digest.len());
    push_varint_u8(&mut raw, KEY_TYPE_ED25519);
    push_varint_u8(&mut raw, HASH_TYPE_SHA256);
    raw.extend_from_slice(&digest);
    PeerId(bs58::encode(&raw).into_string())
}

/// A peer identifier: Base58-encoded `key_type || hash_type || digest`
/// per V7 §1.5 v7.64. Two forms are supported indefinitely:
/// - **Identity multihash** (`hash_type = 0x00`, recommended): `digest = public_key`.
///   The PeerID is self-resolving — [`Self::derive_public_key`] returns `Some`.
/// - **SHA-256 fingerprint** (`hash_type = 0x01`, legacy): `digest = SHA-256(public_key)`.
///   The PeerID hides the key until handshake; [`Self::derive_public_key`] returns `None`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerId(String);

/// Decoded components of a PeerID. `digest` length varies by `(key_type,
/// hash_type)`; for Ed25519 + identity it's the 32-byte public_key, for
/// SHA-256 form it's the 32-byte fingerprint. Length-agnostic per V7 §2.8
/// PIM-5 (future key types may use longer digests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPeerId {
    pub key_type: u8,
    pub hash_type: u8,
    pub digest: Vec<u8>,
}

/// What is wrong with a decoded peer-id's **form**, at the granularity §4.7's
/// refusal order needs `[MUST]` (0.8.3.16).
///
/// `PeerId::validate` collapses three different facts into two error variants,
/// and §4.7 gives them two different codes at two different steps:
///
/// - an unallocated or unimplemented `key_type` **or `hash_type`** is a
///   **key-type fact** — step 7, `400 unsupported_key_type` (0.8.3.16: *"a
///   `peer_id` with an unallocated or unimplemented `hash_type` → `400
///   unsupported_key_type`; `invalid_request` only if it does not decode"*);
/// - a digest whose length contradicts the `(key_type, hash_type)` pair it
///   declares does not decode **as a peer-id of that form** — step 4
///   **structure**, `400 invalid_request`.
///
/// So this is the classification the connect path dispatches on. It exists
/// because the alternative — matching on an error's message text — is the shape
/// that silently stops working, and because answering `invalid_request` for a
/// `hash_type` tells an honest caller to fix a request whose only defect is a
/// form this peer does not implement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIdForm {
    /// `(key_type, hash_type)` is a form this peer implements, and the digest
    /// length matches it.
    Supported,
    /// The `key_type` varint names no allocated, implemented key type.
    UnsupportedKeyType(u8),
    /// The `key_type` is implemented but the `hash_type` is unallocated, or the
    /// pair is one this peer does not implement (e.g. Ed448 in identity form —
    /// §1.5 pins Ed448 to SHA-256-form). Carries the `hash_type`.
    UnsupportedHashType(u8),
    /// The form is implemented; the digest length is not the one it implies.
    MalformedDigest { expected: usize, actual: usize },
}

impl DecodedPeerId {
    /// Classify this decoded peer-id's `(key_type, hash_type, digest-length)`
    /// form — **the single home of the accepted-form table** (§1.5; §4.7 step 7;
    /// 0.8.3.16, 0.8.3.21).
    ///
    /// ⭐ **ONE `hash_type` per `key_type`, and that is the whole table now**
    /// (§1.5, 0.8.3.21): *"a value that decodes with any other `hash_type` —
    /// for example the SHA-256 form of an Ed25519 key — is **not a
    /// peer-id**."* So the accepted set is exactly
    /// [`KeyType::canonical_hash_type`] and there is no second spelling of an
    /// identity: every comparison of peer-ids is byte equality, and no
    /// comparison needs a public key.
    ///
    /// ⛔ **This used to accept BOTH forms for Ed25519** — the v7.65
    /// Amendment 4 wire-acceptance carve-out — and that carve-out is the
    /// source of every `peers` defect ruled at `0.8.2.29` and `0.8.3.20`. Its
    /// only stated justification was backward compatibility with older
    /// implementations, and there are none; the proposal that kept it called
    /// it *"hygienic compatibility, not load-bearing."* A hash-form spelling
    /// cannot be turned back into the key, so every comparison against one
    /// needed a key lookup, and the lookups were the bug. Removing the second
    /// spelling deletes `canonical_peer_id`, `resolve_peer_scope`,
    /// `recorded_public_key`, lazy canonicalization and the include/exclude
    /// asymmetry — all of which existed only to reconcile two spellings.
    ///
    /// Ed448 and `0xFE` are unaffected: SHA-256-form **is** their canonical
    /// form (Ed448's 57-byte key does not fit the identity form).
    pub fn classify_form(&self) -> PeerIdForm {
        let kt = match KeyType::from_byte(self.key_type) {
            Ok(k) => k,
            Err(_) => return PeerIdForm::UnsupportedKeyType(self.key_type),
        };
        // §1.5's canonical-form table, consulted rather than restated — a
        // second list here is a list that drifts from `derive_peer_id`, and
        // the drift would admit a form we cannot construct.
        if self.hash_type != kt.canonical_hash_type() {
            return PeerIdForm::UnsupportedHashType(self.hash_type);
        }
        // Digest length is implied by the form: identity form carries the raw
        // public key, SHA-256 form carries a 32-byte digest.
        let expected = if self.hash_type == HASH_TYPE_IDENTITY {
            kt.public_key_len()
        } else {
            32
        };
        if self.digest.len() != expected {
            return PeerIdForm::MalformedDigest {
                expected,
                actual: self.digest.len(),
            };
        }
        PeerIdForm::Supported
    }
}

impl PeerId {
    /// Derive a PeerID from a raw 32-byte Ed25519 public key, canonical
    /// identity-multihash form (V7 §1.5 v7.65 canonical-form mandate).
    /// The resulting PeerID embeds the public_key directly:
    /// [`Self::derive_public_key`] returns `Some`.
    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        // SAFETY: HASH_TYPE_IDENTITY is always supported.
        Self::from_public_key_with_hash_type(public_key, HASH_TYPE_IDENTITY)
            .expect("identity hash_type is always supported")
    }

    /// Derive a PeerID with explicit `hash_type` — Ed25519 construction
    /// gate per V7 §1.5 v7.65 Amendment 3 (canonical-form mandate).
    /// `HASH_TYPE_SHA256` is rejected at fresh construction; the wire-
    /// decode path ([`Self::decode`]) remains permissive per §5
    /// wire-acceptance carve-out. The legacy live-mint helper
    /// `from_public_key_sha256` was removed in v7.66 §3.
    ///
    /// For non-Ed25519 allocations (e.g., `KeyType::ExperimentalTest`),
    /// use [`Self::from_public_key_with_key_type`].
    pub fn from_public_key_with_hash_type(
        public_key: &[u8; 32],
        hash_type: u8,
    ) -> Result<Self, CryptoError> {
        match hash_type {
            HASH_TYPE_IDENTITY => Self::encode_raw(KeyType::Ed25519, hash_type, public_key),
            HASH_TYPE_SHA256 => Err(CryptoError::InvalidPeerId(
                "V7 §1.5 v7.65: SHA-256-form is legacy-decode-only for Ed25519; \
                 canonical form is HASH_TYPE_IDENTITY (Amendment 3)"
                    .into(),
            )),
            other => Err(CryptoError::InvalidPeerId(format!(
                "unsupported hash_type for derivation: {:#04x}",
                other
            ))),
        }
    }

    /// Derive a PeerID in canonical form for any allocated `key_type`.
    /// v7.66 §4 agility-validation surface 1 (multikey wire-format
    /// construction).
    ///
    /// `public_key.len()` MUST equal `key_type.public_key_len()`. The
    /// canonical `hash_type` is selected from `key_type.canonical_hash_type()`:
    /// Ed25519 → identity (digest = public_key); `ExperimentalTest` →
    /// SHA-256 (digest = SHA-256(public_key)).
    pub fn from_public_key_with_key_type(
        public_key: &[u8],
        key_type: KeyType,
    ) -> Result<Self, CryptoError> {
        if public_key.len() != key_type.public_key_len() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Self::encode_raw(key_type, key_type.canonical_hash_type(), public_key)
    }

    /// Shared assembly: digest selection per `hash_type` (identity uses
    /// raw public_key; SHA-256 hashes it), then `varint(key_type) ||
    /// varint(hash_type) || digest` per V7 §1.5 / §7.3, Base58-encoded.
    fn encode_raw(
        key_type: KeyType,
        hash_type: u8,
        public_key: &[u8],
    ) -> Result<Self, CryptoError> {
        let digest: Vec<u8> = match hash_type {
            HASH_TYPE_IDENTITY => public_key.to_vec(),
            HASH_TYPE_SHA256 => Sha256::digest(public_key).to_vec(),
            other => {
                return Err(CryptoError::InvalidPeerId(format!(
                    "unsupported hash_type: {:#04x}",
                    other
                )))
            }
        };
        let mut raw = Vec::with_capacity(4 + digest.len());
        push_varint_u8(&mut raw, key_type.byte());
        push_varint_u8(&mut raw, hash_type);
        raw.extend_from_slice(&digest);
        Ok(Self(bs58::encode(&raw).into_string()))
    }

    /// Derive an identity-multihash-form PeerID from a keypair (default).
    pub fn from_keypair(keypair: &Keypair) -> Self {
        Self::from_public_key(&keypair.public_key_bytes())
    }

    /// Decode the PeerID into its `(key_type, hash_type, digest)` components.
    /// V7 §1.5 v7.66: `key_type` and `hash_type` are LEB128 varints — for
    /// codes 0–127 a single byte each (so v7.65 Ed25519 PeerIDs decode
    /// byte-for-byte identically), for codes ≥128 (e.g., `0xFE`) two
    /// bytes each. Length-agnostic for the digest: any remaining bytes
    /// after the two varints are the digest (PIM-5 forward-compat).
    pub fn decode(&self) -> Result<DecodedPeerId, CryptoError> {
        let raw = bs58::decode(&self.0)
            .into_vec()
            .map_err(|e| CryptoError::InvalidPeerId(format!("base58 decode: {}", e)))?;
        let (key_type, n1) = read_varint_u8(&raw)?;
        let (hash_type, n2) = read_varint_u8(&raw[n1..])?;
        if raw.len() <= n1 + n2 {
            return Err(CryptoError::InvalidPeerId(format!(
                "peer-id too short: {} bytes (need >= {} for varints + 1 digest byte)",
                raw.len(),
                n1 + n2 + 1
            )));
        }
        Ok(DecodedPeerId {
            key_type,
            hash_type,
            digest: raw[n1 + n2..].to_vec(),
        })
    }

    /// Extract `(public_key, key_type)` from an identity-multihash-form PeerID
    /// (V7 §7.4 `derive_peer_from_peer_id` helper). Returns `None` for
    /// SHA-256-form PeerIDs (fingerprint — public_key must come from a
    /// separate exchange), and for length mismatches against the key_type's
    /// expected public_key size.
    ///
    /// The returned `public_key` is the raw key bytes; the caller is
    /// responsible for any per-key-type validity check (e.g. Ed25519 point
    /// decompression) before using it for verification.
    pub fn derive_public_key(&self) -> Option<(Vec<u8>, u8)> {
        let dec = self.decode().ok()?;
        if dec.hash_type != HASH_TYPE_IDENTITY {
            return None;
        }
        let kt = KeyType::from_byte(dec.key_type).ok()?;
        if dec.digest.len() != kt.public_key_len() {
            return None;
        }
        Some((dec.digest, dec.key_type))
    }

    /// Validate that this PeerID has a well-formed shape: Base58-decodable,
    /// supported `key_type`, supported `hash_type`, digest length matches
    /// the `(key_type, hash_type)` pair. Accepts BOTH identity- and
    /// SHA-256-form for Ed25519 (wire-acceptance carve-out per V7 §1.5
    /// v7.65 Amendment 4); for `0xFE` only the canonical SHA-256-form is
    /// accepted (no legacy decode parity to preserve — it's a fresh v7.66
    /// allocation).
    /// This is [`Self::classify_form`] rendered back into the two-variant error
    /// this function has always returned, so existing callers are unchanged. A
    /// caller that needs §4.7's step-4-vs-step-7 split — the connect handler —
    /// calls `classify_form` instead; **the pair table lives there and only
    /// there**, so the two cannot disagree about which forms this peer accepts.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let dec = self.decode()?;
        match dec.classify_form() {
            PeerIdForm::Supported => Ok(()),
            PeerIdForm::UnsupportedKeyType(b) => Err(CryptoError::UnsupportedKeyType(b)),
            PeerIdForm::UnsupportedHashType(ht) => Err(CryptoError::InvalidPeerId(format!(
                "key_type {:#04x} does not accept hash_type {:#04x} \
                 (allocated: 0x00 identity, 0x01 sha256; Ed448 and 0xFE are SHA-256-form only)",
                dec.key_type, ht
            ))),
            PeerIdForm::MalformedDigest { expected, actual } => {
                Err(CryptoError::InvalidPeerId(format!(
                    "key_type {:#04x} / hash_type {:#04x} digest must be {} bytes, got {}",
                    dec.key_type, dec.hash_type, expected, actual
                )))
            }
        }
    }

    /// Verify that this PeerID was derived from the given public key,
    /// **under whichever `hash_type` the PeerID declares**. Works for both
    /// identity-form (digest == public_key) and SHA-256-form
    /// (digest == SHA-256(public_key)). Length-agnostic over `public_key`
    /// to admit non-32-byte keys (e.g., `0xFE`'s 64-byte synthetic key).
    /// ⛔ **The `hash_type` must be the one §1.5 DECLARES for the `key_type`
    /// `[MUST]` (`0.8.3.21`).** This used to accept either `hash_type` for any
    /// `key_type` — the pre-`.21` two-spelling carve-out — which made it
    /// answer `true` for the SHA-256 spelling of an Ed25519 key, a value §1.5
    /// no longer admits as a peer-id at all. §4.6 step 3 binds an identity on
    /// this function's answer, so a `true` here is an admission: the
    /// permissiveness was load-bearing in the one direction that matters.
    ///
    /// It was unreachable in practice — `process_hello` refuses the form at
    /// step 7 and §4.6 step 3 requires the two `peer_id`s to match — but
    /// "unreachable through the paths that exist today" is a property of the
    /// callers, and this is a `pub fn`.
    pub fn verify_public_key_bytes(&self, public_key: &[u8]) -> bool {
        let dec = match self.decode() {
            Ok(d) => d,
            Err(_) => return false,
        };
        if canonical_hash_type_of(dec.key_type) != Some(dec.hash_type) {
            return false;
        }
        match dec.hash_type {
            HASH_TYPE_IDENTITY => dec.digest.as_slice() == public_key,
            HASH_TYPE_SHA256 => dec.digest.as_slice() == Sha256::digest(public_key).as_slice(),
            _ => false,
        }
    }

    /// Ed25519-specialized public_key verification — the common path.
    /// Delegates to [`Self::verify_public_key_bytes`].
    pub fn verify_public_key(&self, public_key: &[u8; 32]) -> bool {
        self.verify_public_key_bytes(public_key.as_slice())
    }

    /// Compute the `{peer_id_hex}` content_hash for this PeerID without
    /// any external lookup. Works only for identity-multihash form
    /// (`hash_type = 0x00`), where the public_key is recoverable from
    /// the PeerID itself. Returns `None` for SHA-256-form PeerIDs —
    /// callers must use [`Self::identity_hex_with_public_key`] passing a
    /// cached public_key (typically from a prior handshake's `system/peer`
    /// entity).
    ///
    /// The returned hex is 66 lowercase hex chars (33-byte content_hash:
    /// algorithm byte + 32-byte digest), matching the V7 §1.4 v7.64
    /// positional rule for non-root peer-naming path segments.
    pub fn identity_hex_local(&self) -> Option<String> {
        let (pk_vec, _kt) = self.derive_public_key()?;
        let pk_arr: [u8; 32] = pk_vec.as_slice().try_into().ok()?;
        peer_identity_hash(&pk_arr).ok().map(|h| h.to_hex())
    }

    /// Compute `{peer_id_hex}` for this PeerID using a provided `public_key`.
    /// Under V7 §1.5 v7.65 the content_hash is invariant under wire-form
    /// peer_id choice, so this returns the same hex regardless of whether
    /// the PeerID is identity- or SHA-256-form. The provided public_key is
    /// verified against the PeerID's digest as defense against caller mixing
    /// up keys.
    pub fn identity_hex_with_public_key(
        &self,
        public_key: &[u8; 32],
    ) -> Result<String, CryptoError> {
        let dec = self.decode()?;
        let matches = match dec.hash_type {
            HASH_TYPE_IDENTITY => dec.digest.as_slice() == public_key.as_slice(),
            HASH_TYPE_SHA256 => dec.digest.as_slice() == Sha256::digest(public_key).as_slice(),
            _ => false,
        };
        if !matches {
            return Err(CryptoError::InvalidPeerId(
                "provided public_key does not match this PeerID's digest".into(),
            ));
        }
        peer_identity_hash(public_key).map(|h| h.to_hex())
    }

    /// Get the PeerID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<String> for PeerId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for PeerId {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

// ---------------------------------------------------------------------------
// Ed448 (v7.67 §3 / Phase 1 validation allocation)
// ---------------------------------------------------------------------------

/// Ed448 keypair (v7.67 §3 Phase 1 validation allocation per V7 §1.5
/// `key_type=0x02`). Wraps the `ed448-goldilocks` crate's `SigningKey`.
///
/// Sized:
/// - seed (secret): [`ED448_SECRET_KEY_LEN`] = 57 bytes
/// - public_key: [`ED448_PUBLIC_KEY_LEN`] = 57 bytes
/// - signature: [`ED448_SIGNATURE_LEN`] = 114 bytes
///
/// Canonical PeerID form is SHA-256-form `(0x02, 0x01)` per v7.65 §4
/// substrate-floor cutoff (57-byte raw pubkey exceeds the floor).
///
/// **Phase 1 scope (v7.67 §13.7):** sign/verify byte-equality across
/// impls on a corpus-pinned test seed is the lock gate. Cross-peer
/// connection handshake with Ed448 lands in Phase 2 (MATRIX-M2).
pub struct Ed448Keypair {
    inner: ed448_goldilocks::SigningKey,
}

impl Ed448Keypair {
    /// Create an Ed448 keypair from a 57-byte seed (RFC 8032).
    pub fn from_seed(seed: &[u8; ED448_SECRET_KEY_LEN]) -> Result<Self, CryptoError> {
        let inner = ed448_goldilocks::SigningKey::try_from(&seed[..])
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(Self { inner })
    }

    /// Sign a message (pure Ed448, no context per RFC 8032 §5.4).
    /// Returns the 114-byte detached signature.
    pub fn sign(&self, message: &[u8]) -> [u8; ED448_SIGNATURE_LEN] {
        use ed448_goldilocks::signature::Signer;
        let sig: ed448_goldilocks::Signature = self.inner.sign(message);
        sig.to_bytes()
    }

    /// Verify a 114-byte Ed448 signature against a 57-byte public key.
    ///
    /// ⛔ **Strict, and exactly strict** (post-`0.8.3.30` C DRAFT 9 item 7,
    /// §7.3): pure Ed448, empty context (RFC 8032 §5.2), refusing exactly
    /// `S ≥ L`; a non-canonical or point-less encoding of `A` or `R`; `A` or
    /// `R` of small order (`[4]P` is the identity); and the **cofactorless**
    /// equation `[S]B = R + [k]A` failing. A **mixed-order** `A` whose
    /// cofactorless equation holds is ACCEPTED — no subgroup check — and a
    /// mixed-order `A` or `R` that holds only under the cofactored equation
    /// is REFUSED. Two peers must agree on the same bytes.
    ///
    /// `ed448-goldilocks`'s own verifier cannot answer this set:
    /// `VerifyingKey::from_bytes` refuses any `A` with a torsion component
    /// (too strict on two genuine accepts), and `EdwardsPoint * scalar` runs
    /// through the 4-isogeny, which **discards** torsion, so it cannot
    /// evaluate the cofactorless equation on a mixed-order point. The
    /// arithmetic below therefore uses only the crate's untwisted
    /// `EdwardsPoint::add`/`double` (complete, torsion-preserving),
    /// `decompress_unchecked`, and reduction mod `L`. `S < L` is a byte
    /// compare because scalar decoding ignores the 57th octet. Variable time
    /// on purpose: every input to verification is public.
    ///
    /// An `A`-side refusal (encoding, small order) is
    /// [`CryptoError::InvalidPublicKey`], as before; every other refusal is
    /// [`CryptoError::InvalidSignature`]. Instrument: keystone's
    /// `ed448-strict` corpus, `test-vectors/ed448-strict/`.
    pub fn verify(
        public_key: &[u8; ED448_PUBLIC_KEY_LEN],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        use ed448_goldilocks::shake::{
            digest::{ExtendableOutput, Update, XofReader},
            Shake256,
        };
        use ed448_goldilocks::{EdwardsPoint, EdwardsScalar, WideEdwardsScalarBytes};

        let a = ed448_strict_decode(public_key).ok_or(CryptoError::InvalidPublicKey)?;
        if ed448_is_small_order(&a) {
            return Err(CryptoError::InvalidPublicKey);
        }
        let sig_bytes: [u8; ED448_SIGNATURE_LEN] = signature
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mut r_enc = [0u8; ED448_PUBLIC_KEY_LEN];
        r_enc.copy_from_slice(&sig_bytes[..ED448_PUBLIC_KEY_LEN]);
        let s_enc = &sig_bytes[ED448_PUBLIC_KEY_LEN..];
        if !ed448_scalar_below_l(s_enc) {
            return Err(CryptoError::InvalidSignature);
        }
        let r = ed448_strict_decode(&r_enc).ok_or(CryptoError::InvalidSignature)?;
        if ed448_is_small_order(&r) {
            return Err(CryptoError::InvalidSignature);
        }
        // k = SHAKE256(dom4(0, "") || R || A || M, 114) mod L.
        let mut h = WideEdwardsScalarBytes::default();
        let mut reader = Shake256::default()
            .chain(b"SigEd448")
            .chain([0u8, 0u8])
            .chain(r_enc)
            .chain(public_key)
            .chain(message)
            .finalize_xof();
        reader.read(&mut h);
        let k = EdwardsScalar::from_bytes_mod_order_wide(&h).to_bytes();
        // The cofactorless equation, on the untwisted points.
        let lhs = ed448_mul_vartime(&EdwardsPoint::GENERATOR, &s_enc[..56]);
        let rhs = r.add(&ed448_mul_vartime(&a, &k));
        if lhs == rhs {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }

    /// Get the raw 57-byte public key bytes.
    pub fn public_key_bytes(&self) -> [u8; ED448_PUBLIC_KEY_LEN] {
        self.inner.verifying_key().to_bytes()
    }

    /// Get the raw 57-byte secret seed bytes. See [`Keypair::secret_key_bytes`]
    /// for the audit-boundary discipline that applies to all raw-secret
    /// surfaces.
    pub fn secret_key_bytes(&self) -> [u8; ED448_SECRET_KEY_LEN] {
        self.inner.to_bytes().into()
    }

    /// Derive the canonical Ed448 PeerID — `(0x02, 0x01)` SHA-256-form
    /// per v7.67 §3.2.
    pub fn peer_id(&self) -> PeerId {
        let pk = self.public_key_bytes();
        // SAFETY: SHA-256-form for the 57-byte key is structurally valid.
        PeerId::from_public_key_with_key_type(&pk, KeyType::Ed448)
            .expect("57-byte Ed448 pubkey canonicalizes to SHA-256-form")
    }

    /// Construct the canonical `system/peer` entity for this Ed448 keypair —
    /// `data = {key_type: "ed448", public_key: <57 bytes>}` (v7.66 §2
    /// two-layer pin; v7.67 §3.3 entity-data string).
    pub fn peer_entity(&self) -> Result<Entity, CryptoError> {
        let pk = self.public_key_bytes();
        peer_entity_from_components_with_key_type(&pk, KeyType::Ed448)
    }

    /// The [`KeyType`] this keypair signs under — `Ed448`. Mirrors
    /// [`Keypair::key_type`] so the handshake reads `key_type` off the
    /// signing identity rather than hardcoding it.
    pub const fn key_type(&self) -> KeyType {
        KeyType::Ed448
    }

    /// Compute `content_hash(system/peer)` for this Ed448 keypair — the
    /// canonical cryptographic identity per `(public_key, key_type)`
    /// (v7.65 §3). Mirrors [`Keypair::peer_identity_hash`].
    pub fn peer_identity_hash(&self) -> entity_hash::Hash {
        self.peer_entity()
            .expect("system/peer entity for own Ed448 keypair is always constructible")
            .content_hash
    }

    /// Encode the 57-byte seed as PEM with the Ed448 algorithm-tagged
    /// header per the V7.67 Phase 2 cohort convention
    /// (`-----BEGIN ENTITY ED448 PRIVATE KEY-----`). The untagged
    /// `ENTITY PRIVATE KEY` header stays reserved for Ed25519 so
    /// [`IdentityKeypair::from_pem`] can dispatch on the header tag.
    pub fn to_pem(&self) -> String {
        let encoded = BASE64.encode(self.secret_key_bytes());
        format!(
            "-----BEGIN ENTITY ED448 PRIVATE KEY-----\n{}\n-----END ENTITY ED448 PRIVATE KEY-----\n",
            encoded
        )
    }

    /// Decode an Ed448 keypair from a PEM string produced by [`Self::to_pem`].
    pub fn from_pem(pem: &str) -> Result<Self, CryptoError> {
        let b64 = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        let decoded = BASE64
            .decode(b64.trim())
            .map_err(|e| CryptoError::IoError(format!("base64 decode: {}", e)))?;
        let seed: [u8; ED448_SECRET_KEY_LEN] = decoded
            .try_into()
            .map_err(|_| CryptoError::IoError("Ed448 private key must be 57 bytes".into()))?;
        Self::from_seed(&seed)
    }

    /// Generate a new random Ed448 keypair.
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed = [0u8; ED448_SECRET_KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(&seed).expect("57 random bytes is a valid Ed448 seed")
    }
}

/// RFC 8032 §5.2.3 decoding, strict: `None` unless the encoding is canonical
/// (no low bit of the last octet set, `y < p`, not `x = 0` with the sign bit
/// set) and names a curve point. Canonical is tested by re-encoding — the
/// encoder emits only the canonical form, so any non-canonical input differs.
/// `decompress_unchecked`, never `decompress`: the latter refuses torsion.
fn ed448_strict_decode(enc: &[u8; ED448_PUBLIC_KEY_LEN]) -> Option<ed448_goldilocks::EdwardsPoint> {
    let p = Option::<ed448_goldilocks::AffinePoint>::from(
        ed448_goldilocks::CompressedEdwardsY(*enc).decompress_unchecked(),
    )?;
    if p.compress().0 != *enc || !bool::from(p.is_on_curve()) {
        return None;
    }
    Some(p.to_edwards())
}

/// Small order: `[4]P` is the identity — exactly `(0, 1)`, `(0, −1)`,
/// `(1, 0)`, `(−1, 0)`. A mixed-order point is NOT small order.
fn ed448_is_small_order(p: &ed448_goldilocks::EdwardsPoint) -> bool {
    p.double().double() == ed448_goldilocks::EdwardsPoint::IDENTITY
}

/// `[s]P` by double-and-add over the little-endian `s`, using only the
/// untwisted addition law so `P`'s torsion component is kept. The crate's
/// `P * scalar` goes through the isogeny and drops it.
fn ed448_mul_vartime(
    p: &ed448_goldilocks::EdwardsPoint,
    s: &[u8],
) -> ed448_goldilocks::EdwardsPoint {
    let mut q = ed448_goldilocks::EdwardsPoint::IDENTITY;
    for i in (0..s.len() * 8).rev() {
        q = q.double();
        if (s[i >> 3] >> (i & 7)) & 1 == 1 {
            q = q.add(p);
        }
    }
    q
}

/// `S < L` for a 57-octet little-endian `S`, as a byte compare: scalar
/// decoding ignores the 57th octet, so it cannot answer this.
fn ed448_scalar_below_l(s: &[u8]) -> bool {
    // L = 2^446 − 13818066809895115352007386748515426880336692474882178609894547503885.
    const L: [u8; 57] = [
        0xf3, 0x44, 0x58, 0xab, 0x92, 0xc2, 0x78, 0x23, 0x55, 0x8f, 0xc5, 0x8d, 0x72, 0xc2, 0x6c,
        0x21, 0x90, 0x36, 0xd6, 0xae, 0x49, 0xdb, 0x4e, 0xc4, 0xe9, 0x23, 0xca, 0x7c, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f, 0x00,
    ];
    if s.len() != L.len() {
        return false;
    }
    for i in (0..L.len()).rev() {
        if s[i] != L[i] {
            return s[i] < L[i];
        }
    }
    false // S == L
}

impl std::fmt::Debug for Ed448Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Don't leak secret material via Debug.
        f.debug_struct("Ed448Keypair")
            .field("public_key", &hex_short(&self.public_key_bytes()))
            .finish_non_exhaustive()
    }
}

fn hex_short(bytes: &[u8]) -> String {
    let n = bytes.len().min(8);
    let head: String = bytes[..n].iter().map(|b| format!("{:02x}", b)).collect();
    format!("{}..", head)
}

/// A peer's signing identity, polymorphic over the allocated `key_type`
/// (v7.67 Phase 2 — MATRIX-M2 Ed448 peer backend). A peer holds exactly
/// one of these; the wire-signing surface (`sign` / `peer_id` /
/// `peer_entity` / `key_type`) dispatches to the concrete scheme so a peer
/// can run as an Ed25519 *or* Ed448 backend and complete a real-wire
/// handshake with peers of either type.
///
/// Verification of *remote* peers does not go through this enum — it uses
/// the static [`verify_for_key_type`] keyed on the remote's decoded
/// `key_type`, since verification needs only public-key bytes.
// Held once per peer (and cloned per connection task), never in a hot
// collection — the inter-variant size gap is irrelevant here.
#[allow(clippy::large_enum_variant)]
pub enum IdentityKeypair {
    Ed25519(Keypair),
    Ed448(Ed448Keypair),
}

impl IdentityKeypair {
    /// The [`KeyType`] this identity signs under.
    pub const fn key_type(&self) -> KeyType {
        match self {
            Self::Ed25519(_) => KeyType::Ed25519,
            Self::Ed448(_) => KeyType::Ed448,
        }
    }

    /// Sign a message, returning the scheme's detached signature
    /// (64 bytes Ed25519 / 114 bytes Ed448) as a `Vec<u8>`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(kp) => kp.sign(message).to_vec(),
            Self::Ed448(kp) => kp.sign(message).to_vec(),
        }
    }

    /// Canonical PeerID for this identity.
    pub fn peer_id(&self) -> PeerId {
        match self {
            Self::Ed25519(kp) => kp.peer_id(),
            Self::Ed448(kp) => kp.peer_id(),
        }
    }

    /// Raw public-key bytes (32 Ed25519 / 57 Ed448).
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(kp) => kp.public_key_bytes().to_vec(),
            Self::Ed448(kp) => kp.public_key_bytes().to_vec(),
        }
    }

    /// Public key as a base64 string (mirrors [`Keypair::public_key_base64`]).
    pub fn public_key_base64(&self) -> String {
        BASE64.encode(self.public_key_bytes())
    }

    /// Construct the canonical `system/peer` entity for this identity —
    /// **at the ECFv1-SHA-256 floor, on every connection** (V7 §4.5a item 1a).
    ///
    /// There is no per-connection variant and no format parameter: the
    /// `peer_entity_with_format(active_format)` this replaced is precisely the
    /// second derivation function item 4 names as the defect.
    pub fn peer_entity(&self) -> Result<Entity, CryptoError> {
        peer_entity_from_components_with_key_type(&self.public_key_bytes(), self.key_type())
    }

    /// `content_hash(system/peer)` — the canonical cryptographic identity.
    pub fn peer_identity_hash(&self) -> entity_hash::Hash {
        match self {
            Self::Ed25519(kp) => kp.peer_identity_hash(),
            Self::Ed448(kp) => kp.peer_identity_hash(),
        }
    }

    /// Borrow the inner Ed25519 keypair, if this identity is Ed25519.
    /// Ed25519-only surfaces (identity-bundle export, raw secret bytes,
    /// PEM-less round-trips in the SDK) reach the concrete type through
    /// this escape hatch; an Ed448 identity returns `None`.
    pub fn as_ed25519(&self) -> Option<&Keypair> {
        match self {
            Self::Ed25519(kp) => Some(kp),
            Self::Ed448(_) => None,
        }
    }

    /// Clone the underlying secret material into a new owned identity.
    /// Mirrors [`Keypair::clone_inner`] — same audit-boundary discipline.
    pub fn clone_identity(&self) -> Self {
        match self {
            Self::Ed25519(kp) => Self::Ed25519(kp.clone_inner()),
            Self::Ed448(kp) => Self::Ed448(
                Ed448Keypair::from_seed(&kp.secret_key_bytes())
                    .expect("round-trip of own Ed448 seed is valid"),
            ),
        }
    }

    /// PEM-encode the private key with the algorithm-tagged header
    /// (`ENTITY PRIVATE KEY` for Ed25519, `ENTITY ED448 PRIVATE KEY` for
    /// Ed448) per the V7.67 Phase 2 cohort convention.
    pub fn to_pem(&self) -> String {
        match self {
            Self::Ed25519(kp) => kp.to_pem(),
            Self::Ed448(kp) => kp.to_pem(),
        }
    }

    /// Decode an identity from a PEM string, dispatching on the header tag.
    /// The untagged `ENTITY PRIVATE KEY` header is Ed25519 (back-compat with
    /// existing identity files); `ENTITY ED448 PRIVATE KEY` is Ed448.
    pub fn from_pem(pem: &str) -> Result<Self, CryptoError> {
        if pem.contains("ENTITY ED448 PRIVATE KEY") {
            Ok(Self::Ed448(Ed448Keypair::from_pem(pem)?))
        } else {
            Ok(Self::Ed25519(Keypair::from_pem(pem)?))
        }
    }

    /// Save the identity to a PEM file plus a `.pub` sidecar.
    ///
    /// Both arms write the private key `0600` — the Ed25519 arm through
    /// [`Keypair::save_to_file`], this one through the same
    /// [`write_private_key_file`]. They are the two sites B-1 names.
    pub fn save_to_file(&self, path: &Path) -> Result<(), CryptoError> {
        match self {
            Self::Ed25519(kp) => kp.save_to_file(path),
            Self::Ed448(_) => {
                write_private_key_file(path, &self.to_pem())?;
                let pub_path = path.with_extension("pub");
                let pub_line = format!(
                    "entity-{} {} {}\n",
                    self.key_type().label(),
                    self.public_key_base64(),
                    self.peer_id()
                );
                std::fs::write(pub_path, pub_line).map_err(|e| CryptoError::IoError(e.to_string()))
            }
        }
    }

    /// Load an identity from a PEM file, dispatching on the header tag.
    pub fn load_from_file(path: &Path) -> Result<Self, CryptoError> {
        let contents =
            std::fs::read_to_string(path).map_err(|e| CryptoError::IoError(e.to_string()))?;
        Self::from_pem(&contents)
    }
}

impl From<Keypair> for IdentityKeypair {
    fn from(kp: Keypair) -> Self {
        Self::Ed25519(kp)
    }
}

impl From<Ed448Keypair> for IdentityKeypair {
    fn from(kp: Ed448Keypair) -> Self {
        Self::Ed448(kp)
    }
}

impl std::fmt::Debug for IdentityKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeypair")
            .field("key_type", &self.key_type().label())
            .field("public_key", &hex_short(&self.public_key_bytes()))
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid signature")]
    InvalidSignature,

    #[error("invalid public key")]
    InvalidPublicKey,

    #[error("invalid peer ID: {0}")]
    InvalidPeerId(String),

    /// V7 §4.7 `400 unsupported_key_type`. The presented `key_type`
    /// (binary varint prefix or label) is not allocated in this impl's
    /// supported set. For `0xFE` (experimental-test, v7.66 §4), impls
    /// participating in agility-validation accept; non-participating
    /// impls return this error.
    #[error("unsupported key_type: {0:#04x}")]
    UnsupportedKeyType(u8),

    #[error("identity entity error: {0}")]
    IdentityError(String),

    #[error("I/O error: {0}")]
    IoError(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a SHA-256-form Ed25519 PeerID from raw bytes. v7.66 §3
    /// removed the live-mint helper; the wire-acceptance decode path
    /// (§5 carve-out) is still tested via fixture-layer pre-built bytes
    /// per v7.66 §3.4. Used only by the decode-parity tests in this
    /// module.
    fn build_legacy_sha256_peer_id(public_key: &[u8; 32]) -> PeerId {
        let digest = Sha256::digest(public_key).to_vec();
        let mut raw = Vec::with_capacity(2 + digest.len());
        push_varint_u8(&mut raw, KEY_TYPE_ED25519);
        push_varint_u8(&mut raw, HASH_TYPE_SHA256);
        raw.extend_from_slice(&digest);
        PeerId(bs58::encode(&raw).into_string())
    }

    const TEST_SEED: [u8; 32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];

    #[test]
    fn test_from_seed_deterministic() {
        let k1 = Keypair::from_seed(TEST_SEED);
        let k2 = Keypair::from_seed(TEST_SEED);
        assert_eq!(k1.public_key_bytes(), k2.public_key_bytes());
    }

    #[test]
    fn test_from_seed_different_seeds() {
        let k1 = Keypair::from_seed(TEST_SEED);
        let k2 = Keypair::from_seed([0u8; 32]);
        assert_ne!(k1.public_key_bytes(), k2.public_key_bytes());
    }

    #[test]
    fn test_generate_unique() {
        let k1 = Keypair::generate();
        let k2 = Keypair::generate();
        assert_ne!(k1.public_key_bytes(), k2.public_key_bytes());
    }

    #[test]
    fn test_sign_verify() {
        let kp = Keypair::from_seed(TEST_SEED);
        let message = b"hello world";
        let sig = kp.sign(message);
        assert_eq!(sig.len(), 64);
        assert!(Keypair::verify(&kp.public_key_bytes(), message, &sig).is_ok());
    }

    #[test]
    fn test_verify_wrong_message() {
        let kp = Keypair::from_seed(TEST_SEED);
        let sig = kp.sign(b"hello");
        assert!(Keypair::verify(&kp.public_key_bytes(), b"wrong", &sig).is_err());
    }

    #[test]
    fn test_verify_wrong_key() {
        let kp1 = Keypair::from_seed(TEST_SEED);
        let kp2 = Keypair::from_seed([0u8; 32]);
        let sig = kp1.sign(b"hello");
        assert!(Keypair::verify(&kp2.public_key_bytes(), b"hello", &sig).is_err());
    }

    #[test]
    fn test_verify_invalid_signature_length() {
        let kp = Keypair::from_seed(TEST_SEED);
        assert!(Keypair::verify(&kp.public_key_bytes(), b"hello", &[0u8; 10]).is_err());
    }

    #[test]
    fn test_peer_id_from_public_key() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pid = PeerId::from_public_key(&kp.public_key_bytes());
        assert!(!pid.as_str().is_empty());
        assert!(pid.validate().is_ok());
    }

    #[test]
    fn test_peer_id_from_keypair() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pid1 = kp.peer_id();
        let pid2 = PeerId::from_keypair(&kp);
        assert_eq!(pid1, pid2);
    }

    #[test]
    fn test_peer_id_deterministic() {
        let k1 = Keypair::from_seed(TEST_SEED);
        let k2 = Keypair::from_seed(TEST_SEED);
        assert_eq!(k1.peer_id(), k2.peer_id());
    }

    #[test]
    fn test_peer_id_different_keys() {
        let k1 = Keypair::from_seed(TEST_SEED);
        let k2 = Keypair::from_seed([0u8; 32]);
        assert_ne!(k1.peer_id(), k2.peer_id());
    }

    #[test]
    fn test_peer_id_validate_valid() {
        let kp = Keypair::from_seed(TEST_SEED);
        assert!(kp.peer_id().validate().is_ok());
    }

    #[test]
    fn test_peer_id_validate_invalid() {
        let pid = PeerId::from("not-valid-base58!!!");
        assert!(pid.validate().is_err());
    }

    #[test]
    fn test_peer_id_verify_public_key() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pid = kp.peer_id();
        assert!(pid.verify_public_key(&kp.public_key_bytes()));

        let other = Keypair::from_seed([0u8; 32]);
        assert!(!pid.verify_public_key(&other.public_key_bytes()));
    }

    #[test]
    fn test_peer_id_display() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pid = kp.peer_id();
        let s = pid.to_string();
        assert_eq!(s, pid.as_str());
    }

    #[test]
    fn test_peer_entity() {
        let kp = Keypair::from_seed(TEST_SEED);
        let entity = kp.peer_entity().unwrap();
        assert_eq!(entity.entity_type, TYPE_PEER);
        assert!(!entity.content_hash.is_zero());
        assert!(entity.validate().is_ok());
    }

    #[test]
    fn test_peer_entity_deterministic() {
        let k1 = Keypair::from_seed(TEST_SEED);
        let k2 = Keypair::from_seed(TEST_SEED);
        let e1 = k1.peer_entity().unwrap();
        let e2 = k2.peer_entity().unwrap();
        assert_eq!(e1.content_hash, e2.content_hash);
    }

    #[test]
    fn test_peer_entity_contains_fields() {
        // V7 §3.5 v7.65: data = {key_type, public_key}. peer_id is NOT a
        // hashable field — invariance under wire-form peer_id choice.
        let kp = Keypair::from_seed(TEST_SEED);
        let entity = kp.peer_entity().unwrap();
        let value: entity_ecf::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let map = value.as_map().unwrap();

        let mut found_key_type = false;
        let mut found_public_key = false;

        for (k, v) in map {
            match k.as_text().unwrap() {
                "key_type" => {
                    assert_eq!(v.as_text().unwrap(), "ed25519");
                    found_key_type = true;
                }
                "public_key" => {
                    assert_eq!(v.as_bytes().unwrap(), &kp.public_key_bytes());
                    found_public_key = true;
                }
                other => panic!("unexpected v7.65 field: {}", other),
            }
        }
        assert!(found_key_type && found_public_key);
    }

    #[test]
    fn test_sign_hash_bytes() {
        // Verify we can sign hash bytes (the typical protocol usage)
        let kp = Keypair::from_seed(TEST_SEED);
        let entity = kp.peer_entity().unwrap();
        let hash_bytes = entity.content_hash.to_bytes();
        let sig = kp.sign(&hash_bytes);
        assert!(Keypair::verify(&kp.public_key_bytes(), &hash_bytes, &sig).is_ok());
    }

    #[test]
    fn test_public_key_base64() {
        let kp = Keypair::from_seed(TEST_SEED);
        let b64 = kp.public_key_base64();
        assert!(!b64.is_empty());
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&b64)
            .unwrap();
        assert_eq!(decoded.len(), 32);
        assert_eq!(decoded.as_slice(), &kp.public_key_bytes());
    }

    #[test]
    fn test_save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("testkey");
        let kp = Keypair::from_seed(TEST_SEED);
        kp.save_to_file(&path).unwrap();

        // Verify files exist
        assert!(path.exists());
        assert!(path.with_extension("pub").exists());

        // Load and verify same key
        let loaded = Keypair::load_from_file(&path).unwrap();
        assert_eq!(loaded.public_key_bytes(), kp.public_key_bytes());
        assert_eq!(loaded.peer_id(), kp.peer_id());
    }

    #[test]
    fn test_save_pem_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("testkey");
        let kp = Keypair::from_seed(TEST_SEED);
        kp.save_to_file(&path).unwrap();

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.starts_with("-----BEGIN ENTITY PRIVATE KEY-----"));
        assert!(contents.contains("-----END ENTITY PRIVATE KEY-----"));
    }

    #[test]
    fn test_save_pub_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("testkey");
        let kp = Keypair::from_seed(TEST_SEED);
        kp.save_to_file(&path).unwrap();

        let pub_contents = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        assert!(pub_contents.starts_with("entity-ed25519 "));
        assert!(pub_contents.contains(kp.peer_id().as_str()));
    }

    #[test]
    fn test_load_nonexistent() {
        let result = Keypair::load_from_file(Path::new("/tmp/nonexistent_key_12345"));
        assert!(result.is_err());
    }

    #[test]
    fn test_exists_at() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("testkey");
        assert!(!Keypair::exists_at(&path));
        let kp = Keypair::from_seed(TEST_SEED);
        kp.save_to_file(&path).unwrap();
        assert!(Keypair::exists_at(&path));
    }

    // ---------------- B-1: a persisted private key is owner-only ----------------
    // arch `COHORT-OPEN-ITEMS` §0b. Both `save_to_file` arms wrote the PEM with a
    // bare `std::fs::write`, which is `O_CREAT` at 0o666 reduced by the umask —
    // 0644 under the default 0022.
    //
    // **The obvious assertion is not the discriminator, and that is the point of
    // the second row.** `assert mode == 0o600` on a freshly-minted key is a claim
    // about the *umask*, not about this code: run the suite under `umask 0077` and
    // the unfixed `fs::write` produces 0600 and passes. The row that cannot be
    // defeated by the environment is the **re-mint over an existing 0644 file** —
    // it is false under `fs::write` at every umask, because `write` preserves the
    // mode of a file it did not create. Mutation-verified in both directions.

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    #[cfg(unix)]
    fn saved_private_key_is_not_readable_by_group_or_other() {
        let dir = tempfile::tempdir().unwrap();

        let ed25519_path = dir.path().join("ed25519key");
        Keypair::from_seed(TEST_SEED)
            .save_to_file(&ed25519_path)
            .unwrap();
        assert_eq!(mode_of(&ed25519_path), 0o600, "Ed25519 arm");

        // The Ed448 arm is the *second* site B-1 names — it has no sibling
        // implementation to compare against, so fixing only Ed25519 would have
        // left it exposed with nothing to catch it.
        let ed448_path = dir.path().join("ed448key");
        let seed = [0x42u8; ED448_SECRET_KEY_LEN];
        let ed448 = IdentityKeypair::Ed448(Ed448Keypair::from_seed(&seed).unwrap());
        ed448.save_to_file(&ed448_path).unwrap();
        assert_eq!(mode_of(&ed448_path), 0o600, "Ed448 arm");
    }

    #[test]
    #[cfg(unix)]
    fn re_minting_over_a_world_readable_key_clamps_it() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("testkey");

        // A key minted by a peer built before this fix — or re-keyed in place.
        std::fs::write(&path, "stale").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(mode_of(&path), 0o644, "precondition");

        Keypair::from_seed(TEST_SEED).save_to_file(&path).unwrap();

        // `OpenOptions::mode` alone would NOT have fixed this: it applies only
        // when the file is created. The explicit `set_permissions` on the open
        // handle is what closes it, and it runs before the write.
        assert_eq!(mode_of(&path), 0o600);
        assert!(std::fs::read_to_string(&path).unwrap().contains("BEGIN"));
    }

    #[test]
    #[cfg(unix)]
    fn the_public_sidecar_is_not_clamped() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("testkey");
        let pub_path = path.with_extension("pub");

        // Pre-created at 0644 so this row is umask-independent too: `fs::write`
        // preserves an existing mode, so the assertion is purely about which
        // writer the sidecar goes through. The `.pub` file is public by
        // construction and routing it through the private writer would be a
        // (harmless but wrong) over-correction that hides the real rule.
        std::fs::write(&pub_path, "placeholder").unwrap();
        std::fs::set_permissions(&pub_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        Keypair::from_seed(TEST_SEED).save_to_file(&path).unwrap();

        assert_eq!(mode_of(&pub_path), 0o644);
        assert_eq!(mode_of(&path), 0o600);
    }

    // ---------------- v7.64 PIM-* conformance vectors ----------------
    // Per V7 §2.8 (`PROPOSAL-V7-PEER-ID-IDENTITY-MULTIHASH.md`). The vector
    // class is `peer-id-form`; vectors are authored by Go per the existing
    // convention but we implement the same shape locally so the Rust suite
    // proves the decoder is length-agnostic + dual-form-aware.

    /// PIM-1: identity-form encode/decode round-trip — extracted public_key
    /// matches input.
    #[test]
    fn pim_1_identity_form_round_trip() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pk = kp.public_key_bytes();
        let pid = PeerId::from_public_key(&pk);

        let dec = pid.decode().expect("identity-form decode");
        assert_eq!(dec.key_type, KEY_TYPE_ED25519);
        assert_eq!(dec.hash_type, HASH_TYPE_IDENTITY);
        assert_eq!(dec.digest.as_slice(), pk.as_slice());

        let (recovered_pk, recovered_kt) = pid
            .derive_public_key()
            .expect("identity-form is self-resolving");
        assert_eq!(recovered_kt, KEY_TYPE_ED25519);
        assert_eq!(recovered_pk.as_slice(), pk.as_slice());

        assert!(pid.validate().is_ok());
        assert!(pid.verify_public_key(&pk));
    }

    /// PIM-2, **inverted by `0.8.3.21`**: the SHA-256 form of an Ed25519 key
    /// still DECODES — `decode_peer_id` is defined not to check the form
    /// (§7.4) — and it no longer VALIDATES, because §1.5 admits one
    /// `hash_type` per `key_type`.
    ///
    /// ⛔ **The last two assertions were `is_ok()` / `true` and were green.**
    /// They are the *"strictness is not a conformance surface"* shape arch
    /// withdrew: a check asserting acceptance of a non-canonical form now
    /// asserts a non-conformance. Keeping the decode half is deliberate —
    /// the split between *decodes* and *is a peer-id* is exactly what §7.4's
    /// `decode_peer_id` and §5.2's `is_canonical_peer_id` divide between them,
    /// and a reader who collapses them breaks `validate_absolute_path`'s
    /// *"decodes AND is not canonical"* clause.
    #[test]
    fn pim_2_sha256_form_decodes_but_is_no_longer_a_peer_id() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pk = kp.public_key_bytes();
        let pid = build_legacy_sha256_peer_id(&pk);

        // Still decodes, into exactly the components it always did.
        let dec = pid.decode().expect("sha256-form still decodes (§7.4)");
        assert_eq!(dec.key_type, KEY_TYPE_ED25519);
        assert_eq!(dec.hash_type, HASH_TYPE_SHA256);
        assert_eq!(dec.digest.as_slice(), Sha256::digest(pk).as_slice());

        assert!(
            pid.derive_public_key().is_none(),
            "fingerprint form is not self-resolving — which is WHY `.21` \
             removed it: a form no comparison can resolve forced a key lookup \
             into every comparison"
        );

        // ⛔ The reversal.
        assert!(
            pid.validate().is_err(),
            "the SHA-256 form of an Ed25519 key is NOT a peer-id (§1.5, \
             0.8.3.21) — this assertion was `is_ok()` before `.21`"
        );
        assert_eq!(
            dec.classify_form(),
            PeerIdForm::UnsupportedHashType(HASH_TYPE_SHA256),
            "and it is a KEY-TYPE fact, so the handshake answers it `400 \
             unsupported_key_type` at §4.7 step 7 — not `invalid_request`"
        );
    }

    /// PIM-3, **inverted by `0.8.3.21`**: only the form §1.5 declares for the
    /// `key_type` binds a public key. The second spelling still *decodes* —
    /// `decode_peer_id` is deliberately form-blind (§7.4) — and that is the
    /// whole of what survives.
    ///
    /// ⛔ **This test asserted the opposite until `X-6`'s sweep, and it was
    /// load-bearing.** It was written for the v7.65 *"wire-acceptance
    /// carve-out"*, which required decoders to accept the SHA-256 spelling of
    /// an Ed25519 key and canonicalize it; `0.8.3.21` deleted that carve-out
    /// and left `verify_public_key_bytes` accepting either `hash_type` — with
    /// this test standing over it, green, asserting the deleted rule. §4.6
    /// step 3 binds a remote identity on that function's answer, so the
    /// fossil was not cosmetic: it pinned an admission.
    ///
    /// ⚠ **Two neighbouring tests already asserted the post-`.21` rule**
    /// (`pim_2_sha256_form_decodes_but_is_no_longer_a_peer_id`,
    /// `the_legacy_sha256_form_is_refused_not_accepted`), so the file
    /// contradicted itself and the suite was green anyway: the three tests
    /// never touched the same function. **A rule removed from the spec has to
    /// be removed from the tests that assert it, or the tests keep it.**
    #[test]
    fn pim_3_one_form_per_key_type_is_the_only_one_that_binds() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pk = kp.public_key_bytes();
        let pid_identity = PeerId::from_public_key(&pk);
        let pid_sha256 = build_legacy_sha256_peer_id(&pk);

        // Same keypair, two distinct PeerID strings.
        assert_ne!(pid_identity, pid_sha256);

        // The declared form for Ed25519 is identity-multihash, and it binds.
        assert!(pid_identity.verify_public_key(&pk));

        // The SHA-256 spelling is not a peer-id (§1.5 "One form per
        // `key_type`"), so it binds nothing — even though its digest IS
        // SHA-256(pk) and the pre-`.21` comparison therefore matched.
        assert!(
            !pid_sha256.verify_public_key(&pk),
            "the SHA-256 spelling of an Ed25519 key is not a peer-id since 0.8.3.21, so it \
             MUST NOT bind an identity at §4.6 step 3 — this assertion was inverted while \
             the carve-out it was written for no longer existed"
        );

        // It still decodes: §7.4's `decode_peer_id` checks Base58, the varints
        // and a non-empty digest, and explicitly not the form.
        assert!(pid_sha256.decode().is_ok());

        // And the wrong key fails under both spellings.
        let other = Keypair::from_seed([0u8; 32]).public_key_bytes();
        assert!(!pid_identity.verify_public_key(&other));
        assert!(!pid_sha256.verify_public_key(&other));
    }

    /// PIM-4: cross-impl PeerID stability — same `(key_type, hash_type)`
    /// produces byte-identical PeerID for the same input. Asserted via
    /// determinism here; the cross-impl byte-level vector is authored by Go.
    #[test]
    fn pim_4_peer_id_stability() {
        let pk = Keypair::from_seed(TEST_SEED).public_key_bytes();
        let a = PeerId::from_public_key(&pk);
        let b = PeerId::from_public_key(&pk);
        assert_eq!(a, b);

        let c = build_legacy_sha256_peer_id(&pk);
        let d = build_legacy_sha256_peer_id(&pk);
        assert_eq!(c, d);
    }

    /// PIM-5: length-agnostic decoder. Construct an identity-form PeerID
    /// with a synthetic unallocated experimental `key_type = 0xF0` (in
    /// the v7.66 §4.3 `0xF0–0xFE` experimental range but not the `0xFE`
    /// real allocation) and a 256-byte digest. The decoder MUST return
    /// the full 256-byte payload; `derive_public_key` MUST return `None`
    /// and `validate` MUST reject because `0xF0` is not in the
    /// supported-`KeyType` set.
    #[test]
    fn pim_5_length_agnostic_decoder() {
        let big_digest: Vec<u8> = (0u16..256).map(|i| (i & 0xff) as u8).collect();
        assert_eq!(big_digest.len(), 256);

        let mut raw = Vec::with_capacity(4 + big_digest.len());
        push_varint_u8(&mut raw, 0xF0); // unallocated experimental
        push_varint_u8(&mut raw, HASH_TYPE_IDENTITY);
        raw.extend_from_slice(&big_digest);
        let pid = PeerId(bs58::encode(&raw).into_string());

        let dec = pid.decode().expect("length-agnostic decode");
        assert_eq!(dec.key_type, 0xF0);
        assert_eq!(dec.hash_type, HASH_TYPE_IDENTITY);
        assert_eq!(dec.digest.len(), 256);
        assert_eq!(dec.digest, big_digest);

        // Helper returns None for unknown key_type (no length validation
        // table entry).
        assert!(pid.derive_public_key().is_none());

        // validate() rejects 0xF0 — unallocated experimental, not in
        // supported KeyType set (Ed25519 0x01, ExperimentalTest 0xFE).
        assert!(pid.validate().is_err());
    }

    /// ⛔ **The backward-compatibility carve-out is GONE (`0.8.3.21`), and
    /// this test is its headstone.**
    ///
    /// It read *"pre-v7.64 generators produce SHA-256-form PeerIDs; new code
    /// MUST still decode them"* and asserted `validate().is_ok()`. §1.5's only
    /// stated justification for admitting the form was *"backward
    /// compatibility with older implementations"* — and arch's finding is that
    /// **there are no older implementations**; the proposal that kept it called
    /// it *"hygienic compatibility, not load-bearing."* Every `peers` defect
    /// ruled at `0.8.2.29` and `0.8.3.20` traced back to it.
    #[test]
    fn the_legacy_sha256_form_is_refused_not_accepted() {
        let pk = Keypair::from_seed(TEST_SEED).public_key_bytes();
        let pid = build_legacy_sha256_peer_id(&pk);
        assert!(
            pid.validate().is_err(),
            "no implementation predates this protocol, so there is nothing to \
             be compatible with — this was `is_ok()` before `.21`"
        );
        assert!(
            pid.derive_public_key().is_none(),
            "and it was never self-resolving, which was the whole cost"
        );
        // The canonical form of the SAME key is the one and only peer-id for
        // this identity — the control that makes the refusal above about the
        // FORM and not about the key.
        assert!(PeerId::from_public_key(&pk).validate().is_ok());
    }

    /// `from_public_key_with_hash_type` rejects unsupported `hash_type`
    /// codes (the second varint, not key_type — function is
    /// Ed25519-only by signature).
    #[test]
    fn explicit_hash_type_rejects_unsupported() {
        let pk = Keypair::from_seed(TEST_SEED).public_key_bytes();
        assert!(PeerId::from_public_key_with_hash_type(&pk, 0x02).is_err());
        assert!(PeerId::from_public_key_with_hash_type(&pk, 0xFE).is_err());
        assert!(PeerId::from_public_key_with_hash_type(&pk, 0xFF).is_err());
    }

    /// Default `Keypair::peer_id()` is identity-form post-v7.64.
    #[test]
    fn keypair_default_is_identity_form() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pid = kp.peer_id();
        let dec = pid.decode().unwrap();
        assert_eq!(dec.hash_type, HASH_TYPE_IDENTITY);
        // Digest IS the public_key — self-resolving.
        assert_eq!(dec.digest.as_slice(), kp.public_key_bytes().as_slice());
    }

    /// `peer_identity_hash` matches `Keypair::peer_identity_hash` matches
    /// `peer_entity().content_hash`. Three aliases over the canonical V7
    /// §1.4 v7.65 computation — pure function of `(public_key, key_type)`.
    #[test]
    fn peer_identity_hash_helpers_agree() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pk = kp.public_key_bytes();

        let from_kp = kp.peer_identity_hash();
        let from_components = peer_identity_hash(&pk).expect("canonical-form");
        let from_entity = kp.peer_entity().unwrap().content_hash;

        assert_eq!(from_kp, from_components);
        assert_eq!(from_kp, from_entity);
    }

    // ---------------------------------------------------------------------
    // Ed448 (v7.67 §3 Phase 1) smoke tests
    // ---------------------------------------------------------------------

    /// v7.67 §3 / Phase 1: Ed448 sign/verify round-trip with the 57-byte
    /// seed. Conformance vector `KEY-TYPE-ED448-1` is the cross-impl
    /// byte-equality version (corpus-pinned seed) and lives in the
    /// wire-conformance harness; this test just confirms the local crate
    /// surface works.
    #[test]
    fn ed448_sign_verify_round_trip() {
        let seed = [0x42u8; ED448_SECRET_KEY_LEN];
        let kp = Ed448Keypair::from_seed(&seed).expect("seed accepted");
        let pk = kp.public_key_bytes();
        assert_eq!(pk.len(), ED448_PUBLIC_KEY_LEN);
        let msg = b"hello entity-core v7.67";
        let sig = kp.sign(msg);
        assert_eq!(sig.len(), ED448_SIGNATURE_LEN);
        Ed448Keypair::verify(&pk, msg, &sig).expect("verify");
        Ed448Keypair::verify(&pk, b"wrong-message", &sig).expect_err("wrong message must reject");
    }

    /// v7.67 §3.2: canonical Ed448 PeerID form is SHA-256-form
    /// `(0x02, 0x01)` — 57-byte raw pubkey exceeds the v7.65 §4
    /// substrate floor.
    #[test]
    fn ed448_peer_id_canonical_form() {
        let seed = [0x42u8; ED448_SECRET_KEY_LEN];
        let kp = Ed448Keypair::from_seed(&seed).unwrap();
        let pid = kp.peer_id();
        let dec = pid.decode().unwrap();
        assert_eq!(dec.key_type, KEY_TYPE_ED448);
        assert_eq!(dec.hash_type, HASH_TYPE_SHA256);
        assert_eq!(dec.digest.len(), 32); // SHA-256 of the 57-byte pubkey
        pid.validate().expect("Ed448 PeerID validates");
    }

    /// v7.67 §3.3: `system/peer.data.key_type` for Ed448 is the canonical
    /// entity-data string `"ed448"`. `content_hash(system/peer)` is a
    /// pure function of `(public_key, key_type)` per v7.65 §3.
    #[test]
    fn ed448_peer_entity_data_shape() {
        let seed = [0x42u8; ED448_SECRET_KEY_LEN];
        let kp = Ed448Keypair::from_seed(&seed).unwrap();
        let entity = kp.peer_entity().unwrap();
        assert_eq!(entity.entity_type, TYPE_PEER);
        let value: entity_ecf::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let map = value.as_map().unwrap();
        let mut found_key_type = false;
        let mut found_public_key = false;
        for (k, v) in map {
            match k.as_text().unwrap() {
                "key_type" => {
                    assert_eq!(v.as_text().unwrap(), "ed448");
                    found_key_type = true;
                }
                "public_key" => {
                    assert_eq!(v.as_bytes().unwrap().len(), ED448_PUBLIC_KEY_LEN);
                    found_public_key = true;
                }
                other => panic!("unexpected field: {}", other),
            }
        }
        assert!(found_key_type && found_public_key);
    }

    /// v7.67 §5 reservation: integer value `255` on the `key_type` axis
    /// is reserved and MUST NOT decode to any allocated algorithm.
    #[test]
    fn key_type_0xff_reserved_v7_67_5() {
        assert!(matches!(
            KeyType::from_byte(0xFF),
            Err(CryptoError::UnsupportedKeyType(0xFF))
        ));
    }

    /// v7.67 §3 KeyType seed table label round-trip for Ed448.
    #[test]
    fn ed448_key_type_label_roundtrip() {
        assert_eq!(KeyType::Ed448.label(), "ed448");
        assert_eq!(KeyType::Ed448.byte(), KEY_TYPE_ED448);
        assert!(matches!(KeyType::from_label("ed448"), Ok(KeyType::Ed448)));
        assert!(matches!(
            KeyType::from_byte(KEY_TYPE_ED448),
            Ok(KeyType::Ed448)
        ));
        assert!(KeyType::Ed448.supports_signing());
        assert_eq!(KeyType::Ed448.canonical_hash_type(), HASH_TYPE_SHA256);
        assert_eq!(KeyType::Ed448.public_key_len(), ED448_PUBLIC_KEY_LEN);
    }

    /// V7 §3.5 v7.65 (Amendment 1+2): cryptographic identity is invariant
    /// under wire-form `peer_id` choice. The same keypair produces ONE
    /// content_hash regardless of which Base58 form was minted at the
    /// wire layer; `peer_id` exits the hashable basis. This test asserts
    /// the post-v7.65 invariance directly via the public surface.
    #[test]
    fn peer_identity_hash_invariant_under_wire_form() {
        let kp = Keypair::from_seed(TEST_SEED);
        let pk = kp.public_key_bytes();

        let h_via_keypair = kp.peer_identity_hash();
        let h_via_components = peer_identity_hash(&pk).unwrap();
        let h_via_entity = kp.peer_entity().unwrap().content_hash;

        assert_eq!(h_via_keypair, h_via_components);
        assert_eq!(h_via_keypair, h_via_entity);
    }
}

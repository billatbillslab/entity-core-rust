//! The `ecs` channel binding — **`specs/channels/ENTITY-CHANNEL-ECS.md`,
//! registered at `ENTITY-CORE-PROTOCOL` §4.0a** (`0.8.3.27`; citation
//! re-pointed at `0.8.3.29` §1.12).
//!
//! ⚠ **This cited §4.0 at `0.8.3.26`, and that citation no longer resolves to
//! what it claimed.** `0.8.3.27` split the channel in two: §4.0 is the
//! **contract** every binding provides, and §4.0a is the **registry** plus one
//! document per binding. `ecs` is a row in that registry and a document of its
//! own; it is also *"the floor: every peer implements it"*, which is the part
//! of the old citation that survives.
//!
//! ⚠ **And "there is no plaintext mode" is now a statement about THIS BINDING,
//! not about the protocol.** §4.0a registers `plain`, which provides C-0 and
//! C-5 only. What holds protocol-wide is narrower and still strong: `plain` is
//! *"never chosen except by name"*, an address names its binding and absent
//! means `ecs`, no bytes are exchanged to choose one — so a downgrade would
//! need a forged address — and *"a binding that is not secure is never a
//! fallback"*. Within `ecs` the original sentence is unchanged.
//!
//! **Every `ecs` connection begins with a key exchange, and nothing crosses it
//! in the clear `[MUST]`.** No plaintext mode and no classical-only suite:
//! *"one that existed would be every downgrade's target."* One suite, which
//! every peer MUST offer and support:
//!
//! ```text
//! Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256
//!   -> e, e1
//!   <- e, ee, ekem1
//! ```
//!
//! # What this crate is, and what it refuses to become
//!
//! ⛔ **It holds no `entity-*` dependency and MUST NOT gain one.** §4.0 sits
//! *below* the frame stream: a `DATA` body is *"bytes of the §1.6 frame
//! stream"* and this crate never looks inside one. Bytes in, bytes out. That is
//! what makes the known-answer vectors at the bottom of this file a pure
//! function of seven seed values, and what keeps `core/peer → core/session`
//! one-directional in the crate DAG.
//!
//! I/O is the caller's. Every function here is synchronous and allocation-bounded,
//! so the same code serves `tokio` over TCP, a browser `WebSocket` and a WebRTC
//! data channel without a `cfg`.
//!
//! # The two error populations, which are not the same fact
//!
//! ⛔ **A protocol failure ENDS THE SESSION; a caller mistake does not.** §4.0:
//! a message that fails to decrypt or is malformed *"ends the session with no
//! byte sent — nothing the receiver could send would be authenticated as an
//! answer."* But a caller asking to seal an unknown type is a bug in the caller,
//! and tearing down a live session over it would hand any local misuse a denial
//! of service. The two are split by [`SessionError::is_terminal`], the session
//! tracks it in [`Session::is_dead`], and **the gate asserts the partition for
//! every negative row** — not the error name, the liveness. Keystone's codes
//! make the same cut (`EC_SESSION_FAILED` against `EC_INVALID_ARGUMENT`), which
//! is how the two seats' vectors are comparable at all.
//!
//! # Where the numbers come from
//!
//! Derived from the Noise Protocol Framework revision 34 (§5 CipherState /
//! SymmetricState, §12.3's ChaChaPoly nonce) plus §4.0, **which is the authority
//! for the KEM tokens** — the Noise hybrid document is unofficial and names no
//! KEM. §4.0 pins `e1` to `EncryptAndHash(ek)` (no key yet, so a `MixHash`) and
//! `ekem1` to `EncryptAndHash(ct)` **then** `MixKey(ss)`; that ordering is not
//! recoverable from the pattern and both halves of it are load-bearing.
//!
//! ⭐ **Every byte this crate produces is checked against a three-implementation
//! known-answer set** — see the `keystone_known_answer_vectors` module below.
//! `entity-core-keystone`'s C (libsodium) and Rust (RustCrypto) codecs and
//! `entity-core-go`'s independent build agree on all 60 fields; a same-side
//! round-trip would pass with the wrong shape, and this does not.

#![forbid(unsafe_code)]

/// The `plain` binding (§4.0a) — `specs/channels/ENTITY-CHANNEL-PLAIN.md`.
///
/// ⚠ **A second binding in the `ecs` crate, and the reason is the leaf rule.**
/// `plain`'s whole definition is pure bytes — two openings and a SHA-256 — so it
/// keeps this crate's contract exactly (no `entity-*` dep, no I/O) and shares
/// [`Session`]'s transport-message layer rather than copying it. ⛔ **`tls13`'s
/// handshake does NOT live here**: a TLS stack *is* I/O, so `core/peer` owns it
/// and reaches back for [`Session::len_framed`] — the framing the two
/// unprotected-at-this-layer bindings share.
pub mod plain;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

// ───────────────────────────────── the suite ─────────────────────────────────

/// The one suite every peer MUST offer and support (§4.0).
///
/// ⚠ **44 ASCII bytes, and the length matters twice:** it is the `0x2C` a
/// conformant one-suite offer carries, and it is longer than `HASHLEN`, so Noise
/// initializes `h` as `SHA256(name)` rather than by zero-padding the name.
pub const SUITE: &str = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256";

/// The session-layer label that opens the prologue (§4.0).
pub const PROLOGUE_LABEL: &[u8] = b"entity-core-session/1";

/// `"ECS" 0x01` — this protocol and this session-layer version.
///
/// ⚠ **The version byte is never negotiated** (§4.0). Agility is by suite name
/// only, and no peer redials with an older version.
pub const OFFER_PREFIX: [u8; 4] = *b"ECS\x01";

/// `M1` is exactly 32 + 1,184 bytes. A peer aborts on any other length (§4.0).
pub const M1_LEN: usize = DH_LEN + EK_LEN;
/// `M2` is exactly 32 + 1,088 + 16 + 16 bytes. A peer aborts on any other length.
pub const M2_LEN: usize = DH_LEN + CT_LEN + TAG_LEN + TAG_LEN;

/// The session binding `h` — the final handshake hash, and **the only
/// channel-binding value** (§4.0). It is what a §4.6 session proof signs.
pub const BINDING_LEN: usize = 32;

/// A transport ciphertext carries at least a type byte and a tag.
pub const MIN_CIPHERTEXT: usize = 1 + TAG_LEN;
/// `len16` is two bytes, so a ciphertext cannot exceed `u16::MAX` (§4.0).
pub const MAX_CIPHERTEXT: usize = u16::MAX as usize;
/// The largest `DATA` body one transport message can carry.
pub const MAX_BODY: usize = MAX_CIPHERTEXT - MIN_CIPHERTEXT;

/// The responder continues under `offer[0]`.
pub const RESPONDER_CONTINUE: u8 = 0x00;
/// The responder supports no offered suite; it answers this and closes.
pub const RESPONDER_NO_SUITE: u8 = 0xFF;
/// A retry selector is `0x01`–`0x0F`: continue under `offer[k]` with fresh ephemerals.
pub const RETRY_RANGE: std::ops::RangeInclusive<u8> = 0x01..=0x0F;

const DH_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// ML-KEM-768 encapsulation key (FIPS 203). Verified against the real library.
const EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext (FIPS 203). Verified against the real library.
const CT_LEN: usize = 1088;
/// `384·k` — the `ByteEncode₁₂`'d `t̂` half of `ek`, with `k = 3`.
const EK_T_LEN: usize = 1152;
/// The ML-KEM modulus `q`.
const Q: u16 = 3329;

/// A transport message's plaintext type byte (§4.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// `0x01` — body is bytes of the §1.6 frame stream. An empty body is well-formed.
    Data,
    /// `0x02` — body empty. Closes **this direction only**.
    Close,
}

impl MessageType {
    /// The wire byte.
    pub fn as_u8(self) -> u8 {
        match self {
            MessageType::Data => 0x01,
            MessageType::Close => 0x02,
        }
    }

    /// ⛔ **An unknown type is not a type.** §4.0 defines exactly two, and
    /// anything else ends the session — including `0x03`, which was revision 4's
    /// `REKEY` and is now a malformed message, not a legacy one.
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(MessageType::Data),
            0x02 => Some(MessageType::Close),
            _ => None,
        }
    }
}

// ───────────────────────────────── errors ─────────────────────────────────

/// A session-layer failure.
///
/// ⛔ **Read [`is_terminal`](SessionError::is_terminal), not the variant name.**
/// The question every caller actually has is *may I still send on this session*,
/// and that is the partition §4.0 draws.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SessionError {
    /// ⛔ **The session is over and no byte may be sent** (§4.0). A failed
    /// decryption, a malformed message, an unknown type, a `CLOSE` with a body,
    /// anything after a `CLOSE` in that direction, a handshake message of the
    /// wrong length, an all-zero X25519 output, an `ek` FIPS 203 §7.2 rejects.
    ///
    /// *"Nothing the receiver could send would be authenticated as an answer"* —
    /// so a peer does not answer, it stops.
    #[error("the session failed and is terminal: {0}")]
    Failed(&'static str),

    /// The **caller** asked for something §4.0 does not allow. The session is
    /// untouched and still usable; this is a bug to fix above, not a close.
    #[error("the caller's request is not allowed: {0}")]
    Caller(&'static str),

    /// The handshake is not at a point where this operation is defined.
    #[error("the handshake is not at that step: {0}")]
    OutOfSequence(&'static str),

    /// A malformed flight-1 offer (§4.0). **Closed with no byte** — wrong
    /// prefix, `n` outside 1–16, a name of length 0 or over 64, a byte outside
    /// `0x21`–`0x7E`, a duplicate name, or a truncated offer.
    #[error("the offer is malformed: {0}")]
    MalformedOffer(&'static str),
}

impl SessionError {
    /// Whether this failure ends the session.
    ///
    /// ⚠ **This predicate is the enforcement point for the two populations**, and
    /// the vector gate asserts it against `Session::is_dead` for every negative
    /// row rather than trusting the variant that was returned.
    pub fn is_terminal(&self) -> bool {
        match self {
            SessionError::Failed(_) | SessionError::MalformedOffer(_) => true,
            SessionError::Caller(_) | SessionError::OutOfSequence(_) => false,
        }
    }
}

type Result<T> = std::result::Result<T, SessionError>;

// ───────────────────────────────── the offer ─────────────────────────────────

/// Flight 1's suite offer: `"ECS" 0x01 ‖ n ‖ n × (len ‖ name)` (§4.0).
pub mod offer {
    use super::{Result, SessionError, OFFER_PREFIX, SUITE};

    /// A parsed offer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Offer {
        /// The suite names, in the initiator's order. The responder selects the
        /// **first offered suite it supports** (§4.0).
        pub names: Vec<Vec<u8>>,
        /// How many bytes the offer occupied. `M1`'s `len16` begins here.
        pub consumed: usize,
    }

    /// A suite name is 1–64 bytes of `0x21`–`0x7E`.
    ///
    /// ⚠ **`0x20` is excluded deliberately** — no space, so no reader trims one
    /// and no two peers disagree about a name because one of them did.
    fn name_ok(name: &[u8]) -> bool {
        (1..=64).contains(&name.len()) && name.iter().all(|&b| (0x21..=0x7E).contains(&b))
    }

    /// Encode an offer. 1–16 distinct, well-formed names.
    pub fn encode(names: &[&[u8]]) -> Result<Vec<u8>> {
        if !(1..=16).contains(&names.len()) {
            return Err(SessionError::MalformedOffer("n must be 1-16"));
        }
        for (i, n) in names.iter().enumerate() {
            if !name_ok(n) {
                return Err(SessionError::MalformedOffer(
                    "a suite name is 1-64 bytes of 0x21-0x7E",
                ));
            }
            if names[..i].contains(n) {
                return Err(SessionError::MalformedOffer("a duplicate suite name"));
            }
        }
        let mut out = Vec::with_capacity(5 + names.iter().map(|n| 1 + n.len()).sum::<usize>());
        out.extend_from_slice(&OFFER_PREFIX);
        out.push(names.len() as u8);
        for n in names {
            out.push(n.len() as u8);
            out.extend_from_slice(n);
        }
        Ok(out)
    }

    /// The offer this peer sends: the one mandatory suite, and nothing else.
    ///
    /// ⚠ **A peer never narrows or reorders its offer** because of a refusal, a
    /// retry or a failure (§4.0), so this is a constant and not a policy.
    pub fn ours() -> Vec<u8> {
        encode(&[SUITE.as_bytes()]).expect("the mandatory suite is a well-formed one-name offer")
    }

    /// Parse an offer from the head of `input`. Bytes after it (`len16(M1) ‖ M1`)
    /// are not examined.
    ///
    /// ⛔ **Every rejection here is *closed with no byte*** (§4.0): flight 1 is
    /// pre-everything, and there is no key under which an answer could be
    /// authenticated.
    pub fn parse(input: &[u8]) -> Result<Offer> {
        if input.len() < 5 {
            return Err(SessionError::MalformedOffer("truncated before n"));
        }
        if input[..4] != OFFER_PREFIX {
            // Not this protocol — refused at its first byte (§4.0).
            return Err(SessionError::MalformedOffer("not an \"ECS\" 0x01 stream"));
        }
        let n = input[4] as usize;
        if !(1..=16).contains(&n) {
            return Err(SessionError::MalformedOffer("n must be 1-16"));
        }
        let mut names: Vec<Vec<u8>> = Vec::with_capacity(n);
        let mut pos = 5;
        for _ in 0..n {
            let len = *input.get(pos).ok_or(SessionError::MalformedOffer(
                "truncated before a name length",
            ))? as usize;
            pos += 1;
            let name = input
                .get(pos..pos + len)
                .ok_or(SessionError::MalformedOffer("truncated inside a name"))?;
            if !name_ok(name) {
                return Err(SessionError::MalformedOffer(
                    "a suite name is 1-64 bytes of 0x21-0x7E",
                ));
            }
            if names.iter().any(|p| p.as_slice() == name) {
                return Err(SessionError::MalformedOffer("a duplicate suite name"));
            }
            names.push(name.to_vec());
            pos += len;
        }
        Ok(Offer {
            names,
            consumed: pos,
        })
    }

    /// The index of the first offered suite this peer supports, or `None`.
    ///
    /// `Some(0)` is the `0x00` continue; `Some(k)` for `k` in `0x01`–`0x0F` is a
    /// retry; `None` is `0xFF` then close.
    pub fn select(o: &Offer) -> Option<usize> {
        o.names
            .iter()
            .position(|n| n.as_slice() == SUITE.as_bytes())
    }
}

/// The handshake prologue: `"entity-core-session/1" ‖ offer`, and after a retry
/// `‖ k` (§4.0).
///
/// ⭐ **The prologue enters `h`, so an altered offer or a forged retry that a
/// tamperer forwards makes an AEAD tag in `M2` fail at the initiator.** It
/// authenticates no *end* — `NN` does not, and §4.6's proofs over `h` are what
/// do — but it does bind the negotiation that chose this suite.
///
/// ⚠ **`offer` is the bytes AS SENT.** Re-encoding a parsed offer to build the
/// prologue would be a second encoder on a value the peer must agree with
/// byte-for-byte; carry the received bytes instead.
pub fn prologue(offer_bytes: &[u8], retry: Option<u8>) -> Vec<u8> {
    let mut p = Vec::with_capacity(PROLOGUE_LABEL.len() + offer_bytes.len() + 1);
    p.extend_from_slice(PROLOGUE_LABEL);
    p.extend_from_slice(offer_bytes);
    if let Some(k) = retry {
        p.push(k);
    }
    p
}

// ─────────────────────────── Noise primitives (§5) ───────────────────────────

type HmacSha256 = Hmac<Sha256>;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    Zeroizing::new(m.finalize().into_bytes().into())
}

/// Noise §4.3 `HKDF(chaining_key, input_key_material, 2)`.
///
/// ⚠ **Not RFC 5869 `HKDF`-with-salt.** The chaining key is the HMAC *key* for
/// the extract step and there is no separate salt or info; reaching for the
/// `hkdf` crate here would produce different bytes.
fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let temp_key = hmac(ck, &[ikm]);
    let o1 = hmac(&*temp_key, &[&[0x01]]);
    let o2 = hmac(&*temp_key, &[&*o1, &[0x02]]);
    (o1, o2)
}

/// Noise §12.3's ChaChaPoly nonce: 32 bits of zeros ‖ little-endian 64-bit `n`.
fn aead_nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&n.to_le_bytes());
    out
}

fn aead_encrypt(k: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
    c.encrypt(
        chacha20poly1305::Nonce::from_slice(&aead_nonce(n)),
        Payload { msg: pt, aad: ad },
    )
    .expect("ChaCha20-Poly1305 sealing does not fail for in-range lengths")
}

fn aead_decrypt(k: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let c = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
    c.decrypt(
        chacha20poly1305::Nonce::from_slice(&aead_nonce(n)),
        Payload { msg: ct, aad: ad },
    )
    .ok()
    .map(Zeroizing::new)
}

/// Noise §5.1 `CipherState`. `k == None` is Noise's `empty`.
struct CipherState {
    k: Option<Zeroizing<[u8; 32]>>,
    n: u64,
}

impl CipherState {
    fn empty() -> Self {
        CipherState { k: None, n: 0 }
    }

    fn with_key(k: Zeroizing<[u8; 32]>) -> Self {
        CipherState { k: Some(k), n: 0 }
    }

    /// `EncryptWithAd`. Fails only on nonce exhaustion — `n == 2⁶⁴ − 1` is
    /// reserved (Noise §5.1), which is why §4.0 says a peer closes a session
    /// before a nonce reaches it.
    fn encrypt_with_ad(&mut self, ad: &[u8], pt: &[u8]) -> Option<Vec<u8>> {
        match &self.k {
            None => Some(pt.to_vec()),
            Some(k) => {
                if self.n == u64::MAX {
                    return None;
                }
                let ct = aead_encrypt(k, self.n, ad, pt);
                self.n += 1;
                Some(ct)
            }
        }
    }

    /// `DecryptWithAd`. ⚠ **On authentication failure `n` is NOT incremented**
    /// (Noise §5.1) — the message never happened.
    fn decrypt_with_ad(&mut self, ad: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match &self.k {
            None => Some(Zeroizing::new(ct.to_vec())),
            Some(k) => {
                if self.n == u64::MAX {
                    return None;
                }
                let pt = aead_decrypt(k, self.n, ad, ct)?;
                self.n += 1;
                Some(pt)
            }
        }
    }
}

/// Noise §5.2 `SymmetricState`.
struct SymmetricState {
    cs: CipherState,
    ck: Zeroizing<[u8; 32]>,
    h: [u8; 32],
}

impl SymmetricState {
    fn initialize(protocol_name: &[u8]) -> Self {
        // Noise §5.2: a name longer than HASHLEN is hashed; a shorter one is
        // zero-padded. SUITE is 44 bytes, so this takes the hash arm — but the
        // branch is written as the spec states it, not as the constant allows.
        let h = if protocol_name.len() <= 32 {
            let mut h = [0u8; 32];
            h[..protocol_name.len()].copy_from_slice(protocol_name);
            h
        } else {
            sha256(&[protocol_name])
        };
        SymmetricState {
            cs: CipherState::empty(),
            ck: Zeroizing::new(h),
            h,
        }
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, temp_k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cs = CipherState::with_key(temp_k);
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = sha256(&[&self.h, data]);
    }

    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Option<Vec<u8>> {
        let h = self.h;
        let ct = self.cs.encrypt_with_ad(&h, pt)?;
        self.mix_hash(&ct);
        Some(ct)
    }

    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let h = self.h;
        let pt = self.cs.decrypt_with_ad(&h, ct)?;
        self.mix_hash(ct);
        Some(pt)
    }

    /// Noise `Split()`. `k1` is initiator → responder.
    fn split(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        hkdf2(&self.ck, &[])
    }
}

/// FIPS 203 §7.2's encapsulation-key check, which §4.0 makes a `[MUST]` before
/// any encapsulation: `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]`,
/// i.e. every 12-bit coefficient is below `q`.
///
/// ⚠ **Written out here even though `ml-kem` 0.3.2's `EncapsulationKey::new`
/// also performs it.** The check is ours to owe, and a crate re-pin that dropped
/// it would otherwise remove a `[MUST]` with no diff in this file.
///
/// ⭐ **Public because `tls13` owes the same check on the same bytes.** The
/// X25519MLKEM768 responder encapsulates against a client-supplied
/// encapsulation key exactly as `ecs`'s responder does, so the two share this
/// function rather than each carrying a copy — the second copy is where the
/// `[MUST]` goes missing from one binding and nobody notices, because the other
/// binding's rows stay green.
pub fn ek_modulus_ok(ek: &[u8]) -> bool {
    if ek.len() != EK_LEN {
        return false;
    }
    ek[..EK_T_LEN].chunks_exact(3).all(|b| {
        let c0 = (b[0] as u16) | (((b[1] & 0x0F) as u16) << 8);
        let c1 = ((b[1] >> 4) as u16) | ((b[2] as u16) << 4);
        c0 < Q && c1 < Q
    })
}

// ─────────────────────────────── the handshake ───────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Initiator: `M1` not yet written.
    WriteM1,
    /// Initiator: `M1` written, awaiting `M2`.
    ReadM2,
    /// Responder: awaiting `M1`.
    ReadM1,
    /// Responder: `M1` read and every check passed; `M2` is due.
    WriteM2,
    /// Both: `Split()` has run. [`Handshake::into_session`] is the only move left.
    Done,
    /// Terminal.
    Dead,
}

/// Noise `Split()`'s pair. `.0` is **initiator → responder** in both roles —
/// which end *sends* under which is [`Handshake::into_session`]'s business.
type SplitKeys = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// One `NNhfs` handshake. Consumed by [`into_session`](Handshake::into_session).
///
/// ⛔ **Ephemerals are single-use** (§4.0): every handshake generates fresh
/// X25519 and ML-KEM key pairs, never cached or reused. That is enforced by
/// construction — the constructors are the only way in, they draw from the OS
/// CSPRNG, and nothing here exposes or accepts a key.
pub struct Handshake {
    initiator: bool,
    phase: Phase,
    ss: SymmetricState,
    /// This side's X25519 ephemeral.
    e: StaticSecret,
    /// Initiator: the ML-KEM decapsulation key (zeroized on drop by `ml-kem`).
    dk: Option<ml_kem::DecapsulationKey768>,
    /// Responder: `Encaps` randomness `m`, spent as soon as it is used.
    coins: Zeroizing<[u8; 32]>,
    /// Responder: `ee` and the `ekem1` outputs, computed reading `M1`, spent writing `M2`.
    dh_ee: Zeroizing<[u8; 32]>,
    kem_ct: Option<Vec<u8>>,
    kem_ss: Zeroizing<[u8; 32]>,
    /// `Split()`'s outputs, held between `Done` and `into_session`.
    split: Option<SplitKeys>,
    binding: [u8; BINDING_LEN],
    /// The running `h` after `M1`. A vector records it; nothing else reads it.
    h_after_m1: [u8; 32],
}

impl Handshake {
    fn build(
        initiator: bool,
        prologue: &[u8],
        x25519_priv: [u8; 32],
        mlkem_seed: Option<[u8; 64]>,
        coins: Option<[u8; 32]>,
    ) -> Self {
        let mut ss = SymmetricState::initialize(SUITE.as_bytes());
        // MixHash(prologue). `NN` has no pre-messages, so nothing follows it.
        ss.mix_hash(prologue);
        let dk = mlkem_seed.map(|s| {
            let seed: ml_kem::Seed = Array::from(s);
            ml_kem::DecapsulationKey768::from_seed(seed)
        });
        Handshake {
            initiator,
            phase: if initiator {
                Phase::WriteM1
            } else {
                Phase::ReadM1
            },
            ss,
            e: StaticSecret::from(x25519_priv),
            dk,
            coins: Zeroizing::new(coins.unwrap_or([0u8; 32])),
            dh_ee: Zeroizing::new([0u8; 32]),
            kem_ct: None,
            kem_ss: Zeroizing::new([0u8; 32]),
            split: None,
            binding: [0u8; BINDING_LEN],
            h_after_m1: [0u8; 32],
        }
    }

    /// A fresh initiator handshake under `prologue`.
    ///
    /// Draws an X25519 ephemeral and an ML-KEM-768 seed `d ‖ z` from the OS
    /// CSPRNG. ⚠ **`OsRng`, never a thread-local or seeded default** — a
    /// predictable ephemeral is the whole session.
    pub fn initiator(prologue: &[u8]) -> Result<Self> {
        let mut x = Zeroizing::new([0u8; 32]);
        let mut seed = Zeroizing::new([0u8; 64]);
        OsRng
            .try_fill_bytes(&mut *x)
            .and_then(|()| OsRng.try_fill_bytes(&mut *seed))
            .map_err(|_| SessionError::Failed("the OS CSPRNG refused"))?;
        Ok(Self::build(true, prologue, *x, Some(*seed), None))
    }

    /// A fresh responder handshake under `prologue`.
    pub fn responder(prologue: &[u8]) -> Result<Self> {
        let mut x = Zeroizing::new([0u8; 32]);
        let mut m = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut *x)
            .and_then(|()| OsRng.try_fill_bytes(&mut *m))
            .map_err(|_| SessionError::Failed("the OS CSPRNG refused"))?;
        Ok(Self::build(false, prologue, *x, None, Some(*m)))
    }

    /// Whether this handshake is spent and must be dropped.
    pub fn is_dead(&self) -> bool {
        self.phase == Phase::Dead
    }

    /// Whether `Split()` has run and [`into_session`](Handshake::into_session)
    /// is due.
    pub fn is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// The length of the handshake message due from this side, or an error if
    /// none is.
    pub fn next_message_len(&self) -> Result<usize> {
        match self.phase {
            Phase::WriteM1 => Ok(M1_LEN),
            Phase::WriteM2 => Ok(M2_LEN),
            Phase::Dead => Err(SessionError::Failed("the handshake is dead")),
            _ => Err(SessionError::OutOfSequence(
                "no message is due from this side",
            )),
        }
    }

    /// Write `M1` (initiator) or `M2` (responder).
    pub fn write_message(&mut self) -> Result<Vec<u8>> {
        let need = self.next_message_len()?;
        let mut msg = Vec::with_capacity(need);
        match self.phase {
            Phase::WriteM1 => {
                // -> e
                let epub = PublicKey::from(&self.e);
                msg.extend_from_slice(epub.as_bytes());
                self.ss.mix_hash(epub.as_bytes());
                // -> e1 : EncryptAndHash(ek). No key yet, so this is MixHash(ek)
                // and `ek` crosses in the clear — §4.0 says so explicitly.
                let ek = self
                    .dk
                    .as_ref()
                    .ok_or(SessionError::Failed("an initiator with no ML-KEM key"))?
                    .encapsulation_key()
                    .to_bytes();
                let c = self
                    .ss
                    .encrypt_and_hash(ek.as_slice())
                    .ok_or(SessionError::Failed("e1 could not be authored"))?;
                msg.extend_from_slice(&c);
                // Every message ends with an empty payload through EncryptAndHash.
                let c = self
                    .ss
                    .encrypt_and_hash(&[])
                    .ok_or(SessionError::Failed("M1's payload could not be authored"))?;
                msg.extend_from_slice(&c);
                self.h_after_m1 = self.ss.h;
                self.phase = Phase::ReadM2;
            }
            Phase::WriteM2 => {
                // <- e
                let epub = PublicKey::from(&self.e);
                msg.extend_from_slice(epub.as_bytes());
                self.ss.mix_hash(epub.as_bytes());
                // <- ee (computed and zero-checked when M1 was read)
                let dh = self.dh_ee.clone();
                self.ss.mix_key(&*dh);
                // ⛔ <- ekem1 : EncryptAndHash(ct) and THEN MixKey(ss). §4.0 is
                // the authority for this ordering and it is not recoverable
                // from the pattern: swapped, `ct` would be sealed under a key
                // derived from the secret it transports, and no other
                // implementation would read it.
                let ct = self
                    .kem_ct
                    .take()
                    .ok_or(SessionError::Failed("no ML-KEM ciphertext was prepared"))?;
                let c = self
                    .ss
                    .encrypt_and_hash(&ct)
                    .ok_or(SessionError::Failed("ekem1 could not be authored"))?;
                msg.extend_from_slice(&c);
                let kss = self.kem_ss.clone();
                self.ss.mix_key(&*kss);
                let c = self
                    .ss
                    .encrypt_and_hash(&[])
                    .ok_or(SessionError::Failed("M2's payload could not be authored"))?;
                msg.extend_from_slice(&c);
                self.finish();
            }
            _ => unreachable!("next_message_len gated the phase"),
        }
        if msg.len() != need {
            self.die();
            return Err(SessionError::Failed(
                "a handshake message of the wrong length",
            ));
        }
        Ok(msg)
    }

    /// Read `M1` (responder) or `M2` (initiator).
    ///
    /// ⛔ **Any failure is terminal and answered with no byte.** §4.0: the
    /// initiator *"processes all of `M2` and aborts on any failure"*, and a
    /// responder closes with no byte on a malformed `M1`.
    pub fn read_message(&mut self, input: &[u8]) -> Result<()> {
        match self.phase {
            Phase::ReadM1 => self.read_m1(input),
            Phase::ReadM2 => self.read_m2(input),
            Phase::Dead => Err(SessionError::Failed("the handshake is dead")),
            _ => Err(SessionError::OutOfSequence(
                "no message is due at this side",
            )),
        }
    }

    fn read_m1(&mut self, m: &[u8]) -> Result<()> {
        let r = self.read_m1_inner(m);
        if r.is_err() {
            self.die();
        }
        r
    }

    fn read_m1_inner(&mut self, m: &[u8]) -> Result<()> {
        if m.len() != M1_LEN {
            return Err(SessionError::Failed("M1 is not 1,216 bytes"));
        }
        // -> e
        let mut re = [0u8; DH_LEN];
        re.copy_from_slice(&m[..DH_LEN]);
        self.ss.mix_hash(&re);
        // -> e1 : DecryptAndHash(ek) — no key, so `ek` is the plaintext.
        let ek_bytes = self
            .ss
            .decrypt_and_hash(&m[DH_LEN..DH_LEN + EK_LEN])
            .ok_or(SessionError::Failed("e1 did not open"))?;
        let payload = self
            .ss
            .decrypt_and_hash(&m[DH_LEN + EK_LEN..])
            .ok_or(SessionError::Failed("M1's payload did not open"))?;
        if !payload.is_empty() {
            return Err(SessionError::Failed("M1's payload is not empty"));
        }
        // FIPS 203 §7.2, before any encapsulation (§4.0).
        if !ek_modulus_ok(&ek_bytes) {
            return Err(SessionError::Failed(
                "ek fails FIPS 203 §7.2's modulus check",
            ));
        }
        let ek_arr = Array::try_from(&ek_bytes[..])
            .map_err(|_| SessionError::Failed("ek is not 1,184 bytes"))?;
        let ek = ml_kem::EncapsulationKey768::new(&ek_arr)
            .map_err(|_| SessionError::Failed("ek is not a valid encapsulation key"))?;
        // `ee`, zero-checked now: §4.0 aborts on an all-zero X25519 output.
        let shared = self.e.diffie_hellman(&PublicKey::from(re));
        if !shared.was_contributory() {
            return Err(SessionError::Failed("an all-zero X25519 output"));
        }
        self.dh_ee = Zeroizing::new(*shared.as_bytes());
        // `ekem1`'s halves, for M2.
        let m_arr: ml_kem::B32 = Array::from(*self.coins);
        let (ct, kss) = ek.encapsulate_deterministic(&m_arr);
        self.kem_ct = Some(ct.as_slice().to_vec());
        self.kem_ss = Zeroizing::new(kss.into());
        self.coins.zeroize();
        self.phase = Phase::WriteM2;
        Ok(())
    }

    fn read_m2(&mut self, m: &[u8]) -> Result<()> {
        let r = self.read_m2_inner(m);
        if r.is_err() {
            self.die();
        }
        r
    }

    fn read_m2_inner(&mut self, m: &[u8]) -> Result<()> {
        if m.len() != M2_LEN {
            return Err(SessionError::Failed("M2 is not 1,152 bytes"));
        }
        // <- e
        let mut re = [0u8; DH_LEN];
        re.copy_from_slice(&m[..DH_LEN]);
        self.ss.mix_hash(&re);
        // <- ee
        let shared = self.e.diffie_hellman(&PublicKey::from(re));
        if !shared.was_contributory() {
            return Err(SessionError::Failed("an all-zero X25519 output"));
        }
        self.ss.mix_key(shared.as_bytes());
        drop(shared);
        // <- ekem1 : DecryptAndHash(ct), Decaps, THEN MixKey(ss).
        let off = DH_LEN + CT_LEN + TAG_LEN;
        let ct = self
            .ss
            .decrypt_and_hash(&m[DH_LEN..off])
            .ok_or(SessionError::Failed("ekem1 did not open"))?;
        let ct_arr: ml_kem::Ciphertext<ml_kem::MlKem768> = Array::try_from(&ct[..])
            .map_err(|_| SessionError::Failed("the ML-KEM ciphertext is not 1,088 bytes"))?;
        let kss = Zeroizing::new(<[u8; 32]>::from(
            self.dk
                .as_ref()
                .ok_or(SessionError::Failed("an initiator with no ML-KEM key"))?
                .decapsulate(&ct_arr),
        ));
        self.ss.mix_key(&*kss);
        // The payload must authenticate and be empty.
        let payload = self
            .ss
            .decrypt_and_hash(&m[off..])
            .ok_or(SessionError::Failed("M2's payload did not open"))?;
        if !payload.is_empty() {
            return Err(SessionError::Failed("M2's payload is not empty"));
        }
        self.finish();
        Ok(())
    }

    /// `Split()`, and then the handshake's own secrets are spent.
    fn finish(&mut self) {
        self.split = Some(self.ss.split());
        self.binding = self.ss.h;
        self.ss.ck.zeroize();
        self.ss.cs = CipherState::empty();
        self.dk = None;
        self.coins.zeroize();
        self.dh_ee.zeroize();
        self.kem_ss.zeroize();
        self.kem_ct = None;
        self.phase = Phase::Done;
    }

    fn die(&mut self) {
        self.phase = Phase::Dead;
        self.dk = None;
        self.coins.zeroize();
        self.dh_ee.zeroize();
        self.kem_ss.zeroize();
        self.kem_ct = None;
        self.split = None;
        self.ss.ck.zeroize();
        self.ss.cs = CipherState::empty();
    }

    /// The running handshake hash. After `Split()` it is the session's
    /// **binding** — see [`Session::binding`].
    pub fn running_hash(&self) -> Result<[u8; 32]> {
        match self.phase {
            Phase::Dead => Err(SessionError::Failed("the handshake is dead")),
            Phase::Done => Ok(self.binding),
            _ => Ok(self.ss.h),
        }
    }

    /// Take the established session. Available once [`is_done`](Handshake::is_done).
    pub fn into_session(mut self) -> Result<Session> {
        if self.phase != Phase::Done {
            return Err(match self.phase {
                Phase::Dead => SessionError::Failed("the handshake is dead"),
                _ => SessionError::OutOfSequence("the handshake has not completed"),
            });
        }
        let (k1, k2) = self
            .split
            .take()
            .ok_or(SessionError::Failed("Split() produced nothing"))?;
        // k1 is initiator -> responder.
        let (send, recv) = if self.initiator {
            (Direction::new(k1), Direction::new(k2))
        } else {
            (Direction::new(k2), Direction::new(k1))
        };
        Ok(Session {
            send,
            recv,
            binding: self.binding,
            dead: false,
            protection: Protection::Ecs,
        })
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.binding.zeroize();
        self.ss.h.zeroize();
        self.h_after_m1.zeroize();
        if let Some(ct) = self.kem_ct.as_mut() {
            ct.zeroize();
        }
    }
}

// ──────────────────────────── the established session ────────────────────────

/// One direction's cipher state: a nonce that counts messages carried, and
/// whether a `CLOSE` has ended it.
struct Direction {
    cs: CipherState,
    closed: bool,
}

impl Direction {
    fn new(k: Zeroizing<[u8; 32]>) -> Self {
        Direction {
            cs: CipherState::with_key(k),
            closed: false,
        }
    }

    /// A direction with no key — `plain` and `tls13`, whose transport messages
    /// this layer does not protect.
    ///
    /// ⚠ **`n` is still counted.** It is no longer a nonce, but it is the
    /// message count [`Session::counters`] reports, and §4.0's close accounting
    /// reads the same field on every binding.
    fn unkeyed() -> Self {
        Direction {
            cs: CipherState::empty(),
            closed: false,
        }
    }

    fn key(&self) -> &[u8; 32] {
        self.cs
            .k
            .as_ref()
            .expect("a transport direction always holds a key")
    }

    fn commit(&mut self, ty: MessageType) {
        self.cs.n += 1;
        if ty == MessageType::Close {
            self.closed = true;
        }
    }
}

/// An established `ecs` session: two cipher states and the binding.
///
/// ⚠ **The nonce is the count of messages in that direction from zero**, so
/// every message is encrypted exactly once and a binding that retransmits
/// retransmits stream bytes *beneath* the session (§4.0). A caller that reorders
/// `seal` calls has reordered the stream — §6.11 (a′) is why encrypt-and-write
/// is one step under one lock.
pub struct Session {
    send: Direction,
    recv: Direction,
    binding: [u8; BINDING_LEN],
    dead: bool,
    protection: Protection,
}

/// How a transport message is protected — **the one axis on which the three
/// registered bindings differ at this layer**, and it is deliberately not a
/// `bool`.
///
/// ⭐ **Every binding frames a transport message `len16 ‖ message`** (§4.0 C-5),
/// so the §1.6 stream adapter above is the same code for all three. What differs
/// is only whether `message` is a ciphertext or is `type ‖ body` in the clear —
/// which also moves the length bounds, because a ciphertext carries a 16-byte
/// tag and a type byte and a plaintext carries only the type byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protection {
    /// `ecs` — `message` is an AEAD ciphertext over `type ‖ body` (§4.1).
    Ecs,
    /// `plain` and `tls13` — `message` is `type ‖ body`, unprotected **at this
    /// layer**.
    ///
    /// ⚠ **"Unprotected at this layer" is not "unprotected":** under `tls13`
    /// the TLS record layer protects the same bytes and the binding is secure
    /// (C-1 to C-4), while under `plain` nothing does. This enum must never be
    /// read as the answer to *is this binding secure* — that question has
    /// exactly one reader set, `entity_protocol::channel::is_secure`, keyed on
    /// the binding's **name**.
    LenFramed,
}

impl Session {
    /// An established session over a binding that does **not** protect a
    /// transport message at this layer — `plain` (§4.4) or `tls13` (§4.2),
    /// whose protection is TLS's own record layer beneath this.
    ///
    /// ⛔ **The binding value is the caller's, and this function cannot check
    /// it.** `plain` computes it from the two openings and `tls13` reads it from
    /// the RFC 9266 exporter; getting it wrong does not fail here, it fails as
    /// every session proof on the connection. Each caller's own gate owns that.
    pub fn len_framed(binding: [u8; BINDING_LEN]) -> Self {
        Self {
            send: Direction::unkeyed(),
            recv: Direction::unkeyed(),
            binding,
            dead: false,
            protection: Protection::LenFramed,
        }
    }

    /// The largest `DATA` body **this** session's binding admits.
    ///
    /// ⛔ **Read it from the session; never hard-code [`MAX_BODY`].** The two
    /// values differ by the 16-byte AEAD tag `ecs` carries and `plain`/`tls13`
    /// do not, so a writer that splits on the `ecs` constant over a `plain`
    /// session still works but wastes a message every 64 KiB — and one that
    /// splits on the larger constant over `ecs` produces a body `seal` refuses.
    pub fn max_body(&self) -> usize {
        match self.protection {
            Protection::Ecs => MAX_BODY,
            Protection::LenFramed => plain::PLAIN_MAX_BODY,
        }
    }
    /// The session's **binding** `h` — the final handshake hash, and the only
    /// channel-binding value (§4.0).
    ///
    /// ⭐ **This is what a §4.6 session proof signs**, and it is not a secret:
    /// `h` is computable from wire bytes. What makes a proof unreplayable is
    /// that it is *"valid only received under its own session's keys"*.
    pub fn binding(&self) -> &[u8; BINDING_LEN] {
        &self.binding
    }

    /// Whether the session has ended. Nothing may be sent on a dead session.
    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Whether this peer has sent its `CLOSE`.
    pub fn send_closed(&self) -> bool {
        self.send.closed
    }

    /// Whether this peer has received the other end's `CLOSE`.
    ///
    /// ⚠ **A received `CLOSE` closes THAT DIRECTION ONLY** (§4.0 step 3). This
    /// peer still answers what it admitted and then sends its own — which is
    /// `CH-R4` in our `ROUTING-2026-10-14-a-…`: *"the natural implementation of
    /// 'discard everything after I closed' loses a response the caller is
    /// waiting on."*
    pub fn recv_closed(&self) -> bool {
        self.recv.closed
    }

    /// The transport is **ended** only after a peer has sent and received
    /// `CLOSE` (§4.0 step 4). Ended otherwise, it was **truncated**, and
    /// outstanding requests fail `connection_broken` (§6.12) with their outcome
    /// unknown.
    pub fn closed_both_ways(&self) -> bool {
        self.send.closed && self.recv.closed
    }

    /// The count of messages carried in each direction, `(sent, received)`.
    pub fn counters(&self) -> (u64, u64) {
        (self.send.cs.n, self.recv.cs.n)
    }

    /// Seal one transport message: returns `len16 ‖ ciphertext`, ready to write.
    ///
    /// Plaintext is `type ‖ body`, associated data is empty.
    ///
    /// ⚠ **A caller mistake here leaves the session alive** — an unknown type, a
    /// `CLOSE` with a body, a body over [`MAX_BODY`], or a seal after this
    /// direction's `CLOSE` are [`SessionError::Caller`]. Only nonce exhaustion
    /// ends the session, and that is §4.0's *"a peer closes a session before a
    /// nonce reaches it."*
    pub fn seal(&mut self, ty: MessageType, body: &[u8]) -> Result<Vec<u8>> {
        if self.dead {
            return Err(SessionError::Failed("the session is dead"));
        }
        if ty == MessageType::Close && !body.is_empty() {
            return Err(SessionError::Caller("a CLOSE carries no body"));
        }
        if self.send.closed {
            return Err(SessionError::Caller(
                "this direction has already sent its CLOSE",
            ));
        }
        if body.len() > self.max_body() {
            return Err(SessionError::Caller(
                "the body exceeds one transport message",
            ));
        }
        if self.send.cs.n == u64::MAX {
            self.dead = true;
            return Err(SessionError::Failed("the sending nonce is exhausted"));
        }
        let mut pt = Zeroizing::new(Vec::with_capacity(1 + body.len()));
        pt.push(ty.as_u8());
        pt.extend_from_slice(body);
        // ⚠ **The `len16` counts `message`, whatever `message` is.** Under
        // `ecs` that is the ciphertext; under `plain`/`tls13` it is `type ‖
        // body` itself, so the prefix is computed from the bytes about to go
        // out rather than from the body the caller passed.
        let message = match self.protection {
            Protection::Ecs => aead_encrypt(self.send.key(), self.send.cs.n, &[], &pt),
            Protection::LenFramed => pt.to_vec(),
        };
        self.send.commit(ty);
        let mut out = Vec::with_capacity(2 + message.len());
        out.extend_from_slice(&(message.len() as u16).to_be_bytes());
        out.extend_from_slice(&message);
        Ok(out)
    }

    /// Open one transport ciphertext — **without** its `len16` prefix; the
    /// caller reassembles by that (§4.0: *"WebSocket message boundaries carry no
    /// meaning"*).
    ///
    /// ⛔ **Every malformed message is terminal and answered with no byte.** A
    /// failed tag, a length outside 17–65,535, an unknown type, a `CLOSE` with a
    /// body, or anything after a `CLOSE` in this direction ends the session.
    pub fn open(&mut self, ciphertext: &[u8]) -> Result<(MessageType, Vec<u8>)> {
        if self.dead {
            return Err(SessionError::Failed("the session is dead"));
        }
        if self.recv.closed {
            return Err(self.kill("a message after this direction's CLOSE"));
        }
        // ⛔ **The lower bound moves with the binding and the upper one does
        // not.** `ecs` needs a type byte and a 16-byte tag, so 17; `plain` and
        // `tls13` need only the type byte, so 1 — and §4.4/§4.2 both say
        // *"1 ≤ len ≤ 65,535"* in as many words. An empty message is malformed
        // on every binding.
        let min = match self.protection {
            Protection::Ecs => MIN_CIPHERTEXT,
            Protection::LenFramed => 1,
        };
        if ciphertext.len() < min || ciphertext.len() > MAX_CIPHERTEXT {
            return Err(self.kill("a transport message outside this binding's length bound"));
        }
        if self.recv.cs.n == u64::MAX {
            return Err(self.kill("the receiving nonce is exhausted"));
        }
        let pt = match self.protection {
            Protection::Ecs => {
                match aead_decrypt(self.recv.key(), self.recv.cs.n, &[], ciphertext) {
                    Some(p) => p,
                    None => return Err(self.kill("a transport message that did not authenticate")),
                }
            }
            // Zeroized like the `ecs` arm's plaintext. It crossed the wire in
            // the clear under `plain`, so there is no secret to protect — but
            // the two arms producing one type is what keeps the code below
            // free of a per-binding branch, and under `tls13` these bytes were
            // confidential.
            Protection::LenFramed => Zeroizing::new(ciphertext.to_vec()),
        };
        // The length bound above was at least `min`, and `min` is at least 1 on
        // every binding, so the plaintext holds at least the type byte.
        let ty = match MessageType::from_u8(pt[0]) {
            Some(t) => t,
            None => return Err(self.kill("an unknown transport message type")),
        };
        let body = &pt[1..];
        if ty == MessageType::Close && !body.is_empty() {
            return Err(self.kill("a CLOSE with a body"));
        }
        let body = body.to_vec();
        self.recv.commit(ty);
        Ok((ty, body))
    }

    fn kill(&mut self, why: &'static str) -> SessionError {
        self.dead = true;
        self.send.cs.k = None;
        self.recv.cs.k = None;
        SessionError::Failed(why)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.binding.zeroize();
    }
}

/// ⛔ **Written out, never derived, because a derived one would print the
/// session keys.** `AGENTS.md`: a private key never reaches *"anything
/// `Serialize`/`Debug`-derived"*, and a `Split()` output is that class — it is
/// the key an attacker needs to read and forge every frame on this session.
///
/// The binding is *not* a secret (`h` is computable from wire bytes, §4.6), so
/// it prints; the nonces print because they are the stream position a reader
/// debugging a desync needs.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("binding", &format_args!("{}", hex32(&self.binding)))
            .field("sent", &self.send.cs.n)
            .field("received", &self.recv.cs.n)
            .field("send_closed", &self.send.closed)
            .field("recv_closed", &self.recv.closed)
            .field("dead", &self.dead)
            .field("keys", &"<redacted>")
            .finish()
    }
}

/// Same rule, same reason: a `Handshake` holds an X25519 ephemeral, an ML-KEM
/// decapsulation key and the chaining key.
impl std::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handshake")
            .field(
                "role",
                &if self.initiator {
                    "initiator"
                } else {
                    "responder"
                },
            )
            .field("phase", &self.phase)
            .field("keys", &"<redacted>")
            .finish()
    }
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ─────────────────────────────── the gate ───────────────────────────────

#[cfg(test)]
impl Handshake {
    /// **Test-only.** A handshake on fixed ephemerals, so a known-answer vector
    /// is a pure function of its seeds.
    ///
    /// ⛔ **It is `#[cfg(test)]` and NOT behind a cargo feature, deliberately.**
    /// `AGENTS.md`'s cfg-matrix hazard is that a `#[cfg(feature)]` symbol can
    /// remove a security guard while `make features` never compiles the tests —
    /// a feature-gated seeded constructor is on exactly that face. Under
    /// `cfg(test)` the symbol exists in no build any consumer can produce, and
    /// **the vector gate below still runs under a plain `cargo test`**, which a
    /// `required-features` test target would not.
    fn seeded(
        initiator: bool,
        prologue: &[u8],
        x25519_priv: [u8; 32],
        mlkem_seed: [u8; 64],
        coins: [u8; 32],
    ) -> Self {
        if initiator {
            Self::build(true, prologue, x25519_priv, Some(mlkem_seed), None)
        } else {
            Self::build(false, prologue, x25519_priv, None, Some(coins))
        }
    }

    fn test_h_after_m1(&self) -> [u8; 32] {
        self.h_after_m1
    }

    fn test_split(&self) -> Option<([u8; 32], [u8; 32])> {
        self.split.as_ref().map(|(a, b)| (**a, **b))
    }
}

/// ⭐ **The cross-implementation gate: `entity-core-keystone`'s session
/// known-answer vectors, byte for byte.**
///
/// `AGENTS.md`: *"Same-side round-trip tests pass with the **wrong** shape too
/// (encoder + decoder agree); only a cross-impl validator catches these."* This
/// module is that validator for §4.0, and it is the only instrument this repo
/// has for the channel — go's `validate-complete.sh` drives frames *inside* a
/// session and cannot see a byte of the handshake that carried them.
///
/// The set is `test-vectors/v1/session-vectors-keystone-r14.json`, vendored from
/// `entity-core-keystone`'s
/// `ffi-generator/c-abi/conformance/session-vectors-draft.json` (produced
/// 2026-10-12). **Three independent implementations agree on every field**:
/// keystone's C (libsodium 1.0.22) and Rust (RustCrypto `ml-kem` 0.3.2) codecs,
/// written independently of each other, and `entity-core-go`'s own
/// `nnhfs-vectors-go.json` on the handshake, `retry_k1` and transport fields.
/// The seven transport rows additionally equal a raw ChaCha20-Poly1305
/// recomputation from `k1`/`k2`.
///
/// ⚠ **We share a library with keystone's Rust codec, and that is a named
/// limit, not a hidden one.** Agreement with the C set and with go's is what
/// carries independence here ([ADR-0012]'s cohort rule); agreement with
/// keystone-rust alone would be two seats on one `ml-kem`.
///
/// The seeds are `SESSION-VECTORS-DRAFT.md`'s input table.
#[cfg(test)]
mod keystone_known_answer_vectors {
    use super::*;

    const VECTORS: &str =
        include_str!("../../../test-vectors/v1/session-vectors-keystone-r14.json");

    /// The input table of `SESSION-VECTORS-DRAFT.md`.
    const I_X25519: [u8; 32] = [0x11; 32];
    const R_X25519: [u8; 32] = [0x22; 32];
    const R_COINS: [u8; 32] = [0x44; 32];

    fn i_mlkem_seed() -> [u8; 64] {
        // d ‖ z = 32 × 0x33 ‖ 32 × 0x34, FIPS 203 ML-KEM.KeyGen_internal(d, z).
        let mut s = [0x33u8; 64];
        s[32..].fill(0x34);
        s
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(
            s.len().is_multiple_of(2),
            "a hex string has an even length: {s:?}"
        );
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("vector hex is well-formed"))
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn vectors() -> serde_json::Value {
        serde_json::from_str(VECTORS).expect("the vendored vector set parses")
    }

    fn offer_bytes() -> Vec<u8> {
        offer::ours()
    }

    /// One seeded handshake under `prologue`, run to establishment on both
    /// sides. Returns `(initiator, responder, m1, m2, h_after_m1)`.
    fn run(prologue: &[u8]) -> (Handshake, Handshake, Vec<u8>, Vec<u8>, [u8; 32]) {
        let mut init = Handshake::seeded(true, prologue, I_X25519, i_mlkem_seed(), [0u8; 32]);
        let mut resp = Handshake::seeded(false, prologue, R_X25519, [0u8; 64], R_COINS);
        let m1 = init.write_message().expect("M1 is written");
        let h_after_m1 = init.test_h_after_m1();
        resp.read_message(&m1).expect("M1 is read");
        let m2 = resp.write_message().expect("M2 is written");
        init.read_message(&m2).expect("M2 is read");
        (init, resp, m1, m2, h_after_m1)
    }

    /// ⛔ **The suite name is 44 bytes and the offer says so in one byte.** The
    /// `0x2C` in the vendored prologue is this length; a rename that kept the
    /// same bytes elsewhere would still move every `h` in the set.
    #[test]
    fn the_suite_name_is_the_44_bytes_the_offer_declares() {
        assert_eq!(
            SUITE.len(),
            44,
            "§4.0 pins the protocol name to 44 ASCII bytes"
        );
        assert!(SUITE.is_ascii());
        let o = offer_bytes();
        assert_eq!(&o[..4], &OFFER_PREFIX, "the offer opens \"ECS\" 0x01");
        assert_eq!(o[4], 1, "our offer carries exactly the one mandatory suite");
        assert_eq!(o[5], 0x2C, "the suite name's length byte");
        assert_eq!(o.len(), 5 + 1 + 44);
    }

    /// The §4.0 lengths, measured against the real library rather than asserted
    /// from the text.
    #[test]
    fn the_4_0_lengths_are_the_real_librarys_lengths() {
        assert_eq!(M1_LEN, 1216, "M1 is exactly 32 + 1,184");
        assert_eq!(M2_LEN, 1152, "M2 is exactly 32 + 1,088 + 16 + 16");
        let dk = ml_kem::DecapsulationKey768::from_seed(Array::from(i_mlkem_seed()));
        let ek = dk.encapsulation_key().to_bytes();
        assert_eq!(
            ek.len(),
            EK_LEN,
            "ML-KEM-768's encapsulation key is 1,184 bytes"
        );
        let (ct, ss) = ml_kem::EncapsulationKey768::new(
            &Array::try_from(ek.as_slice()).expect("ek is the right length"),
        )
        .expect("our own ek is valid")
        .encapsulate_deterministic(&Array::from(R_COINS));
        assert_eq!(
            ct.as_slice().len(),
            CT_LEN,
            "ML-KEM-768's ciphertext is 1,088 bytes"
        );
        assert_eq!(<[u8; 32]>::from(ss).len(), 32);
    }

    #[test]
    fn the_prologue_is_the_label_then_the_offer_as_sent() {
        let v = vectors();
        let p = prologue(&offer_bytes(), None);
        assert_eq!(
            hex(&p),
            v["prologue"].as_str().expect("prologue is a string"),
            "the prologue is \"entity-core-session/1\" ‖ offer, the offer as sent"
        );
    }

    /// ⭐ **The handshake, byte for byte against three implementations.**
    #[test]
    fn the_handshake_matches_keystones_set_on_every_field() {
        let v = vectors();
        let p = prologue(&offer_bytes(), None);
        let (init, resp, m1, m2, h_after_m1) = run(&p);

        assert_eq!(hex(&m1), v["m1"].as_str().unwrap(), "M1");
        assert_eq!(hex(&m2), v["m2"].as_str().unwrap(), "M2");
        assert_eq!(
            hex(&h_after_m1),
            v["h_after_m1"].as_str().unwrap(),
            "the running h after M1"
        );

        // ⚠ Both sides' bindings must agree, and the vector carries one. A set
        // that asserted only the initiator's would pass with a responder that
        // computed a different h — which is the value §4.6's proofs sign.
        let ih = init.running_hash().expect("the initiator is done");
        let rh = resp.running_hash().expect("the responder is done");
        assert_eq!(ih, rh, "the two ends MUST agree on h; it is the binding");
        assert_eq!(hex(&ih), v["h"].as_str().unwrap(), "the session binding h");

        let (k1, k2) = init.test_split().expect("Split() ran at the initiator");
        let (rk1, rk2) = resp.test_split().expect("Split() ran at the responder");
        assert_eq!(
            (k1, k2),
            (rk1, rk2),
            "both ends derive the same Split() pair"
        );
        assert_eq!(
            hex(&k1),
            v["k1"].as_str().unwrap(),
            "k1, initiator -> responder"
        );
        assert_eq!(
            hex(&k2),
            v["k2"].as_str().unwrap(),
            "k2, responder -> initiator"
        );
    }

    /// `retry_k1` exercises the retry derivation `P′ = P ‖ k`.
    ///
    /// ⚠ **It is not a reachable handshake at a one-suite offer** — `offer[1]`
    /// does not exist, so a real `0x01` byte MUST abort the initiator (asserted
    /// separately below). What it pins is that the prologue, and *only* the
    /// prologue, carries `k`: `M1` and both `Split()` keys are unchanged, while
    /// `h` and `M2` — whose tags are over `h` — differ.
    #[test]
    fn the_retry_derivation_puts_k_in_the_prologue_and_nowhere_else() {
        let v = vectors();
        let r = &v["retry_k1"];
        let p = prologue(&offer_bytes(), Some(0x01));
        assert_eq!(hex(&p), r["prologue"].as_str().unwrap(), "P′ = P ‖ k");

        let (init, _resp, m1, m2, h_after_m1) = run(&p);
        assert_eq!(
            hex(&m1),
            r["m1"].as_str().unwrap(),
            "M1 under the retry prologue"
        );
        assert_eq!(
            hex(&m2),
            r["m2"].as_str().unwrap(),
            "M2 under the retry prologue"
        );
        assert_eq!(hex(&h_after_m1), r["h_after_m1"].as_str().unwrap());
        assert_eq!(
            hex(&init.running_hash().unwrap()),
            r["h"].as_str().unwrap(),
            "h differs from the first handshake's: the prologue enters h"
        );
        let (k1, k2) = init.test_split().unwrap();
        assert_eq!(hex(&k1), r["k1"].as_str().unwrap());
        assert_eq!(hex(&k2), r["k2"].as_str().unwrap());

        // The two halves of the note above, as assertions.
        assert_eq!(
            m1,
            unhex(v["m1"].as_str().unwrap()),
            "M1 does not change with the prologue"
        );
        assert_eq!(
            (hex(&k1), hex(&k2)),
            (
                v["k1"].as_str().unwrap().to_string(),
                v["k2"].as_str().unwrap().to_string()
            ),
            "the Split() keys do not change with the prologue"
        );
        assert_ne!(
            r["h"].as_str().unwrap(),
            v["h"].as_str().unwrap(),
            "h DOES change: this is what binds a retry"
        );
    }

    /// ⭐ **The seven transport rows, in order and in both directions.**
    ///
    /// The order is the whole point: the nonce is the count of messages in that
    /// direction, so a set that asserted each row independently would pass with
    /// a shared counter.
    #[test]
    fn the_transport_rows_match_in_order_and_per_direction() {
        let v = vectors();
        let p = prologue(&offer_bytes(), None);
        let (init, resp, _m1, _m2, _h) = run(&p);
        let mut i = init.into_session().expect("the initiator establishes");
        let mut r = resp.into_session().expect("the responder establishes");

        for (row, want) in v["transport"].as_array().unwrap().iter().enumerate() {
            let dir = want["dir"].as_str().unwrap();
            let ty = MessageType::from_u8(want["type"].as_u64().unwrap() as u8)
                .expect("the vector's type is DATA or CLOSE");
            let body = unhex(want["body"].as_str().unwrap());
            let t = want["t"].as_str().unwrap();

            let (sender, receiver) = match dir {
                "i2r" => (&mut i, &mut r),
                "r2i" => (&mut r, &mut i),
                other => panic!("unknown direction {other:?}"),
            };
            let sealed = sender.seal(ty, &body).expect("the row seals");
            assert_eq!(hex(&sealed), t, "row {row} ({dir}) — len16 ‖ ciphertext");

            // And it opens at the other end, to the same type and body.
            let got = receiver.open(&sealed[2..]).expect("the row opens");
            assert_eq!(got, (ty, body), "row {row} ({dir}) round-trips");
        }

        // Row 5 is the responder's CLOSE and row 6 the initiator's, so after the
        // set both directions are closed and the transport ENDED rather than
        // truncated (§4.0 step 4).
        assert!(
            i.closed_both_ways(),
            "the initiator sent and received CLOSE"
        );
        assert!(
            r.closed_both_ways(),
            "the responder sent and received CLOSE"
        );
    }

    /// ⛔ **A CLOSE closes ITS DIRECTION ONLY — the `CH-R4` property.**
    ///
    /// Transport row 5 is the responder's `CLOSE` and row 6 the initiator's,
    /// which is the set's own statement of this. Asserted here as behaviour
    /// rather than as bytes: after receiving a `CLOSE` the initiator can still
    /// **send**, which is how §4.0 step 3's *"it answers what it admitted"*
    /// stays possible.
    #[test]
    fn a_received_close_leaves_this_peers_own_direction_open() {
        let p = prologue(&offer_bytes(), None);
        let (init, resp, _m1, _m2, _h) = run(&p);
        let mut i = init.into_session().unwrap();
        let mut r = resp.into_session().unwrap();

        let close = r
            .seal(MessageType::Close, &[])
            .expect("the responder closes");
        let (ty, _) = i.open(&close[2..]).expect("the CLOSE opens");
        assert_eq!(ty, MessageType::Close);

        assert!(i.recv_closed(), "the receiving direction is closed");
        assert!(!i.send_closed(), "the SENDING direction is not");
        assert!(!i.is_dead(), "a received CLOSE does not end the session");
        assert!(
            !i.closed_both_ways(),
            "the transport has not ended: this peer still owes its own CLOSE"
        );

        // The response a caller is waiting on still crosses — CH-R4 exactly.
        let answer = i
            .seal(MessageType::Data, b"an EXECUTE_RESPONSE after their CLOSE")
            .expect("a peer answers what it admitted after receiving a CLOSE");
        assert_eq!(
            r.open(&answer[2..]).expect("and it opens at the closer").0,
            MessageType::Data,
        );
    }

    /// ⭐ **Every negative row, and the assertion is on LIVENESS, not on the
    /// error's name.**
    ///
    /// Keystone's set records `-10` (`EC_SESSION_FAILED`) for the fourteen that
    /// end the session and `-1` (`EC_INVALID_ARGUMENT`) for the four
    /// caller-side ones. The partition is the property §4.0 draws, so each row
    /// here checks `is_terminal()` **and** that the session agrees.
    #[test]
    fn every_negative_row_lands_on_the_side_of_the_partition_keystone_recorded() {
        let v = vectors();
        let neg = &v["negative"];
        // The two codes the vendored set uses, read from it rather than assumed.
        const FAILED: i64 = -10;
        const CALLER: i64 = -1;
        let want = |row: &str| -> i64 {
            neg[row]
                .as_i64()
                .unwrap_or_else(|| panic!("the set carries a code for {row:?}"))
        };

        // ── the fourteen terminal rows ────────────────────────────────────
        let p = prologue(&offer_bytes(), None);

        // ek_not_reduced: the first 12-bit coefficient of ek set to q = 3329.
        {
            assert_eq!(want("ek_not_reduced"), FAILED);
            let mut init = Handshake::seeded(true, &p, I_X25519, i_mlkem_seed(), [0u8; 32]);
            let mut resp = Handshake::seeded(false, &p, R_X25519, [0u8; 64], R_COINS);
            let mut m1 = init.write_message().unwrap();
            // ek begins at offset 32. Coefficient 0 is bytes 0-1's low 12 bits.
            m1[DH_LEN] = 0x01;
            m1[DH_LEN + 1] = (m1[DH_LEN + 1] & 0xF0) | 0x0D; // 0xD01 = 3329
            let e = resp.read_message(&m1).expect_err("q is not below q");
            assert!(e.is_terminal() && resp.is_dead(), "{e:?}");
            assert!(
                !ek_modulus_ok(&m1[DH_LEN..DH_LEN + EK_LEN]),
                "and our own §7.2 check is the one that refuses it"
            );
        }

        // m1_short: M1 truncated by one byte.
        {
            assert_eq!(want("m1_short"), FAILED);
            let mut init = Handshake::seeded(true, &p, I_X25519, i_mlkem_seed(), [0u8; 32]);
            let mut resp = Handshake::seeded(false, &p, R_X25519, [0u8; 64], R_COINS);
            let m1 = init.write_message().unwrap();
            let e = resp
                .read_message(&m1[..m1.len() - 1])
                .expect_err("M1 is a fixed length");
            assert!(e.is_terminal() && resp.is_dead(), "{e:?}");
        }

        // m2_bad_tag / m2_ekem1_flip: a flipped byte at the initiator.
        for (row, flip) in [
            ("m2_bad_tag", M2_LEN - 1),
            ("m2_ekem1_flip", DH_LEN), // the first byte of the encrypted ekem1
        ] {
            assert_eq!(want(row), FAILED, "{row}");
            let mut init = Handshake::seeded(true, &p, I_X25519, i_mlkem_seed(), [0u8; 32]);
            let mut resp = Handshake::seeded(false, &p, R_X25519, [0u8; 64], R_COINS);
            let m1 = init.write_message().unwrap();
            resp.read_message(&m1).unwrap();
            let mut m2 = resp.write_message().unwrap();
            m2[flip] ^= 0x01;
            let e = init.read_message(&m2).expect_err("{row} must not open");
            assert!(e.is_terminal() && init.is_dead(), "{row}: {e:?}");
        }

        // prologue_differs: the responder used prologue ‖ 0x00.
        //
        // ⭐ This is the prologue's whole purpose, measured: a tamperer that
        // alters the offer makes an AEAD tag in M2 fail at the initiator.
        {
            assert_eq!(want("prologue_differs"), FAILED);
            let mut init = Handshake::seeded(true, &p, I_X25519, i_mlkem_seed(), [0u8; 32]);
            let mut other = p.clone();
            other.push(0x00);
            let mut resp = Handshake::seeded(false, &other, R_X25519, [0u8; 64], R_COINS);
            let m1 = init.write_message().unwrap();
            resp.read_message(&m1).unwrap();
            let m2 = resp.write_message().unwrap();
            let e = init
                .read_message(&m2)
                .expect_err("a different prologue is a different h");
            assert!(e.is_terminal() && init.is_dead(), "{e:?}");
        }

        // The transport-side terminal rows. Each is a fresh established pair;
        // the crafted plaintext is sealed under k1 at the nonce the responder
        // is at, with empty AD, and opened at the responder.
        let craft = |pt: &[u8], n: u64| -> Vec<u8> {
            let v = vectors();
            let k1 = unhex(v["k1"].as_str().unwrap());
            let mut k = [0u8; 32];
            k.copy_from_slice(&k1);
            aead_encrypt(&k, n, &[], pt)
        };
        let established = || -> Session {
            let (_i, resp, _m1, _m2, _h) = run(&prologue(&offer_bytes(), None));
            resp.into_session().unwrap()
        };

        for (row, ct) in [
            // ciphertext_short: 16 bytes — a tag and no type byte.
            ("ciphertext_short", craft(&[0x01], 0)[..16].to_vec()),
            // ciphertext_long: 65,536 bytes.
            ("ciphertext_long", vec![0u8; MAX_CIPHERTEXT + 1]),
            // transport_bad_tag: a crafted DATA "a" with its last byte flipped.
            ("transport_bad_tag", {
                let mut c = craft(&[0x01, 0x61], 0);
                let last = c.len() - 1;
                c[last] ^= 0x01;
                c
            }),
            // type_zero: plaintext 00.
            ("type_zero", craft(&[0x00], 0)),
            // unknown_type: plaintext 03 — revision 4's REKEY.
            ("unknown_type", craft(&[0x03], 0)),
            // rev4_layout: plaintext 61 01 — revision 4's DATA "a", body first.
            ("rev4_layout", craft(&[0x61, 0x01], 0)),
            // close_with_body: plaintext 02 61.
            ("close_with_body", craft(&[0x02, 0x61], 0)),
        ] {
            assert_eq!(want(row), FAILED, "{row}");
            let mut s = established();
            let e = s.open(&ct).expect_err(row);
            assert!(e.is_terminal() && s.is_dead(), "{row}: {e:?}");
        }

        // replayed: the same DATA opened a second time.
        //
        // ⚠ The nonce is what refuses it — the second open is at n = 1, so the
        // n = 0 ciphertext no longer authenticates. There is no replay cache.
        {
            assert_eq!(want("replayed"), FAILED);
            let mut s = established();
            let ct = craft(&[0x01, 0x61], 0);
            assert_eq!(
                s.open(&ct).expect("the control opens"),
                (MessageType::Data, b"a".to_vec())
            );
            let e = s.open(&ct).expect_err("a replay must not open");
            assert!(e.is_terminal() && s.is_dead(), "{e:?}");
        }

        // open_after_close: a CLOSE at nonce 0, then anything at nonce 1.
        {
            assert_eq!(want("open_after_close"), FAILED);
            let mut s = established();
            assert_eq!(
                s.open(&craft(&[0x02], 0)).expect("the CLOSE opens").0,
                MessageType::Close
            );
            let e = s
                .open(&craft(&[0x01, 0x61], 1))
                .expect_err("nothing follows a CLOSE in that direction");
            assert!(e.is_terminal() && s.is_dead(), "{e:?}");
        }

        // ── the four caller rows: the session SURVIVES every one ──────────
        //
        // ⛔ This half is the one a single error type would get wrong. A local
        // caller bug that tore down a live session would hand any misuse a
        // denial of service — so the assertion is `!is_dead()`, and then that
        // the session still works.
        {
            let mut s = established();

            // seal_unknown_type: a type other than DATA/CLOSE is unrepresentable
            // here — `MessageType` has two variants and `from_u8` is the only
            // way in. ⭐ **The type system is this row's enforcement point**, so
            // what is asserted is that the parse refuses, not that `seal` does.
            assert_eq!(want("seal_unknown_type"), CALLER);
            assert!(MessageType::from_u8(0x03).is_none());
            assert!(MessageType::from_u8(0x00).is_none());

            // seal_close_with_body
            assert_eq!(want("seal_close_with_body"), CALLER);
            let e = s
                .seal(MessageType::Close, b"a")
                .expect_err("a CLOSE carries no body");
            assert!(!e.is_terminal() && !s.is_dead(), "{e:?}");

            // seal_too_long: a body whose ciphertext would be 65,536 bytes.
            assert_eq!(want("seal_too_long"), CALLER);
            let e = s
                .seal(MessageType::Data, &vec![0u8; MAX_BODY + 1])
                .expect_err("one message cannot carry it");
            assert!(!e.is_terminal() && !s.is_dead(), "{e:?}");
            assert_eq!(
                MAX_BODY + 1,
                65_519,
                "the set's own body length for this row"
            );

            // The session is still usable after all of the above, and still at
            // nonce 0 — a refused seal consumes nothing.
            assert_eq!(s.counters().0, 0, "a refused seal consumes no nonce");
            s.seal(MessageType::Data, b"still alive")
                .expect("still usable");

            // seal_after_close
            assert_eq!(want("seal_after_close"), CALLER);
            s.seal(MessageType::Close, &[]).expect("the CLOSE seals");
            let e = s
                .seal(MessageType::Data, b"x")
                .expect_err("nothing follows our own CLOSE");
            assert!(!e.is_terminal() && !s.is_dead(), "{e:?}");
        }

        // Every row in the vendored set is accounted for above. ⚠ This count is
        // the guard against the set growing a row nobody noticed.
        assert_eq!(
            neg.as_object().unwrap().len(),
            18,
            "the vendored set carries 18 negative rows; if it grew, cover the new one"
        );
    }

    /// The §4.0 control: the three crafted plaintexts that MUST open.
    ///
    /// ⚠ **`SESSION-VECTORS-DRAFT.md` requires this** — *"each crafted refusal
    /// has a control in both test suites"*. Without it, a crafting helper that
    /// produced garbage would make all fourteen terminal rows pass for the
    /// wrong reason.
    #[test]
    fn the_crafted_controls_open() {
        let v = vectors();
        let k1 = unhex(v["k1"].as_str().unwrap());
        let mut k = [0u8; 32];
        k.copy_from_slice(&k1);
        for (pt, want) in [
            (vec![0x01u8, 0x61], (MessageType::Data, b"a".to_vec())),
            (vec![0x01], (MessageType::Data, Vec::new())),
            (vec![0x02], (MessageType::Close, Vec::new())),
        ] {
            let (_i, resp, _m1, _m2, _h) = run(&prologue(&offer_bytes(), None));
            let mut s = resp.into_session().unwrap();
            let ct = aead_encrypt(&k, 0, &[], &pt);
            assert_eq!(s.open(&ct).expect("the control opens"), want);
            assert!(!s.is_dead());
        }
    }
}

#[cfg(test)]
mod the_flight_rules {
    use super::*;

    /// ⛔ **A malformed flight 1 is closed with no byte** (§4.0), and this is
    /// the enumeration: wrong prefix, `n` outside 1–16, a name of length 0 or
    /// over 64 or with a byte outside `0x21`–`0x7E`, a duplicate name, a
    /// truncated offer.
    #[test]
    fn every_malformed_offer_in_4_0s_list_is_refused() {
        let suite = SUITE.as_bytes();
        let mut ok = offer::ours();
        assert!(offer::parse(&ok).is_ok(), "the control parses");

        // Wrong prefix — "a stream that is not this protocol is refused at its
        // first byte".
        let mut bad = ok.clone();
        bad[0] = b'X';
        assert!(offer::parse(&bad).is_err(), "a wrong prefix");
        bad = ok.clone();
        bad[3] = 0x02;
        assert!(
            offer::parse(&bad).is_err(),
            "a version byte that is not 0x01 — the version is never negotiated"
        );

        // n outside 1-16.
        for n in [0u8, 17, 255] {
            bad = ok.clone();
            bad[4] = n;
            assert!(offer::parse(&bad).is_err(), "n = {n}");
        }

        // Truncated, at every length short of the whole.
        for cut in 0..ok.len() {
            assert!(
                offer::parse(&ok[..cut]).is_err(),
                "an offer truncated to {cut} bytes"
            );
        }

        // A name byte outside 0x21-0x7E. 0x20 is the one worth naming: no
        // space, so no reader trims one.
        for byte in [0x20u8, 0x7F, 0x00] {
            bad = ok.clone();
            bad[6] = byte;
            assert!(offer::parse(&bad).is_err(), "a name byte {byte:#04x}");
        }

        // A name of length 0, and one over 64.
        assert!(offer::encode(&[b""]).is_err(), "a zero-length name");
        assert!(offer::encode(&[&[b'x'; 65][..]]).is_err(), "a 65-byte name");
        assert!(offer::encode(&[&[b'x'; 64][..]]).is_ok(), "64 is in range");

        // A duplicate name, in both directions.
        assert!(
            offer::encode(&[suite, suite]).is_err(),
            "encode refuses a dup"
        );
        ok = {
            let mut o = Vec::new();
            o.extend_from_slice(&OFFER_PREFIX);
            o.push(2);
            for _ in 0..2 {
                o.push(suite.len() as u8);
                o.extend_from_slice(suite);
            }
            o
        };
        assert!(offer::parse(&ok).is_err(), "parse refuses a dup");

        // n = 0 and n = 17 at encode.
        assert!(offer::encode(&[]).is_err());
        let many: Vec<Vec<u8>> = (0..17).map(|i| format!("s{i}").into_bytes()).collect();
        let refs: Vec<&[u8]> = many.iter().map(|v| v.as_slice()).collect();
        assert!(offer::encode(&refs).is_err(), "17 names");
        assert!(offer::encode(&refs[..16]).is_ok(), "16 is in range");
    }

    /// Bytes after the offer are not examined: `M1`'s `len16` begins at
    /// `consumed`.
    #[test]
    fn parse_reports_what_it_consumed_and_ignores_the_rest() {
        let o = offer::ours();
        let mut stream = o.clone();
        stream.extend_from_slice(&(M1_LEN as u16).to_be_bytes());
        stream.extend_from_slice(&[0xAB; M1_LEN]);
        let parsed = offer::parse(&stream).expect("the offer parses out of a full flight 1");
        assert_eq!(parsed.consumed, o.len());
        assert_eq!(parsed.names.len(), 1);
        assert_eq!(parsed.names[0], SUITE.as_bytes());
        assert_eq!(offer::select(&parsed), Some(0), "our own suite is offer[0]");
    }

    /// ⚠ **A responder answers `0xFF` for an offer it cannot meet**, and the
    /// selector vocabulary does not overlap.
    #[test]
    fn the_selector_bytes_do_not_overlap() {
        assert_eq!(RESPONDER_CONTINUE, 0x00);
        assert_eq!(RESPONDER_NO_SUITE, 0xFF);
        assert!(!RETRY_RANGE.contains(&RESPONDER_CONTINUE));
        assert!(!RETRY_RANGE.contains(&RESPONDER_NO_SUITE));
        assert_eq!(*RETRY_RANGE.start(), 0x01);
        assert_eq!(*RETRY_RANGE.end(), 0x0F);

        let unsupported = offer::encode(&[b"Noise_XXsomething_else"]).unwrap();
        let parsed = offer::parse(&unsupported).unwrap();
        assert_eq!(
            offer::select(&parsed),
            None,
            "no offered suite is supported: 0xFF, then close"
        );
    }

    /// ⛔ **Ephemerals are single-use**, and the API is what enforces it: a
    /// handshake is consumed by `into_session`, and two handshakes built the
    /// same way produce different bytes.
    #[test]
    fn two_handshakes_never_share_an_ephemeral() {
        let p = prologue(&offer::ours(), None);
        let m1_a = Handshake::initiator(&p).unwrap().write_message().unwrap();
        let m1_b = Handshake::initiator(&p).unwrap().write_message().unwrap();
        assert_ne!(
            m1_a, m1_b,
            "a fresh handshake draws fresh X25519 and ML-KEM key pairs"
        );
        // ...and both are the one legal length.
        assert_eq!(m1_a.len(), M1_LEN);
        assert_eq!(m1_b.len(), M1_LEN);
    }

    /// The real random path establishes, end to end, and both ends agree on the
    /// binding — the seeded gate proves the bytes, this proves the plumbing.
    #[test]
    fn the_csprng_path_establishes_and_both_ends_agree_on_the_binding() {
        let p = prologue(&offer::ours(), None);
        let mut init = Handshake::initiator(&p).unwrap();
        let mut resp = Handshake::responder(&p).unwrap();
        let m1 = init.write_message().unwrap();
        resp.read_message(&m1).unwrap();
        let m2 = resp.write_message().unwrap();
        init.read_message(&m2).unwrap();

        let mut i = init.into_session().unwrap();
        let mut r = resp.into_session().unwrap();
        assert_eq!(i.binding(), r.binding(), "the binding is one value");
        assert_ne!(i.binding(), &[0u8; BINDING_LEN], "and it is not zero");

        let sealed = i.seal(MessageType::Data, b"frame bytes").unwrap();
        assert_eq!(
            r.open(&sealed[2..]).unwrap(),
            (MessageType::Data, b"frame bytes".to_vec())
        );
        // The reverse direction has its own key and its own nonce.
        let back = r.seal(MessageType::Data, b"answer").unwrap();
        assert_eq!(
            i.open(&back[2..]).unwrap(),
            (MessageType::Data, b"answer".to_vec())
        );
        assert_eq!(i.counters(), (1, 1));
    }

    /// ⛔ **A sequence error is NOT terminal, and no handshake step may be
    /// skipped.** The phase machine refuses each out-of-order call, and the
    /// handshake stays usable — a caller bug is not an abort.
    #[test]
    fn the_handshake_phases_refuse_out_of_order_calls_without_dying() {
        let p = prologue(&offer::ours(), None);

        // A responder has no message due until it has read M1.
        let mut resp = Handshake::responder(&p).unwrap();
        let e = resp.write_message().expect_err("M2 is not due yet");
        assert!(!e.is_terminal() && !resp.is_dead(), "{e:?}");

        // An initiator has nothing to read until it has written M1.
        let mut init = Handshake::initiator(&p).unwrap();
        let e = init
            .read_message(&[0u8; M2_LEN])
            .expect_err("nothing is due at the initiator before M1");
        assert!(!e.is_terminal() && !init.is_dead(), "{e:?}");

        // And neither can be turned into a session early.
        let e = Handshake::initiator(&p)
            .unwrap()
            .into_session()
            .expect_err("an unfinished handshake is not a session");
        assert!(!e.is_terminal(), "{e:?}");

        // The initiator, having now written M1, cannot write again.
        init.write_message().expect("M1 is due");
        let e = init.write_message().expect_err("M1 is written once");
        assert!(!e.is_terminal() && !init.is_dead(), "{e:?}");
    }

    /// A `DATA` message with an empty body is well-formed (§4.0), and the
    /// smallest legal ciphertext is exactly 17 bytes.
    #[test]
    fn an_empty_data_body_is_well_formed_and_is_the_17_byte_floor() {
        let p = prologue(&offer::ours(), None);
        let mut init = Handshake::initiator(&p).unwrap();
        let mut resp = Handshake::responder(&p).unwrap();
        let m1 = init.write_message().unwrap();
        resp.read_message(&m1).unwrap();
        let m2 = resp.write_message().unwrap();
        init.read_message(&m2).unwrap();
        let mut i = init.into_session().unwrap();
        let mut r = resp.into_session().unwrap();

        let sealed = i.seal(MessageType::Data, &[]).expect("an empty DATA seals");
        assert_eq!(sealed.len(), 2 + MIN_CIPHERTEXT, "len16 ‖ 17 bytes");
        assert_eq!(
            u16::from_be_bytes([sealed[0], sealed[1]]) as usize,
            MIN_CIPHERTEXT
        );
        assert_eq!(
            r.open(&sealed[2..]).unwrap(),
            (MessageType::Data, Vec::new())
        );

        // And the largest.
        let big = i
            .seal(MessageType::Data, &vec![0x5A; MAX_BODY])
            .expect("the largest legal body seals");
        assert_eq!(big.len(), 2 + MAX_CIPHERTEXT);
        assert_eq!(r.open(&big[2..]).unwrap().1.len(), MAX_BODY);
    }
}

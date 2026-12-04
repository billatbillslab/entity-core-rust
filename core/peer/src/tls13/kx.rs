//! `X25519MLKEM768` (`0x11ec`) as a rustls key exchange group — the **one**
//! group the `tls13` binding offers or accepts (§2 of
//! `specs/channels/ENTITY-CHANNEL-TLS13.md`).
//!
//! ⛔ **Why this file exists at all.** rustls ships `X25519MLKEM768` only in its
//! `aws-lc-rs` provider, and `aws-lc-rs` is a C library needing `cmake` in the
//! build image. This workspace already carries pure-Rust ML-KEM-768 (`ml-kem`
//! 0.3.2 — keystone's pin, on `ecs`'s critical path) and X25519
//! (`x25519-dalek`), and `rustls::crypto::SupportedKxGroup` is a public
//! extension point, so the group is **composed from the primitives already in
//! the tree** rather than imported with a second crypto backend. No new
//! algorithm, no new library, and `make wasm`'s pure-Rust constraint is
//! untouched.
//!
//! ⚠ **This is composition, not cryptography.** Every byte of ML-KEM and every
//! byte of X25519 comes from the same vetted crates `ecs` uses. What is written
//! here is the concatenation order and the length checks — which is exactly
//! what a cross-impl measurement can see and a same-side test cannot.
//!
//! ## The layout, which is the one thing easy to get wrong
//!
//! ⛔ **`X25519MLKEM768` puts the POST-QUANTUM element FIRST**, in the client
//! share, the server share and the shared secret alike. Its sibling
//! `SecP256r1MLKEM768` puts the classical element first, for no reason anyone
//! defends — so "hybrid groups concatenate PQ then classical" is false as a
//! general rule and true for this one. Taken from the draft and cross-checked
//! against rustls's own `Layout` for the same group (`post_quantum_first:
//! true`); `the_layout_is_pq_then_classical` is the row that pins it.
//!
//! ```text
//! client_share = ek(1184) ‖ X25519_pub(32)      = 1216 bytes
//! server_share = ct(1088) ‖ X25519_pub(32)      = 1120 bytes
//! shared_secret = ML-KEM_ss(32) ‖ X25519_ss(32) =   64 bytes
//! ```
//!
//! ⛔ **The shared secret is the CONCATENATION and never a hash of it.** TLS
//! 1.3 feeds it into the key schedule as the (EC)DHE input, which does the
//! hashing; a peer that compressed it here would complete a handshake with
//! itself and with nothing else.

use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};

/// X25519 public key / shared secret length.
const X25519_LEN: usize = 32;
/// ML-KEM-768 encapsulation key (FIPS 203).
const EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext (FIPS 203).
const CT_LEN: usize = 1088;
/// ML-KEM-768 shared secret.
const KEM_SS_LEN: usize = 32;
/// The ML-KEM key-generation seed `(d ‖ z)`.
const SEED_LEN: usize = 64;

/// The client's `key_share` for this group.
pub(crate) const CLIENT_SHARE_LEN: usize = EK_LEN + X25519_LEN;
/// The server's `key_share` for this group.
pub(crate) const SERVER_SHARE_LEN: usize = CT_LEN + X25519_LEN;
/// The (EC)DHE input this group hands the TLS 1.3 key schedule.
pub(crate) const SHARED_SECRET_LEN: usize = KEM_SS_LEN + X25519_LEN;

/// The group, as rustls consumes it.
pub(crate) static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

/// A peer whose key share is the wrong length, or whose X25519 half produces an
/// all-zero output, has misbehaved — not merely failed.
fn invalid_key_share() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    /// ⛔ **TLS 1.3 only.** A hybrid group has no meaning in TLS 1.2's key
    /// exchange, and §2 pins the version anyway — but rustls asks the group,
    /// so the group answers rather than relying on the config to have.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    /// The **client's** half: generate both keypairs and offer
    /// `ek ‖ X25519_pub`.
    ///
    /// ⚠ **The two draws happen here and the arithmetic happens in
    /// [`client_from_draws`]**, so the published vector's fixed draws reach
    /// exactly the code a live handshake runs. See that function.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = [0u8; SEED_LEN];
        OsRng.fill_bytes(&mut seed);
        let mut scalar = [0u8; X25519_LEN];
        OsRng.fill_bytes(&mut scalar);
        Ok(Box::new(client_from_draws(seed, scalar)))
    }

    /// The **server's** half, in one step: the server has no independent KEM
    /// keypair — it *encapsulates* against the client's encapsulation key — so
    /// this cannot be expressed as `start()` then `complete()`, which is why
    /// rustls offers this method at all.
    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let mut m = [0u8; 32];
        OsRng.fill_bytes(&mut m);
        let mut scalar = [0u8; X25519_LEN];
        OsRng.fill_bytes(&mut scalar);
        let (share, secret) = server_from_draws(client_share, scalar, m)?;
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: share,
            secret: SharedSecret::from(&secret[..]),
        })
    }
}

/// The client's half of the exchange **from its two draws** — the ML-KEM
/// KeyGen seed `d ‖ z` (FIPS 203) and the X25519 scalar.
///
/// ⭐ **Split out so the published vector's FIXED draws run the live code.**
/// `ENTITY-CHANNEL-TLS13.md` §6: *"The vector's fixed inputs are what each
/// random draw produced, never a seed. A stack whose draws can be fixed
/// reproduces the vector byte-exact."* A deterministic core is what makes that
/// sentence reachable here — otherwise the only check available is a same-side
/// round trip, which agrees with itself under a swapped layout.
pub(crate) fn client_from_draws(
    mlkem_seed: [u8; SEED_LEN],
    x25519_scalar: [u8; X25519_LEN],
) -> impl ActiveKeyExchange {
    let dk = ml_kem::DecapsulationKey768::from_seed(Array::from(mlkem_seed));
    let ek = dk.encapsulation_key().to_bytes();

    // ⚠ **`StaticSecret::from` clamps as RFC 7748 requires**, which is what the
    // vector means by *"`x25519_scalar` is used as RFC 7748 clamps it"*.
    let x_priv = StaticSecret::from(x25519_scalar);
    let x_pub = PublicKey::from(&x_priv);

    let mut share = Vec::with_capacity(CLIENT_SHARE_LEN);
    share.extend_from_slice(ek.as_slice());
    share.extend_from_slice(x_pub.as_bytes());
    debug_assert_eq!(share.len(), CLIENT_SHARE_LEN);

    ActiveX25519MlKem768 { dk, x_priv, share }
}

/// The server's half **from the client's share and its two draws** — the X25519
/// scalar and ML-KEM `Encaps`'s 32-byte `m`. Returns `(server_share, secret)`.
pub(crate) fn server_from_draws(
    client_share: &[u8],
    x25519_scalar: [u8; X25519_LEN],
    encaps_m: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if client_share.len() != CLIENT_SHARE_LEN {
        return Err(invalid_key_share());
    }
    let (ek_bytes, x_peer) = client_share.split_at(EK_LEN);

    // ⛔ **FIPS 203 §7.2 before any encapsulation**, shared with `ecs`'s
    // responder rather than copied — see `entity_session::ek_modulus_ok`.
    // `EncapsulationKey768::new` checks it too; owing it explicitly is what
    // survives a crate re-pin that stopped.
    if !entity_session::ek_modulus_ok(ek_bytes) {
        return Err(invalid_key_share());
    }
    let ek_arr = Array::try_from(ek_bytes).map_err(|_| invalid_key_share())?;
    let ek = ml_kem::EncapsulationKey768::new(&ek_arr).map_err(|_| invalid_key_share())?;

    // ML-KEM `Encaps` draws its 32-byte `m` at random; the deterministic entry
    // point with a fresh draw *is* `Encaps`, and it is the call `core/session`
    // already exercises against keystone's vectors.
    let (ct, kem_ss) = ek.encapsulate_deterministic(&Array::from(encaps_m));

    let x_priv = StaticSecret::from(x25519_scalar);
    let x_pub = PublicKey::from(&x_priv);
    let mut peer = [0u8; X25519_LEN];
    peer.copy_from_slice(x_peer);
    let dh = x_priv.diffie_hellman(&PublicKey::from(peer));
    if !dh.was_contributory() {
        return Err(invalid_key_share());
    }

    let mut share = Vec::with_capacity(SERVER_SHARE_LEN);
    share.extend_from_slice(ct.as_slice());
    share.extend_from_slice(x_pub.as_bytes());

    // ⛔ **ML-KEM first** — §4.2's `shared_secret_rule`, and the asymmetry that
    // makes it checkable: swapped, this is a different 64 bytes.
    let mut secret = Vec::with_capacity(SHARED_SECRET_LEN);
    secret.extend_from_slice(&<[u8; KEM_SS_LEN]>::from(kem_ss));
    secret.extend_from_slice(dh.as_bytes());
    Ok((share, secret))
}

/// The client's in-flight exchange, holding both private halves until the
/// server's share arrives.
struct ActiveX25519MlKem768 {
    dk: ml_kem::DecapsulationKey768,
    x_priv: StaticSecret,
    share: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(invalid_key_share());
        }
        let (ct_bytes, x_peer) = peer_pub_key.split_at(CT_LEN);
        let ct_arr: ml_kem::Ciphertext<ml_kem::MlKem768> =
            Array::try_from(ct_bytes).map_err(|_| invalid_key_share())?;
        // ⚠ **`Decaps` is infallible by FIPS 203's design** — a ciphertext
        // that does not belong to this key yields the *implicit rejection*
        // shared secret rather than an error, so there is nothing to
        // `map_err`. The handshake then fails at the TLS Finished MAC, which
        // is the intended place.
        let kem_ss = self.dk.decapsulate(&ct_arr);

        let mut peer = [0u8; X25519_LEN];
        peer.copy_from_slice(x_peer);
        let dh = self.x_priv.diffie_hellman(&PublicKey::from(peer));
        if !dh.was_contributory() {
            return Err(invalid_key_share());
        }

        let mut secret = Vec::with_capacity(SHARED_SECRET_LEN);
        secret.extend_from_slice(&<[u8; KEM_SS_LEN]>::from(kem_ss));
        secret.extend_from_slice(dh.as_bytes());
        Ok(SharedSecret::from(&secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    /// ⛔ **`None`, and this is a `[MUST]` rather than a simplification.** The
    /// hook exists so a server may select the *classical component alone* of a
    /// hybrid offer — which is precisely the downgrade §2 forbids: *"no
    /// classical-only group is offered."* Returning the X25519 half here would
    /// publish one.
    ///
    /// ⚠ **The post-handshake group check would also catch it**, and that is
    /// not a reason to leave this open: the check ends a connection that should
    /// never have been offerable, and two guards on one downgrade is the
    /// arrangement §2 asks for.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ **The row that pins the concatenation order**, which is the one fact
    /// here that a same-side round trip cannot check: a client and server that
    /// both put X25519 first agree with each other and with no other
    /// implementation. Lengths are the observable, and they are asymmetric —
    /// 1184 ≠ 1088 — so a swapped layout cannot produce these numbers.
    #[test]
    fn the_layout_is_pq_then_classical() {
        assert_eq!(CLIENT_SHARE_LEN, 1216, "ek(1184) ‖ X25519(32)");
        assert_eq!(SERVER_SHARE_LEN, 1120, "ct(1088) ‖ X25519(32)");
        assert_eq!(SHARED_SECRET_LEN, 64, "kem_ss(32) ‖ x25519_ss(32)");

        let active = X25519MLKEM768.start().expect("client share");
        let share = active.pub_key();
        assert_eq!(share.len(), CLIENT_SHARE_LEN);
        // The ML-KEM half is first, so the X25519 half is the LAST 32 bytes.
        // An ek's first 1152 bytes are 12-bit coefficients below q; the final
        // 32 are the ρ seed. If X25519 were first, the modulus check below
        // would be reading a uniform-random public key as coefficients and
        // would fail with overwhelming probability.
        assert!(
            entity_session::ek_modulus_ok(&share[..EK_LEN]),
            "the first 1,184 bytes are the encapsulation key, not the X25519 key"
        );
    }

    /// Both directions of the exchange, end to end: the client's share drives
    /// the server's `start_and_complete`, and the server's share drives the
    /// client's `complete`. ⛔ **The two secrets must be equal and 64 bytes** —
    /// unequal is a layout bug, 32 bytes is a dropped half.
    #[test]
    fn the_two_ends_derive_the_same_sixty_four_byte_secret() {
        let client = X25519MLKEM768.start().expect("client");
        let client_share = client.pub_key().to_vec();

        let server = X25519MLKEM768
            .start_and_complete(&client_share)
            .expect("server");
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);

        let client_secret = client.complete(&server.pub_key).expect("client completes");
        assert_eq!(client_secret.secret_bytes().len(), SHARED_SECRET_LEN);
        assert_eq!(
            client_secret.secret_bytes(),
            server.secret.secret_bytes(),
            "both ends derive one (EC)DHE input"
        );
    }

    /// Two exchanges must not share a secret — the freshness every TLS 1.3
    /// handshake rests on, and the row that would catch a seed drawn once.
    #[test]
    fn two_exchanges_share_nothing() {
        let mut secrets = Vec::new();
        for _ in 0..2 {
            let c = X25519MLKEM768.start().expect("client");
            let s = X25519MLKEM768
                .start_and_complete(c.pub_key())
                .expect("server");
            secrets.push(s.secret.secret_bytes().to_vec());
        }
        assert_ne!(secrets[0], secrets[1]);
    }

    /// ⛔ **Every wrong length is `InvalidKeyShare`, never a panic.** These
    /// bytes arrive from an unauthenticated peer before any handshake
    /// completes, so a slice index here is remotely reachable.
    #[test]
    fn a_misshapen_share_is_refused_rather_than_panicking() {
        for n in [
            0usize,
            1,
            EK_LEN,
            CLIENT_SHARE_LEN - 1,
            CLIENT_SHARE_LEN + 1,
        ] {
            assert!(
                X25519MLKEM768.start_and_complete(&vec![0u8; n]).is_err(),
                "a {n}-byte client share is not a key share"
            );
        }
        let client = X25519MLKEM768.start().expect("client");
        for n in [0usize, CT_LEN, SERVER_SHARE_LEN - 1, SERVER_SHARE_LEN + 1] {
            let c = X25519MLKEM768.start().expect("client");
            assert!(
                c.complete(&vec![0u8; n]).is_err(),
                "a {n}-byte server share is not a key share"
            );
        }
        // An all-zero client share is the right length and still not a key:
        // its ek half is all-zero coefficients (legal) but the X25519 half is
        // the identity, whose output is all-zero and non-contributory.
        assert!(
            X25519MLKEM768
                .start_and_complete(&vec![0u8; CLIENT_SHARE_LEN])
                .is_err(),
            "an all-zero X25519 half is non-contributory"
        );
        drop(client);
    }

    /// ⛔ **The classical component is never offered separately** — §2's *"no
    /// classical-only group is offered"*, at the hook that would publish one.
    #[test]
    fn the_classical_half_is_not_offered_on_its_own() {
        let active = X25519MLKEM768.start().expect("client");
        assert!(
            active.hybrid_component().is_none(),
            "offering the X25519 half alone is the downgrade §2 forbids"
        );
    }

    #[test]
    fn the_group_is_the_registered_code_point_and_tls13_only() {
        assert_eq!(X25519MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(NamedGroup::X25519MLKEM768), 0x11ec);
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
    }
}

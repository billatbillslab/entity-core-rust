//! The responder's self-signed certificate — **a key nobody reads for
//! identity** (§2 of `specs/channels/ENTITY-CHANNEL-TLS13.md`).
//!
//! ⛔ **The certificate proves nothing and is required anyway.** §2: *"The
//! certificate is never read for identity. A raw public key (RFC 7250) or a
//! self-signed certificate is sufficient, and client certificates are not
//! requested. A certificate naming a host proves nothing about a `peer_id`;
//! identity is proven only by the session proofs (§4.6)."* So this is TLS
//! housekeeping: the handshake needs *a* signing key, and the binding's
//! security comes from the exporter and the §4.6 proofs above it.
//!
//! ⚠ **Raw public keys would be the tidier answer and are not interoperable.**
//! rustls supports RFC 7250; Go's `crypto/tls` does not, and `entity-core-go`
//! is the counterpart this binding exists to meet. So a certificate it is —
//! which means the DER below must parse under **Go's** `x509` parser, not only
//! under ours. `a_cert_parses_under_an_independent_parser` checks it against
//! `webpki`, and go's validator is what checks it against Go.
//!
//! ⚠ **Hand-rolled rather than pulled from `rcgen`.** `core/peer` is in the
//! `make wasm` lane and its dependency set is load-bearing; an Ed25519 v3
//! self-signed certificate is a fixed shape with no algorithmic content, so the
//! ~100 lines below cost less than a new crypto-adjacent dependency tree. Every
//! field is a constant except the key, the serial and the two timestamps.
//!
//! ⚠ **Generated once per process, not per connection.** A handshake is on the
//! §4.10 (g) byte budget and keygen is not free; nothing distinguishes two
//! connections by their certificate, because nothing reads it.

use std::sync::OnceLock;

use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// `1.3.101.112` — Ed25519, as both the SPKI algorithm and the signature
/// algorithm (RFC 8410). No parameters, which RFC 8410 §3 requires absent.
const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2B, 0x65, 0x70];
/// `2.5.4.3` — `id-at-commonName`.
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];

/// The subject and issuer `CN`. ⚠ **Deliberately not a hostname and not a
/// `peer_id`**: a name here that looked like either would invite a reader to
/// treat it as identity, which §2 forbids.
const SUBJECT_CN: &str = "entity-core tls13 channel binding";

/// The certificate DER and the 32-byte Ed25519 seed behind it, or why neither
/// could be made. Named because it is a `OnceLock`'s parameter and reads as
/// noise inline.
type MadeOnce = Result<(Vec<u8>, [u8; 32]), String>;

/// What a TLS server config needs: the chain to send and the key to sign with.
type ServerCredentials = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// This process's certificate and key, made once.
pub(crate) fn process_certificate() -> Result<ServerCredentials, crate::PeerError> {
    static CERT: OnceLock<MadeOnce> = OnceLock::new();
    let made = CERT.get_or_init(|| generate().map_err(|e| e.to_string()));
    match made {
        Ok((der, seed)) => Ok((
            vec![CertificateDer::from(der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_ed25519(seed))),
        )),
        Err(e) => Err(crate::PeerError::ConnectionError(format!(
            "tls13: generating this process's certificate: {e}"
        ))),
    }
}

/// A fresh Ed25519 key and a v3 self-signed certificate over it.
fn generate() -> Result<(Vec<u8>, [u8; 32]), String> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    let public = key.verifying_key().to_bytes();

    // A positive serial. DER INTEGER is signed, so a leading bit of 1 would
    // encode a negative number — the top byte is masked rather than prefixed,
    // which keeps the length fixed.
    let mut serial = [0u8; 16];
    OsRng.fill_bytes(&mut serial);
    serial[0] &= 0x7F;
    serial[0] |= 0x01;

    let tbs = tbs_certificate(&serial, &public)?;
    let signature = key.sign(&tbs).to_bytes();

    let cert = der_sequence(&[
        tbs,
        der_sequence(&[OID_ED25519.to_vec()]),
        der_bit_string(&signature),
    ]);
    Ok((cert, seed))
}

/// `TBSCertificate` (RFC 5280 §4.1), v3, no extensions.
fn tbs_certificate(serial: &[u8], public: &[u8; 32]) -> Result<Vec<u8>, String> {
    let name = der_sequence(&[der_set(&[der_sequence(&[
        OID_COMMON_NAME.to_vec(),
        der_utf8_string(SUBJECT_CN),
    ])])]);

    // ⚠ **A window wide enough that nothing expires mid-deployment, and it
    // costs nothing**: no verifier checks these dates. A clock-skewed peer
    // whose cert was "not yet valid" would fail a handshake for a field §2 says
    // proves nothing, so the lower bound is generous on purpose.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "the system clock is before the Unix epoch".to_string())?
        .as_secs() as i64;
    let validity = der_sequence(&[
        der_utc_time(now - 86_400)?,
        der_utc_time(now + 10 * 365 * 86_400)?,
    ]);

    let spki = der_sequence(&[
        der_sequence(&[OID_ED25519.to_vec()]),
        der_bit_string(public),
    ]);

    Ok(der_sequence(&[
        // [0] EXPLICIT version, v3 == 2. Written out rather than defaulted to
        // v1: a v1 certificate with no extensions parses, but v3 is the shape
        // every parser in the cohort is exercised against.
        der_tagged(0xA0, &der_integer(&[0x02])),
        der_integer(serial),
        der_sequence(&[OID_ED25519.to_vec()]),
        name.clone(),
        validity,
        name,
        spki,
    ]))
}

/// PKCS#8 v1 for an Ed25519 seed (RFC 8410 §7) — a fixed 48-byte structure.
///
/// ⚠ **The private key is the 32-byte seed wrapped in an OCTET STRING, itself
/// the PKCS#8 `privateKey` OCTET STRING** — the double wrap is RFC 8410's
/// `CurvePrivateKey`, and omitting the inner one yields a key `ring` rejects.
fn pkcs8_ed25519(seed: &[u8; 32]) -> Vec<u8> {
    der_sequence(&[
        der_integer(&[0x00]),
        der_sequence(&[OID_ED25519.to_vec()]),
        der_octet_string(&der_octet_string(seed)),
    ])
}

// ───────────────────────────── a minimal DER writer ─────────────────────────────
//
// Definite lengths only, which is all DER permits. Nothing here is
// entity-core's ECF: that is CBOR and lives in `core/ecf`.

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let bytes = n.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
        let body = &bytes[first..];
        let mut out = vec![0x80 | body.len() as u8];
        out.extend_from_slice(body);
        out
    }
}

fn der_tagged(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tagged(0x30, &parts.concat())
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    der_tagged(0x31, &parts.concat())
}

fn der_integer(body: &[u8]) -> Vec<u8> {
    der_tagged(0x02, body)
}

fn der_octet_string(body: &[u8]) -> Vec<u8> {
    der_tagged(0x04, body)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tagged(0x0C, s.as_bytes())
}

/// A BIT STRING with no unused bits — the leading `0x00` is the unused-bit
/// count, not padding, and a parser that read it as a key byte would see a
/// 33-byte Ed25519 key.
fn der_bit_string(body: &[u8]) -> Vec<u8> {
    let mut b = vec![0x00];
    b.extend_from_slice(body);
    der_tagged(0x03, &b)
}

/// `UTCTime` as `YYMMDDHHMMSSZ` (RFC 5280 §4.1.2.5.1: UTCTime through 2049).
fn der_utc_time(unix: i64) -> Result<Vec<u8>, String> {
    let (y, mo, d, h, mi, s) = civil_from_unix(unix);
    if !(1950..2050).contains(&y) {
        return Err(format!("{y} is outside UTCTime's range"));
    }
    let text = format!("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, mo, d, h, mi, s);
    Ok(der_tagged(0x17, text.as_bytes()))
}

/// Unix seconds → civil UTC. Howard Hinnant's `civil_from_days`, which is exact
/// and branch-free; the alternative was a date crate for one call site.
fn civil_from_unix(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        m,
        d,
        (secs / 3_600) as u32,
        ((secs % 3_600) / 60) as u32,
        (secs % 60) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ **The row that matters, because this file is an encoder with no
    /// decoder of its own.** `webpki` is an independent X.509 parser already in
    /// the tree, and it is not the one that wrote these bytes — a structural
    /// mistake that our own code would round-trip happily fails here. Go's
    /// `x509` is the second independent parser, reached through go's validator.
    #[test]
    fn a_cert_parses_under_an_independent_parser() {
        let (certs, key) = process_certificate().expect("generated");
        assert_eq!(certs.len(), 1, "one self-signed end-entity cert, no chain");
        webpki::EndEntityCert::try_from(&certs[0]).expect("webpki parses the certificate");
        // And the key parses under the provider that will sign with it.
        rustls::crypto::ring::sign::any_supported_type(&key)
            .expect("the ring provider accepts the PKCS#8 Ed25519 key");
    }

    /// The certificate's SPKI must carry the key the PKCS#8 blob holds —
    /// otherwise the handshake signs with a key the peer cannot check, and the
    /// failure arrives as an opaque `decrypt_error` from the other end.
    #[test]
    fn the_certificate_s_key_is_the_key_we_sign_with() {
        let (certs, key) = process_certificate().expect("generated");
        let PrivateKeyDer::Pkcs8(pkcs8) = &key else {
            panic!("the key is PKCS#8");
        };
        // PKCS#8 here is the fixed 48-byte RFC 8410 shape; the seed is its tail.
        let der = pkcs8.secret_pkcs8_der();
        assert_eq!(der.len(), 48, "RFC 8410 §7's fixed shape");
        let seed: [u8; 32] = der[16..].try_into().expect("the trailing seed");
        let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert!(
            certs[0].as_ref().windows(32).any(|w| w == public),
            "the SPKI carries this key"
        );
    }

    /// Once per process, by construction — two calls are the same bytes.
    #[test]
    fn the_certificate_is_made_once() {
        let (a, _) = process_certificate().expect("first");
        let (b, _) = process_certificate().expect("second");
        assert_eq!(a[0].as_ref(), b[0].as_ref());
    }

    /// The date arithmetic, against values that do not need a library to
    /// check. ⚠ **`civil_from_unix` is the one computation in this file that
    /// could be subtly wrong and still produce parseable DER** — a cert whose
    /// `notBefore` is in the wrong century parses fine and fails at a verifier
    /// nobody runs here, so it is pinned directly.
    #[test]
    fn the_civil_calendar_is_right_at_the_dates_that_catch_it() {
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0), "the epoch");
        assert_eq!(
            civil_from_unix(951_782_400),
            (2000, 2, 29, 0, 0, 0),
            "2000 is a leap year (divisible by 400)"
        );
        assert_eq!(
            civil_from_unix(1_709_164_800),
            (2024, 2, 29, 0, 0, 0),
            "2024 is a leap year"
        );
        assert_eq!(
            civil_from_unix(1_709_208_896),
            (2024, 2, 29, 12, 14, 56),
            "and the time of day"
        );
        assert_eq!(
            civil_from_unix(4_107_542_400),
            (2100, 3, 1, 0, 0, 0),
            "2100 is NOT a leap year (divisible by 100, not 400)"
        );
    }

    /// DER's long-form length, which the certificate hits: a TBS over 127
    /// bytes needs `0x81`/`0x82` and a short-form writer would silently
    /// truncate.
    #[test]
    fn der_lengths_use_the_long_form_above_127() {
        assert_eq!(der_len(0), vec![0x00]);
        assert_eq!(der_len(127), vec![0x7F]);
        assert_eq!(der_len(128), vec![0x81, 0x80]);
        assert_eq!(der_len(255), vec![0x81, 0xFF]);
        assert_eq!(der_len(256), vec![0x82, 0x01, 0x00]);
        assert_eq!(der_len(65_535), vec![0x82, 0xFF, 0xFF]);
    }

    #[test]
    fn a_bit_string_declares_zero_unused_bits() {
        assert_eq!(der_bit_string(&[0xAB]), vec![0x03, 0x02, 0x00, 0xAB]);
    }
}

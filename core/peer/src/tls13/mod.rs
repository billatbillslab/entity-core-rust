//! The `tls13` channel binding — **`specs/channels/ENTITY-CHANNEL-TLS13.md`,
//! registered at `ENTITY-CORE-PROTOCOL` §4.0a**.
//!
//! TLS 1.3 (RFC 8446) over an ordered byte stream, constrained so that it
//! provides §4.0's channel contract. A **secure** binding: C-0 to C-5.
//!
//! ⚠ **Peer authentication is not TLS's here.** Each end's identity, its
//! declarations, its authority and every response are the core's and verify by
//! their own signatures above this. §2: *"The certificate is never read for
//! identity."* What TLS supplies is the binding value, confidentiality, and the
//! record sequence — nothing that §4.6 would otherwise have to trust.
//!
//! ⛔ **Four constraints, each read off the COMPLETED handshake and never
//! assumed from what was configured** (§2, and `TLS13Channel` in go does the
//! same four): TLS 1.3, `X25519MLKEM768`, ALPN `entity-core/1`, and not a
//! resumption. *"A configured preference is not a verified outcome, and a stack
//! with a looser default policy would otherwise land a classical group
//! silently."* [`check_and_bind`] is the one place they are read, so a new
//! entry point cannot skip them.
//!
//! ⛔ **The binding value is the RFC 9266 exporter and ONLY the exporter**
//! (§4): label `EXPORTER-Channel-Binding`, empty context, 32 bytes. *"A
//! different way to derive the binding value is a different binding, never a
//! second method under this name."*
//!
//! ⚠ **Empty context, written as `Some(&[])` and not `None`.** RFC 8446 §7.5
//! hashes the context, so an empty context means `Hash("")` — which §4 names
//! explicitly. `entity-core-go` passes Go a `nil` context, which its TLS 1.3
//! exporter also hashes as `Hash("")`, so the two agree; `None` here would be
//! asking rustls for the same thing by a spelling whose equivalence is an
//! implementation detail rather than a stated one. ⭐ **§4 makes cross-stack
//! agreement the test** — *"a stack implements the exporter only if its output
//! matches an independent stack's"* — so go interop is not a nice-to-have here,
//! it is the conformance instrument.
//!
//! ⚠ **Where this binding does NOT go: `core/session`.** That crate is a leaf
//! with no I/O (`AGENTS.md`), and a TLS stack is I/O. What is shared instead is
//! the transport-message framing both unprotected-at-that-layer bindings use —
//! `Session::len_framed` — so `tls13` and `plain` cannot drift apart on `len16`.
//!
//! ⚠ **`close_notify` is TLS's housekeeping and nothing in the session reads
//! it** (§3). Truncation is decided by the core's `CLOSE` alone, which is
//! exactly how it works on `ecs`, so the close path above needs no `tls13` arm.

mod cert;
mod kx;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, NamedGroup, ProtocolVersion, ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::PeerError;

/// The `X25519MLKEM768` client half **from fixed draws** — for driving the
/// published vector, and nothing else.
///
/// ⛔ **`#[doc(hidden)]`, so it is outside this repo's public surface**
/// (`AGENTS.md`). It exists because `ENTITY-CHANNEL-TLS13.md` §6 makes the
/// vector's *"fixed inputs are what each random draw produced"* the
/// conformance instrument for this group, and a group that can only draw from
/// `OsRng` cannot be pointed at them. ⚠ **It is the same arithmetic a live
/// handshake runs** — `start()` draws and calls straight through to it — which
/// is the only arrangement under which passing the vector says anything about
/// the live path.
#[doc(hidden)]
pub fn kx_client_from_draws_for_vectors(
    mlkem_seed: [u8; 64],
    x25519_scalar: [u8; 32],
) -> impl rustls::crypto::ActiveKeyExchange {
    kx::client_from_draws(mlkem_seed, x25519_scalar)
}

/// The `X25519MLKEM768` server half **from fixed draws** — see
/// [`kx_client_from_draws_for_vectors`]. Returns `(server_share, secret)`.
#[doc(hidden)]
pub fn kx_server_from_draws_for_vectors(
    client_share: &[u8],
    x25519_scalar: [u8; 32],
    encaps_m: [u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), rustls::Error> {
    kx::server_from_draws(client_share, x25519_scalar, encaps_m)
}

/// ALPN, **required at both ends** (§2). An absent or different protocol ends
/// the connection, so a TLS endpoint serving something else is never mistaken
/// for this one.
pub const TLS13_ALPN: &[u8] = b"entity-core/1";

/// RFC 9266's channel-binding exporter label (§4).
pub const TLS13_EXPORTER_LABEL: &[u8] = b"EXPORTER-Channel-Binding";

/// The binding value's length (§4): 32 bytes.
pub const TLS13_BINDING_LEN: usize = 32;

/// This binding's crypto provider: **ring for everything except the key
/// exchange, and exactly one group for that.**
///
/// ⛔ **`kx_groups` has one element, which is how §2's *"no classical-only
/// group is offered"* is enforced at the offer** rather than only checked
/// afterwards. A client built from this provider cannot put a classical group
/// in its `supported_groups`, and a server cannot select one.
fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: std::sync::OnceLock<Arc<CryptoProvider>> = std::sync::OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        Arc::new(CryptoProvider {
            kx_groups: vec![kx::X25519MLKEM768],
            ..rustls::crypto::ring::default_provider()
        })
    }))
}

/// The initiator's configuration.
///
/// ⛔ **No PSK is ever offered, so every connection is a full handshake** (§2)
/// — and 0-RTT needs a PSK, so early data is refused by construction rather
/// than by a flag. `Resumption::disabled()` is what makes both true: no ticket
/// is kept, so none can be presented.
fn client_config() -> Result<ClientConfig, PeerError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| failed("client config", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoIdentityInCertificates))
        .with_no_client_auth();
    config.alpn_protocols = vec![TLS13_ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The responder's configuration: a self-signed certificate nobody reads, and
/// **no client certificate requested** (§2).
fn server_config() -> Result<ServerConfig, PeerError> {
    let (certs, key) = cert::process_certificate()?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| failed("server config", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| failed("server certificate", e))?;
    config.alpn_protocols = vec![TLS13_ALPN.to_vec()];
    // ⛔ **No ticket is issued and none is stored.** §2 permits a stack that
    // issues a ticket nobody can redeem, but issuing none is simpler and makes
    // the *"never completes a resumed handshake"* row hold at this end too.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    // ⚠ Not set, deliberately: `max_early_data_size` defaults to 0, which is
    // how a rustls server refuses 0-RTT. §2 accepts either rejecting early data
    // and continuing or aborting; this is the former.
    Ok(config)
}

/// A verifier that **accepts any certificate and reads no identity from it**
/// (§2).
///
/// ⛔ **This is not a loosened check; it is the specified one.** The
/// certificate is unauthenticated by design — *"a certificate naming a host
/// proves nothing about a `peer_id`"* — and §4.6's proofs, which this binding
/// carries and does not inspect, are what identify each end. ⚠ **It is also
/// why `tls13` is no weaker than `ecs` on identity:** `ecs` authenticates no
/// identity either (channel §3: *"a binding authenticates no identity"*).
#[derive(Debug)]
struct NoIdentityInCertificates;

impl ServerCertVerifier for NoIdentityInCertificates {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    /// TLS 1.2 is not offered, so reaching this is a rustls-internal
    /// impossibility rather than a case to handle permissively.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    /// ⚠ **This signature IS checked**, even though the key it checks against
    /// is unauthenticated. It costs nothing, and skipping it would mean
    /// completing handshakes with a peer that cannot prove it holds the key in
    /// the certificate it sent — a difference no part of the protocol depends
    /// on, and no reason to accept.
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What a completed handshake must be, and the binding value it yields.
///
/// ⛔ **Every one of the four is read from the outcome.** §2 is explicit that a
/// configured preference is not a verified outcome; `provider()` offers one
/// group and this still checks which one was negotiated, because the two guards
/// fail in different ways and only one of them survives a config refactor.
fn check_and_bind<D>(
    conn: &rustls::ConnectionCommon<D>,
) -> Result<[u8; TLS13_BINDING_LEN], PeerError> {
    let state: &rustls::CommonState = conn;
    match state.protocol_version() {
        Some(ProtocolVersion::TLSv1_3) => {}
        other => {
            return Err(constraint(format!(
                "version {:?}, not TLS 1.3 (§4.2)",
                other
            )))
        }
    }
    match state.negotiated_key_exchange_group().map(|g| g.name()) {
        Some(NamedGroup::X25519MLKEM768) => {}
        other => {
            return Err(constraint(format!(
                "negotiated group {:?}, not X25519MLKEM768 (§4.2: no classical-only group)",
                other
            )))
        }
    }
    match state.alpn_protocol() {
        Some(p) if p == TLS13_ALPN => {}
        other => {
            return Err(constraint(format!(
                "ALPN {:?}, not {:?} (§4.2)",
                other.map(String::from_utf8_lossy),
                String::from_utf8_lossy(TLS13_ALPN)
            )))
        }
    }

    // ⛔ **A peer never completes a RESUMED handshake** (§2). It cannot here —
    // the client offers no PSK and the server stores no session — so this is
    // the outcome confirming the configuration, which is the whole pattern §2
    // asks for.
    if let Some(rustls::HandshakeKind::Resumed) = state.handshake_kind() {
        return Err(constraint("a resumed handshake (§4.2)".to_string()));
    }

    // ⛔ **The exporter, with an EMPTY context — `Some(&[])`, never `None`.**
    // See the module header: §4 pins `Hash("")`, and this is the spelling that
    // says so.
    let binding = conn
        .export_keying_material([0u8; TLS13_BINDING_LEN], TLS13_EXPORTER_LABEL, Some(&[]))
        .map_err(|e| failed("the RFC 9266 exporter", e))?;
    Ok(binding)
}

/// Dial `tls13` over a transport's raw halves (§4.2).
///
/// ⛔ **Reached only for an address that NAMED `tls13`.** Like `plain`, this
/// binding is chosen by name; it is secure, so it is not the fallback hazard
/// `plain` is, but *"no bytes are exchanged to choose a binding"* holds for all
/// three.
pub async fn initiate(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<crate::session_link::SessionLink, PeerError> {
    // ⚠ **The server name is required by the API and means nothing here.** §2:
    // a certificate naming a host proves nothing about a `peer_id`, and our
    // verifier reads neither the name nor the certificate. An IP literal is
    // used because rustls sends no SNI for one — advertising a fabricated
    // hostname would be worse than advertising none.
    let name = ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into());
    let tls = tokio_rustls::TlsConnector::from(Arc::new(client_config()?))
        .connect(name, JoinedStream::new(reader, writer))
        .await
        .map_err(|e| failed("handshake", e))?;
    let binding = check_and_bind(tls.get_ref().1)?;
    Ok(split_into_link(tls, binding))
}

/// Answer a `ClientHello` whose first bytes [`crate::session_link::respond_any`]
/// has already read and replayed (§4.2).
pub async fn respond(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<crate::session_link::SessionLink, PeerError> {
    respond_bounded(reader, writer, crate::preauth::PreauthGauge::inert()).await
}

/// [`respond`] for a responder judging §4.10(g) through `gauge`.
///
/// ⛔ **`tls13`'s unit read whole is the TLS RECORD** (`-42-A` DRAFT 6 §2a;
/// K-02c-1). While `gauge` is armed the raw reads under rustls stop at each
/// record's end ([`RecordBounded`]), and rustls reads no further once a record
/// yields plaintext (`wants_read`), so before the `authenticate` is decided
/// this responder holds nothing past the record carrying its last byte; and
/// [`HeldPlaintext`] publishes what rustls holds, which (g)'s count gives back.
pub(crate) async fn respond_bounded(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    gauge: Arc<crate::preauth::PreauthGauge>,
) -> Result<crate::session_link::SessionLink, PeerError> {
    let reader: Box<dyn AsyncRead + Unpin + Send> = Box::new(RecordBounded::new(reader, gauge));
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config()?))
        .accept(JoinedStream::new(reader, writer))
        .await
        .map_err(|e| failed("handshake", e))?;
    let binding = check_and_bind(tls.get_ref().1)?;
    let held = Arc::new(AtomicUsize::new(0));
    let (r, w) = tokio::io::split(HeldPlaintext {
        tls,
        held: Arc::clone(&held),
    });
    Ok(crate::session_link::wrap_len_framed(
        Box::new(r),
        Box::new(w),
        binding,
        entity_protocol::channel::CHANNEL_TLS13,
        Some(held),
    ))
}

/// TLS's record header: type, legacy version, `len16`.
const RECORD_HEADER_LEN: usize = 5;

/// A raw reader that never hands rustls bytes past the end of the current TLS
/// record while `gauge` is armed — the hold DRAFT 6 §4.2 puts on a responder
/// before it decides the `authenticate`. Disarmed, it passes reads through.
///
/// ⚠ **Its position is only meaningful from the stream's first byte**, which
/// is why it wraps the replayed reader (the three bytes `respond_any` peeked
/// are the first record's header) and never re-arms.
struct RecordBounded {
    inner: Box<dyn AsyncRead + Unpin + Send>,
    gauge: Arc<crate::preauth::PreauthGauge>,
    header: [u8; RECORD_HEADER_LEN],
    header_have: usize,
    body_left: usize,
}

impl RecordBounded {
    fn new(
        inner: Box<dyn AsyncRead + Unpin + Send>,
        gauge: Arc<crate::preauth::PreauthGauge>,
    ) -> Self {
        Self {
            inner,
            gauge,
            header: [0; RECORD_HEADER_LEN],
            header_have: 0,
            body_left: 0,
        }
    }
}

impl AsyncRead for RecordBounded {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let me = &mut *self;
        if !me.gauge.is_armed() {
            return std::pin::Pin::new(&mut me.inner).poll_read(cx, buf);
        }
        let limit = if me.body_left > 0 {
            me.body_left
        } else {
            RECORD_HEADER_LEN - me.header_have
        };
        let want = buf.remaining().min(limit);
        let mut sub = tokio::io::ReadBuf::new(buf.initialize_unfilled_to(want));
        let poll = std::pin::Pin::new(&mut me.inner).poll_read(cx, &mut sub);
        let n = sub.filled().len();
        if me.body_left > 0 {
            me.body_left -= n;
        } else {
            me.header[me.header_have..me.header_have + n].copy_from_slice(sub.filled());
            me.header_have += n;
            if me.header_have == RECORD_HEADER_LEN {
                me.body_left = u16::from_be_bytes([me.header[3], me.header[4]]) as usize;
                me.header_have = 0;
            }
        }
        buf.advance(n);
        match poll {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            other => other,
        }
    }
}

/// The server's TLS stream, publishing after every read how much plaintext
/// rustls holds that nobody has taken — the `tls13` half of
/// `SessionReader::held_past_read`.
struct HeldPlaintext {
    tls: tokio_rustls::server::TlsStream<JoinedStream>,
    held: Arc<AtomicUsize>,
}

impl AsyncRead for HeldPlaintext {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let me = &mut *self;
        let poll = std::pin::Pin::new(&mut me.tls).poll_read(cx, buf);
        if poll.is_ready() {
            // tokio-rustls processes every record it reads before returning,
            // so this processes nothing new; it only reports the state.
            let held = me
                .tls
                .get_mut()
                .1
                .process_new_packets()
                .map_or(0, |s| s.plaintext_bytes_to_read());
            me.held.store(held, Ordering::Release);
        }
        poll
    }
}

impl AsyncWrite for HeldPlaintext {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

/// Hand the established TLS stream to the session layer as two halves.
///
/// ⚠ **`tokio::io::split` rather than TLS's own halves**, because
/// [`crate::session_link::SessionReader`] and `SessionWriter` take independent
/// boxes — the same shape every other transport here arrives in. The §4.0
/// framing then runs over TLS application data exactly as it runs over a TCP
/// stream, which is §3's *"carried in the TLS application data stream"*.
fn split_into_link<S>(
    stream: S,
    binding: [u8; TLS13_BINDING_LEN],
) -> crate::session_link::SessionLink
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (r, w) = tokio::io::split(stream);
    crate::session_link::wrap_len_framed(
        Box::new(r),
        Box::new(w),
        binding,
        entity_protocol::channel::CHANNEL_TLS13,
        None,
    )
}

/// One `AsyncRead + AsyncWrite` over a transport's two independent halves.
///
/// ⚠ **Needed because TLS is a single stream and this repo's transports are
/// split pairs.** Every other binding reads and writes the halves directly;
/// `rustls` needs them joined, and joining them is all this does.
struct JoinedStream {
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
}

impl JoinedStream {
    fn new(
        reader: Box<dyn AsyncRead + Unpin + Send>,
        writer: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> Self {
        Self { reader, writer }
    }
}

impl AsyncRead for JoinedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for JoinedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

fn constraint(what: String) -> PeerError {
    PeerError::ConnectionError(format!("tls13 constraint: {what}"))
}

fn failed(what: &str, e: impl std::fmt::Display) -> PeerError {
    PeerError::ConnectionError(format!("tls13 {what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ **One group, and it is the hybrid one** — §2's *"no classical-only
    /// group is offered"*, asserted on the provider rather than on a comment.
    /// A row here fails the moment someone "fixes" a handshake failure by
    /// adding X25519 back to the list.
    #[test]
    fn the_provider_offers_exactly_one_group() {
        let p = provider();
        let names: Vec<_> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            vec![NamedGroup::X25519MLKEM768],
            "§4.2: the hybrid group and nothing else"
        );
    }

    /// The configured surface, as far as it can be read without a handshake.
    #[test]
    fn both_ends_require_the_alpn_and_refuse_resumption() {
        let c = client_config().expect("client config");
        assert_eq!(c.alpn_protocols, vec![TLS13_ALPN.to_vec()]);

        let s = server_config().expect("server config");
        assert_eq!(s.alpn_protocols, vec![TLS13_ALPN.to_vec()]);
        assert_eq!(s.send_tls13_tickets, 0, "a ticket nobody is issued");
    }

    /// The two constants a sibling implementation is tested against, spelled
    /// out so a typo is a failing row rather than a handshake that never
    /// completes against go and completes against ourselves.
    #[test]
    fn the_names_are_the_spec_s_names() {
        assert_eq!(TLS13_ALPN, b"entity-core/1");
        assert_eq!(TLS13_EXPORTER_LABEL, b"EXPORTER-Channel-Binding");
        assert_eq!(TLS13_BINDING_LEN, 32);
    }

    /// A whole handshake over a loopback pair, driving both roles.
    ///
    /// ⚠ **This proves the stack composes, NOT that the exporter is right.**
    /// §4 is explicit that a binding value is only shown correct against an
    /// independent stack — two ends of *this* code agree with each other under
    /// a wrong label or a wrong context. go's `validate-peer -channel tls13` is
    /// the row that can see that, and it is the one quoted in the report.
    /// What this does establish is everything a wrong-label run would still
    /// pass: TLS 1.3 completed, the hybrid group was negotiated and verified,
    /// ALPN matched, the handshake was full, and §4.0's framing runs on top.
    #[tokio::test]
    async fn the_two_roles_complete_and_carry_the_session_framing() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);

        let server = tokio::spawn(async move { respond(Box::new(br), Box::new(bw)).await });
        let client = initiate(Box::new(ar), Box::new(aw))
            .await
            .expect("the initiator establishes");
        let server = server
            .await
            .expect("join")
            .expect("the responder establishes");

        assert_eq!(client.channel, "tls13");
        assert_eq!(server.channel, "tls13");
        assert_eq!(
            client.binding, server.binding,
            "both ends derive one binding value from one exporter (§4)"
        );
        assert_ne!(
            client.binding, [0u8; 32],
            "an all-zero binding is an exporter that did not run"
        );

        // And §4.0's transport messages cross it, which is §3's *"carried in
        // the TLS application data stream"*.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut cr, mut cw) = (client.reader, client.writer);
        let (mut sr, mut sw) = (server.reader, server.writer);
        cw.write_all(b"a frame").await.expect("write");
        cw.flush().await.expect("flush");
        let mut got = [0u8; 7];
        sr.read_exact(&mut got).await.expect("read");
        assert_eq!(&got, b"a frame");

        sw.write_all(b"an answer").await.expect("write back");
        sw.flush().await.expect("flush");
        let mut got = [0u8; 9];
        cr.read_exact(&mut got).await.expect("read back");
        assert_eq!(&got, b"an answer");
    }

    /// Two connections must not share a binding value — C-0, and the row that
    /// would catch a certificate or a key exchange cached one step too far.
    #[tokio::test]
    async fn two_connections_do_not_share_a_binding_value() {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let (ar, aw) = tokio::io::split(a);
            let (br, bw) = tokio::io::split(b);
            let server = tokio::spawn(async move { respond(Box::new(br), Box::new(bw)).await });
            let client = initiate(Box::new(ar), Box::new(aw)).await.expect("client");
            server.await.expect("join").expect("server");
            seen.push(client.binding);
        }
        assert_ne!(seen[0], seen[1], "C-0: fresh per connection");
    }

    /// ⛔ **A peer offering a different ALPN gets no channel** (§2). Driven by
    /// building a client that asks for something else and watching the
    /// handshake fail rather than fall through to a session.
    #[tokio::test]
    async fn a_different_alpn_ends_the_connection() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);

        let server = tokio::spawn(async move { respond(Box::new(br), Box::new(bw)).await });

        let mut config = client_config().expect("config");
        config.alpn_protocols = vec![b"something-else/1".to_vec()];
        let name = ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into());
        let dialed = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, JoinedStream::new(Box::new(ar), Box::new(aw)))
            .await;

        assert!(
            dialed.is_err(),
            "§4.2: an absent or different ALPN ends the connection"
        );
        assert!(
            server.await.expect("join").is_err(),
            "and the responder does not hand up a session either"
        );
    }
}

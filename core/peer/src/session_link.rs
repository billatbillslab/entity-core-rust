//! The seam between §4.0's session layer and §1.6's frame stream.
//!
//! `core/session` is a leaf: bytes in, bytes out, no I/O (`AGENTS.md`). This
//! module is the only place that gives it a socket. It carries two things and
//! nothing else:
//!
//! 1. **The key exchange** — [`initiate`] and [`respond`] drive §4.0's two
//!    flights over a transport's raw halves and return the established
//!    [`Session`] plus the halves re-wrapped.
//! 2. **The stream adapter** — [`SessionReader`] and [`SessionWriter`] are
//!    `AsyncRead`/`AsyncWrite` over the session's transport messages, so
//!    `read_frame`/`write_frame` work **unchanged** above them.
//!
//! ⭐ **The adapter is why the flow inversion is not a rewrite of every
//! transport.** §4.0's `DATA` body is *"bytes of the §1.6 frame stream"* — a
//! byte stream, not a frame-per-message mapping — so the session is a
//! transformation of the stream and belongs at the stream's type, not at the
//! frame loop. Every transport above (`tcp`, `websocket`, `memory`, the punch
//! and relay wrappers) reaches the session through its `AsyncRead + AsyncWrite`
//! and needs no change.
//!
//! ⚠ **WebSocket message boundaries carry no meaning** (§4.0), and this is the
//! reason the adapter reads `len16` itself rather than trusting a read to land
//! on a message: *"the session's input is their concatenation in order, every
//! element carries its own `len16`, and a receiver reassembles by it."* The
//! reader below accumulates across reads for exactly that.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use entity_session::{
    offer, prologue, Handshake, MessageType, Session, M1_LEN, M2_LEN, MAX_BODY, MIN_CIPHERTEXT,
    RESPONDER_CONTINUE, RESPONDER_NO_SUITE,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::PeerError;

/// The largest offer §4.0 admits: `"ECS" 0x01 ‖ n ‖ 16 × (1 ‖ 64 bytes)`.
const MAX_OFFER: usize = 4 + 1 + 16 * (1 + 64);

/// A reader half whose input is the session's `DATA` bodies, concatenated.
pub struct SessionReader {
    inner: Box<dyn AsyncRead + Unpin + Send>,
    session: Arc<Mutex<Session>>,
    /// The `len16 ‖ ciphertext` being accumulated. Held across polls because a
    /// transport read may land anywhere (§4.0).
    raw: Vec<u8>,
    /// Plaintext from opened `DATA` bodies, and how much of it the caller has.
    plain: Vec<u8>,
    plain_at: usize,
    /// Set when the other end's `CLOSE` has been opened: this direction is over
    /// and every later read is EOF (§4.0 step 3).
    recv_closed: bool,
}

/// A writer half that seals what is written to it into `DATA` messages.
pub struct SessionWriter {
    inner: Box<dyn AsyncWrite + Unpin + Send>,
    session: Arc<Mutex<Session>>,
    /// A sealed message being flushed, and how much of it has reached the
    /// transport. ⛔ **Sealing commits a nonce**, so once a message is here it
    /// MUST be written: §4.0's nonce *"is the count of messages in that
    /// direction from zero"* and skipping one desynchronises the direction
    /// permanently.
    out: Vec<u8>,
    out_at: usize,
    /// The plaintext length to report to the caller when `out` drains.
    owed: usize,
}

impl SessionReader {
    /// The session's binding `h` (§4.0) — what a §4.6 proof signs.
    pub fn binding(&self) -> [u8; 32] {
        *self.session.lock().expect("session lock").binding()
    }
}

impl SessionWriter {
    /// The session's binding `h` (§4.0).
    pub fn binding(&self) -> [u8; 32] {
        *self.session.lock().expect("session lock").binding()
    }

    /// The raw transport beneath the session — **for driving a forgery at the
    /// session layer, and nothing else.**
    ///
    /// ⚠ `#[doc(hidden)]`, so it is outside this repo's public surface
    /// (`AGENTS.md`). A negative row for §4.0's *"a message that fails to
    /// decrypt … ends the session with no byte sent"* has to put bytes on the
    /// wire that the session did not seal, and there is no honest way to do
    /// that through `AsyncWrite` — every write through it is authenticated by
    /// construction, which is the point.
    #[doc(hidden)]
    pub fn raw_transport(&mut self) -> &mut (dyn AsyncWrite + Unpin + Send) {
        &mut *self.inner
    }

    /// Send this direction's `CLOSE` (§4.0 step 2).
    ///
    /// ⚠ **This closes THIS direction only.** The transport is *ended* only
    /// after a peer has sent and received one; ended otherwise it was
    /// truncated, and outstanding requests fail `connection_broken` (§6.12).
    pub async fn send_close(&mut self) -> io::Result<()> {
        self.flush().await?;
        let sealed = {
            let mut s = self.session.lock().expect("session lock");
            if s.send_closed() || s.is_dead() {
                return Ok(());
            }
            s.seal(MessageType::Close, &[])
                .map_err(|e| io::Error::other(e.to_string()))?
        };
        self.inner.write_all(&sealed).await?;
        self.inner.flush().await
    }
}

impl AsyncRead for SessionReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // (1) Serve what is already open.
            if self.plain_at < self.plain.len() {
                let me = &mut *self;
                let n = buf.remaining().min(me.plain.len() - me.plain_at);
                buf.put_slice(&me.plain[me.plain_at..me.plain_at + n]);
                me.plain_at += n;
                return Poll::Ready(Ok(()));
            }
            // (2) The other end's `CLOSE` is EOF for this half.
            if self.recv_closed {
                return Poll::Ready(Ok(()));
            }

            // (3) Accumulate `len16`, then the ciphertext it names.
            let want = if self.raw.len() < 2 {
                2
            } else {
                2 + u16::from_be_bytes([self.raw[0], self.raw[1]]) as usize
            };
            // §4.0 bounds a ciphertext at 17–65,535; a shorter one is terminal
            // and `Session::open` is the authority, so the length is checked
            // there rather than re-judged here. What this guard owes is only
            // that the read below asks for a sane amount.
            if want > 2 + u16::MAX as usize {
                return Poll::Ready(Err(io::Error::other(
                    "a transport message length past the §4.0 bound",
                )));
            }

            let me = &mut *self;
            let at = me.raw.len();
            me.raw.resize(want, 0);
            let mut sub = ReadBuf::new(&mut me.raw[at..]);
            let poll = Pin::new(&mut me.inner).poll_read(cx, &mut sub);
            let got = sub.filled().len();
            me.raw.truncate(at + got);
            match poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) if got == 0 => {
                    // Transport EOF. At a message boundary this is §4.0 step
                    // 4's **truncated** transport — the session never received
                    // a `CLOSE` — and mid-message it is the same fact with
                    // fewer bytes. Reported as EOF either way: the frame layer
                    // above already distinguishes a clean boundary from a
                    // truncated frame, and inventing a session-layer answer
                    // here would be a byte sent on a session that is over.
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(())) => {}
            }
            // ⛔ **Re-derive `want` after the read, and do NOT reuse the value
            // from before it.** The first pass asks for 2 bytes — the `len16`
            // — and on getting them `raw.len() == want` is true while the
            // *message* has not started. Comparing against the stale `want`
            // handed `open` an empty ciphertext, which §4.0 kills the session
            // for (*"outside 17-65,535"*), and the symptom was every
            // session-bearing test failing at the responder's first frame.
            if me.raw.len() < 2 {
                continue;
            }
            let want = 2 + u16::from_be_bytes([me.raw[0], me.raw[1]]) as usize;
            if me.raw.len() < want {
                continue;
            }

            // (4) A whole message. Open it.
            let opened = {
                let mut s = me.session.lock().expect("session lock");
                s.open(&me.raw[2..])
            };
            me.raw.clear();
            match opened {
                Ok((MessageType::Data, body)) => {
                    // An empty `DATA` body is well-formed (§4.0) and carries no
                    // stream bytes — loop rather than returning a 0-length read,
                    // which `AsyncRead` callers read as EOF.
                    me.plain = body;
                    me.plain_at = 0;
                }
                Ok((MessageType::Close, _)) => me.recv_closed = true,
                // ⛔ *"Nothing the receiver could send would be authenticated
                // as an answer"* (§4.0) — so the session ends and no byte goes
                // out. `Session::open` has already killed it.
                Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            }
        }
    }
}

impl AsyncWrite for SessionWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            // (1) Drain a sealed message first — see `out`'s note on why it
            // cannot be abandoned.
            if self.out_at < self.out.len() {
                let me = &mut *self;
                match Pin::new(&mut me.inner).poll_write(cx, &me.out[me.out_at..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)))
                    }
                    Poll::Ready(Ok(n)) => me.out_at += n,
                }
                continue;
            }
            if self.owed > 0 {
                let me = &mut *self;
                let n = std::mem::take(&mut me.owed);
                me.out.clear();
                me.out_at = 0;
                return Poll::Ready(Ok(n));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }

            // (2) Seal one message. ⚠ **At most `MAX_BODY`** — §4.0 caps a
            // transport message, and a frame larger than that becomes several
            // `DATA` messages, which is exactly what *"bytes of the §1.6 frame
            // stream"* licenses.
            let take = buf.len().min(MAX_BODY);
            let me = &mut *self;
            let sealed = {
                let mut s = me.session.lock().expect("session lock");
                s.seal(MessageType::Data, &buf[..take])
            };
            match sealed {
                Ok(bytes) => {
                    me.out = bytes;
                    me.out_at = 0;
                    me.owed = take;
                }
                Err(e) => return Poll::Ready(Err(io::Error::other(e.to_string()))),
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let me = &mut *self;
            match Pin::new(&mut me.inner).poll_write(cx, &me.out[me.out_at..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)))
                }
                Poll::Ready(Ok(n)) => me.out_at += n,
            }
        }
        let me = &mut *self;
        me.out.clear();
        me.out_at = 0;
        me.owed = 0;
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Drains, and does NOT send `CLOSE`: §4.0's close is a two-step the
        // peer layer owns (stop admitting, then send once nothing is
        // outstanding), and a shutdown on drop has no way to know the first
        // step happened. `send_close` is the explicit door.
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// What a completed key exchange hands back: the session's halves and its
/// binding.
pub struct SessionLink {
    pub reader: SessionReader,
    pub writer: SessionWriter,
    /// The session's binding `h` (§4.0) — the only channel-binding value, and
    /// what §4.6's proofs sign. Copied out here so the handshake code above
    /// never reaches through a lock for it.
    pub binding: [u8; 32],
}

fn wrap(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    session: Session,
) -> SessionLink {
    let binding = *session.binding();
    let session = Arc::new(Mutex::new(session));
    SessionLink {
        reader: SessionReader {
            inner: reader,
            session: Arc::clone(&session),
            raw: Vec::with_capacity(2 + MIN_CIPHERTEXT),
            plain: Vec::new(),
            plain_at: 0,
            recv_closed: false,
        },
        writer: SessionWriter {
            inner: writer,
            session,
            out: Vec::new(),
            out_at: 0,
            owed: 0,
        },
        binding,
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> PeerError {
    PeerError::ConnectionError(format!("session {}: {}", what, e))
}

/// Drive §4.0's **initiator** flights over a transport's raw halves.
///
/// ⛔ **Every failure here closes with no byte** (§4.0): there is no key under
/// which an answer could be authenticated, and the initiator *"processes all of
/// `M2` and aborts on any failure"*.
///
/// ⚠ **This peer offers one suite, so it can never honour a retry.** A retry
/// byte `k` names `offer[k]` for `k ≥ 1` and our offer has one name, so any
/// retry is *"a `k` it did not offer"* and is an abort. That is not a
/// limitation to fix: §4.0 says a peer *"never narrows or reorders its offer"*,
/// so the offer is a constant and the retry arm is unreachable by construction
/// rather than by policy.
pub async fn initiate(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    mut writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<SessionLink, PeerError> {
    let offer_bytes = offer::ours();
    let mut hs =
        Handshake::initiator(&prologue(&offer_bytes, None)).map_err(|e| failed("key", e))?;
    let m1 = hs.write_message().map_err(|e| failed("M1", e))?;

    // One write: the offer and `len16(M1) ‖ M1` are flight 1.
    let mut flight = Vec::with_capacity(offer_bytes.len() + 2 + m1.len());
    flight.extend_from_slice(&offer_bytes);
    flight.extend_from_slice(&(m1.len() as u16).to_be_bytes());
    flight.extend_from_slice(&m1);
    writer
        .write_all(&flight)
        .await
        .map_err(|e| failed("flight 1 write", e))?;
    writer.flush().await.map_err(|e| failed("flush", e))?;

    // Flight 2's first byte says which arm this is.
    let mut lead = [0u8; 1];
    reader
        .read_exact(&mut lead)
        .await
        .map_err(|e| failed("flight 2 lead", e))?;
    match lead[0] {
        RESPONDER_CONTINUE => {}
        RESPONDER_NO_SUITE => {
            return Err(PeerError::ConnectionError(
                "the responder supports no suite we offer (§4.0 0xFF)".into(),
            ))
        }
        k => {
            return Err(PeerError::ConnectionError(format!(
                "the responder answered {:#04x}: a retry naming a suite we did not offer (§4.0)",
                k
            )))
        }
    }

    let mut len = [0u8; 2];
    reader
        .read_exact(&mut len)
        .await
        .map_err(|e| failed("M2 length", e))?;
    let m2_len = u16::from_be_bytes(len) as usize;
    // §4.0: *"`M2` exactly 1,152. A peer aborts on any other length."*
    // Checked here rather than only in `read_message`, because the allocation
    // is this side of the call.
    if m2_len != M2_LEN {
        return Err(PeerError::ConnectionError(format!(
            "M2 is {} bytes, not {} (§4.0)",
            m2_len, M2_LEN
        )));
    }
    let mut m2 = vec![0u8; m2_len];
    reader
        .read_exact(&mut m2)
        .await
        .map_err(|e| failed("M2", e))?;
    hs.read_message(&m2).map_err(|e| failed("M2 process", e))?;
    let session = hs.into_session().map_err(|e| failed("split", e))?;
    Ok(wrap(reader, writer, session))
}

/// A dialled session plus the responder's first frame — what a probe needs
/// before it can send anything.
pub struct DialedSession {
    pub reader: SessionReader,
    pub writer: SessionWriter,
    pub binding: [u8; 32],
    /// The responder's first frame (§4.1), decoded. ⚠ **Not verified** — this
    /// helper exists so a probe can reach the `authenticate` surface, and a
    /// probe that wants §4.7's checks calls
    /// `Connection::verify_responder_first_frame` itself.
    pub first_frame: entity_entity::Envelope,
}

/// Dial one connection, complete §4.0's exchange, and read the responder's
/// first frame.
///
/// ⭐ **This exists because `.26` made "write a frame at a fresh listener" a
/// three-step operation, and every handshake probe in this tree was the
/// one-step version.** A test that still writes its first frame straight at the
/// socket is now sending `authenticate`-shaped CBOR where the responder expects
/// `"ECS" 0x01`, and the refusal it measures is `CH-R6`'s four-byte check rather
/// than the row it was written for. Reaching the connect surface at all now
/// requires: run the exchange, read the first frame, *then* send. One helper, so
/// a probe reads as the row it is.
pub async fn dial_session(conn: crate::transport::Connection) -> Result<DialedSession, PeerError> {
    let link = initiate(conn.reader, conn.writer).await?;
    let SessionLink {
        mut reader,
        writer,
        binding,
    } = link;
    let bytes = entity_wire::read_frame(&mut reader, entity_wire::DEFAULT_MAX_FRAME_SIZE)
        .await
        .map_err(|e| failed("first frame read", e))?;
    let first_frame = entity_wire::decode_envelope(&bytes).map_err(|e| failed("first frame", e))?;
    Ok(DialedSession {
        reader,
        writer,
        binding,
        first_frame,
    })
}

/// Drive §4.0's **responder** flights over a transport's raw halves.
///
/// ⛔ **A malformed flight 1 is closed with no byte** (§4.0) — wrong prefix, `n`
/// outside 1–16, a bad or duplicate name, a truncated offer, or an `M1` of the
/// wrong length under a supported `offer[0]`.
pub async fn respond(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    mut writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<SessionLink, PeerError> {
    // The offer's length is only knowable by parsing it, so it is read
    // incrementally — never over-read, because `len16(M1)` follows it on the
    // same stream.
    let mut offer_bytes = vec![0u8; 5];
    reader
        .read_exact(&mut offer_bytes)
        .await
        .map_err(|e| failed("offer head", e))?;
    if offer_bytes[..4] != entity_session::OFFER_PREFIX {
        return Err(PeerError::ConnectionError(
            "not an \"ECS\" 0x01 stream: refused at its first byte (§4.0)".into(),
        ));
    }
    let n = offer_bytes[4] as usize;
    if !(1..=16).contains(&n) {
        return Err(PeerError::ConnectionError(
            "the offer's n is outside 1-16 (§4.0)".into(),
        ));
    }
    for _ in 0..n {
        let mut len = [0u8; 1];
        reader
            .read_exact(&mut len)
            .await
            .map_err(|e| failed("offer name length", e))?;
        let mut name = vec![0u8; len[0] as usize];
        reader
            .read_exact(&mut name)
            .await
            .map_err(|e| failed("offer name", e))?;
        offer_bytes.push(len[0]);
        offer_bytes.extend_from_slice(&name);
        debug_assert!(offer_bytes.len() <= MAX_OFFER);
    }
    // Parsed from the bytes as received, which is also what enters the
    // prologue: §4.0's *"offer = as sent"*, and re-encoding a parsed offer
    // would be a second encoder on a value both peers must agree on
    // byte-for-byte.
    let parsed = offer::parse(&offer_bytes).map_err(|e| failed("offer", e))?;
    let selected = offer::select(&parsed);

    let mut len = [0u8; 2];
    reader
        .read_exact(&mut len)
        .await
        .map_err(|e| failed("M1 length", e))?;
    let m1_len = u16::from_be_bytes(len) as usize;

    let Some(k) = selected else {
        // *"or 0xFF, then close — no offered suite is supported."* The `M1` is
        // skipped by its `len16` first, so the byte is answered on a stream
        // whose position both ends agree about.
        let mut skip = vec![0u8; m1_len];
        let _ = reader.read_exact(&mut skip).await;
        let _ = writer.write_all(&[RESPONDER_NO_SUITE]).await;
        let _ = writer.flush().await;
        return Err(PeerError::ConnectionError(
            "no offered suite is supported (§4.0 0xFF)".into(),
        ));
    };

    // `k == 0` is the continue arm. A `k ≥ 1` means our mandatory suite was
    // offered behind one we do not support, which §4.0 answers with a retry
    // under `offer[k]` and a fresh `M1′`.
    let retry = if k == 0 { None } else { Some(k as u8) };
    if let Some(k) = retry {
        let mut skip = vec![0u8; m1_len];
        reader
            .read_exact(&mut skip)
            .await
            .map_err(|e| failed("M1 skip", e))?;
        writer
            .write_all(&[k])
            .await
            .map_err(|e| failed("retry write", e))?;
        writer.flush().await.map_err(|e| failed("flush", e))?;
        reader
            .read_exact(&mut len)
            .await
            .map_err(|e| failed("M1' length", e))?;
        let m1p_len = u16::from_be_bytes(len) as usize;
        if m1p_len != M1_LEN {
            return Err(PeerError::ConnectionError(format!(
                "M1' is {} bytes, not {} (§4.0)",
                m1p_len, M1_LEN
            )));
        }
        let hs =
            Handshake::responder(&prologue(&offer_bytes, Some(k))).map_err(|e| failed("key", e))?;
        let mut m1 = vec![0u8; m1p_len];
        reader
            .read_exact(&mut m1)
            .await
            .map_err(|e| failed("M1'", e))?;
        return finish_responder(reader, writer, hs, &m1).await;
    }

    if m1_len != M1_LEN {
        return Err(PeerError::ConnectionError(format!(
            "M1 is {} bytes, not {} (§4.0)",
            m1_len, M1_LEN
        )));
    }
    let hs = Handshake::responder(&prologue(&offer_bytes, None)).map_err(|e| failed("key", e))?;
    let mut m1 = vec![0u8; m1_len];
    reader
        .read_exact(&mut m1)
        .await
        .map_err(|e| failed("M1", e))?;
    finish_responder(reader, writer, hs, &m1).await
}

/// `M1` in, `0x00 ‖ len16(M2) ‖ M2` out, `Split()`.
async fn finish_responder(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    mut writer: Box<dyn AsyncWrite + Unpin + Send>,
    mut hs: Handshake,
    m1: &[u8],
) -> Result<SessionLink, PeerError> {
    hs.read_message(m1).map_err(|e| failed("M1 process", e))?;
    let m2 = hs.write_message().map_err(|e| failed("M2", e))?;
    let mut flight = Vec::with_capacity(3 + m2.len());
    flight.push(RESPONDER_CONTINUE);
    flight.extend_from_slice(&(m2.len() as u16).to_be_bytes());
    flight.extend_from_slice(&m2);
    writer
        .write_all(&flight)
        .await
        .map_err(|e| failed("flight 2 write", e))?;
    writer.flush().await.map_err(|e| failed("flush", e))?;
    let session = hs.into_session().map_err(|e| failed("split", e))?;
    Ok(wrap(reader, writer, session))
}

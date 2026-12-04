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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use entity_session::{
    offer, prologue, Handshake, MessageType, Session, M1_LEN, M2_LEN, MIN_CIPHERTEXT,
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
    ///
    /// ⛔ **SHARED, BECAUSE §4.0 STEP 3 IS A QUESTION ASKED ABOVE THE READER
    /// `[MUST]`.** *"Over a secure binding it was sent by the other end (C-2),
    /// so each of the receiver's requests outstanding on that session was **not
    /// admitted**"*, whereas a direction that ended **without** a `CLOSE` was
    /// *"truncated, and outstanding requests fail as `connection_broken`
    /// (§6.12), outcome unknown."*
    ///
    /// ⚠ **This was a plain `bool` and the two cases were therefore ONE
    /// observable.** `poll_read` returns `Ok(0)` for both, which is exactly
    /// right at the `AsyncRead` contract — inventing a session-layer error
    /// would be a byte sent on a session that is over — but it left the fact
    /// trapped in a field the reader task owns. A caller then learned
    /// *outcome unknown* for every clean close, which is the weaker of the two
    /// answers and the one §4.0's *What a caller learns* says it must not get.
    recv_closed: Arc<AtomicBool>,
    /// Plaintext the binding beneath holds and this reader has not yet taken
    /// — rustls's, under `tls13`; `None` where the binding holds nothing
    /// (`ecs`, `plain`). Read only for §4.10(g)'s count
    /// ([`Self::held_past_read`]).
    held_below: Option<Arc<AtomicUsize>>,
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

    /// How many transport messages this direction has **received** (§4.0: *"the
    /// count of messages in that direction from zero"*).
    ///
    /// ⭐ **Exposed because it is the only observable that distinguishes a
    /// correct body-split from a wasteful one.** A writer that splits a frame
    /// on the wrong binding's body bound still delivers every byte in order, so
    /// a payload comparison cannot see it — only the message count can. That
    /// gap was found by mutation, not by reading:
    /// `a_frame_past_one_transport_message_is_split_on_this_binding_s_bound`
    /// was green with the `ecs` constant hard-coded over `plain`.
    pub fn message_count(&self) -> u64 {
        self.session.lock().expect("session lock").counters().1
    }

    /// Input read off the transport and not yet handed to the caller: the
    /// opened body still unread, a partial next message, and what the binding
    /// beneath holds.
    ///
    /// ⭐ **At an `authenticate`'s end this is exactly what the unit carrying
    /// its last byte carries after it** (DRAFT 6 §4.10(g)), because this reader
    /// asks for one transport message at a time and only when the frame above
    /// still wants bytes — so `raw read − this` is (g)'s count
    /// (`preauth::counted_through_the_authenticate`).
    pub(crate) fn held_past_read(&self) -> u64 {
        let below = self
            .held_below
            .as_ref()
            .map_or(0, |h| h.load(Ordering::Acquire));
        ((self.plain.len() - self.plain_at) + self.raw.len() + below) as u64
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
            if self.recv_closed.load(Ordering::Acquire) {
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
                Ok((MessageType::Close, _)) => me.recv_closed.store(true, Ordering::Release),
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

            // (2) Seal one message. ⚠ **At most this binding's body bound** —
            // §4.0 caps a transport message, and a frame larger than that
            // becomes several `DATA` messages, which is exactly what *"bytes of
            // the §1.6 frame stream"* licenses.
            //
            // ⛔ **Read the bound off the SESSION, not from `MAX_BODY`.** The
            // two differ by the 16-byte tag `ecs` carries and `plain`/`tls13`
            // do not, and the bound is taken under the same lock as the `seal`
            // that enforces it — a bound read from one binding and applied to
            // another is how a `seal` starts refusing a body this writer just
            // decided was legal.
            let me = &mut *self;
            let sealed = {
                let mut s = me.session.lock().expect("session lock");
                let take = buf.len().min(s.max_body());
                s.seal(MessageType::Data, &buf[..take]).map(|b| (b, take))
            };
            match sealed {
                Ok((bytes, take)) => {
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

/// What a completed key exchange hands back: the session's halves, its binding,
/// and the name of the binding they came from.
pub struct SessionLink {
    pub reader: SessionReader,
    pub writer: SessionWriter,
    /// The session's binding value (§4.0) — the only channel-binding value, and
    /// what §4.6's proofs sign. Copied out here so the handshake code above
    /// never reaches through a lock for it.
    ///
    /// ⚠ **Each binding computes it differently and the core never cares
    /// how:** `ecs`'s is the final handshake hash, `plain`'s is
    /// `SHA-256(label ‖ r_i ‖ r_r)`, `tls13`'s is the RFC 9266 exporter.
    pub binding: [u8; 32],
    /// **The registered name of the binding this session ran over** (§4.0a) —
    /// `ecs`, `plain` or `tls13`.
    ///
    /// ⛔ **Returned rather than assumed, because K-1 makes the name a signed
    /// claim.** The proof names its binding, so a responder that served
    /// `plain` and authored `channel: "ecs"` has signed a false statement and
    /// is refused by its own verifier. Carrying it out of the one function
    /// that knows which handshake actually ran is what makes that
    /// unrepresentable instead of a call site's discipline.
    pub channel: &'static str,
    /// ⛔ **§4.0 STEP 3's OBSERVABLE: did this direction end at a received
    /// `CLOSE`, or was it truncated?** Set once, by the reader, when a `CLOSE`
    /// message opens. Read by whoever owns the connection after the read half
    /// ends — see [`CloseDisposition::read`], which is the one place the
    /// binding's security is applied to it.
    ///
    /// Shared with the reader rather than returned by it, because the reader
    /// half is moved into a task and the question is asked after that task has
    /// exited.
    pub close_received: Arc<AtomicBool>,
}

/// ⛔ **WHAT A CALLER LEARNS WHEN A SESSION ENDS UNDER ITS REQUEST `[MUST]`**
/// (§4.0 *Close* (3) and (4), and *What a caller learns*; `0.8.3.27`).
///
/// > *"A request refused `503 session_closing`, or outstanding at the other
/// > end's `CLOSE` over a secure binding, was **not admitted**. After
/// > `connection_broken`, or at a `CLOSE` over a binding that is not secure,
/// > the outcome is **unknown**."*
///
/// ⭐ **Two facts, and conflating them is a correctness bug in the CALLER, not
/// a cosmetic one.** *Not admitted* licenses a plain resend; *unknown* does
/// not — §4.0 says an operation whose repetition matters *"is written to be
/// idempotent, or is sent with `once`"*, and a caller told *unknown* must take
/// that path. A peer that reports *unknown* for a clean close makes every
/// correct caller pay for a round it did not need; one that reports *not
/// admitted* for a truncation makes a caller **re-run work that may already
/// have happened**, which is the direction that loses data.
///
/// ⛔ **The binding decides, and this is one of the core's THREE places that
/// reads whether a binding is secure** (§4.0a: *"what a received `CLOSE`
/// proves"* is named there as the second of three). Over a binding that is
/// not secure anyone on the path can write a `CLOSE`, so it ends the direction
/// and proves nothing more — and the caller then learns *not admitted* only
/// from a signed `503 session_closing` naming its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseDisposition {
    /// A `CLOSE` arrived over a **secure** binding: every request of ours still
    /// outstanding on this session was **not admitted**.
    NotAdmitted,
    /// Truncated, or a `CLOSE` over a binding that is not secure: the outcome
    /// of an outstanding request is **unknown**.
    OutcomeUnknown,
}

impl CloseDisposition {
    /// Apply §4.0 step 3 to a finished direction.
    ///
    /// ⚠ **The `is_secure` call is the whole rule, and passing the wrong name
    /// here is the silent-overclaim direction** — a session that actually ran
    /// `plain` would report `NotAdmitted` for a `CLOSE` anyone could have
    /// written. The name is read off the link that ran, never defaulted: the
    /// same discipline K-1 puts on the proof.
    pub fn read(close_received: bool, channel: &str) -> Self {
        if close_received && entity_protocol::channel::is_secure(channel) {
            Self::NotAdmitted
        } else {
            Self::OutcomeUnknown
        }
    }

    /// The §6.12 code a caller-facing error carries for this disposition.
    ///
    /// `connection_broken` is §3.3's 503 row for *outcome unknown*. There is no
    /// code for *not admitted* reached this way — §4.0 gives the caller the
    /// FACT, and the only coded form of it is a `503 session_closing` the other
    /// end signed, which by definition did not arrive here.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotAdmitted => "not_admitted",
            Self::OutcomeUnknown => "connection_broken",
        }
    }
}

fn wrap(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    session: Session,
    channel: &'static str,
) -> SessionLink {
    let binding = *session.binding();
    let session = Arc::new(Mutex::new(session));
    let recv_closed = Arc::new(AtomicBool::new(false));
    SessionLink {
        reader: SessionReader {
            inner: reader,
            session: Arc::clone(&session),
            raw: Vec::with_capacity(2 + MIN_CIPHERTEXT),
            plain: Vec::new(),
            plain_at: 0,
            recv_closed: Arc::clone(&recv_closed),
            held_below: None,
        },
        writer: SessionWriter {
            inner: writer,
            session,
            out: Vec::new(),
            out_at: 0,
            owed: 0,
        },
        binding,
        channel,
        close_received: recv_closed,
    }
}

/// Split a dial address into **the binding it names** and the transport
/// address beneath it (§4.0a; `plain` §4 rule 1, `tls13` §2).
///
/// ⛔ **A binding is chosen by NAME, and this is where the name is read.**
/// *"A dialer speaks `plain` only to an address whose `channel` is
/// `"plain"`"*, and *"absent means `ecs`"* — so an address with no binding
/// scheme is an `ecs` address, never a "whatever the responder offers" one.
/// Same form go documents on `-accept-plain`/`-accept-tls13`:
/// `plain://host:port`, `tls13://host:port`.
///
/// ⛔ **There is no fallback edge out of this function** (`plain` §4 rule 2).
/// It maps one address to one binding; a dial that fails fails, and the caller
/// has nowhere to re-enter with a weaker one.
///
/// ⚠ **The binding scheme sits ABOVE the transport and implies TCP**, which is
/// the only form the cohort has agreed. `ws://` and `memory://` are `ecs`
/// addresses and are returned unchanged — a `plain+ws://` composition would be
/// protocol design, which is not ours to do (`AGENTS.md`).
pub fn split_dial_address(addr: &str) -> (&'static str, String) {
    if let Some(rest) = addr.strip_prefix("plain://") {
        return (
            entity_protocol::channel::CHANNEL_PLAIN,
            format!("tcp://{rest}"),
        );
    }
    if let Some(rest) = addr.strip_prefix("tls13://") {
        return (
            entity_protocol::channel::CHANNEL_TLS13,
            format!("tcp://{rest}"),
        );
    }
    (entity_protocol::channel::CHANNEL_ECS, addr.to_string())
}

/// Drive the initiator's side of **the binding `channel` names**.
///
/// ⛔ **An unregistered name is refused rather than defaulted to the floor.**
/// Silently dialling `ecs` for a name this peer does not know would turn a
/// typo in an address into a session on a different binding than the operator
/// asked for — and the proof would name `ecs` truthfully, so nothing
/// downstream could notice.
pub async fn initiate_on(
    channel: &str,
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<SessionLink, PeerError> {
    match channel {
        entity_protocol::channel::CHANNEL_ECS => initiate(reader, writer).await,
        entity_protocol::channel::CHANNEL_PLAIN => plain_initiate(reader, writer).await,
        #[cfg(all(feature = "tls13", not(target_arch = "wasm32")))]
        entity_protocol::channel::CHANNEL_TLS13 => crate::tls13::initiate(reader, writer).await,
        other => Err(PeerError::ConnectionError(format!(
            "no channel binding named {other:?} is built into this peer (§4.0a)"
        ))),
    }
}

/// Wrap halves whose binding is already established and whose transport
/// messages this layer does not protect — the door `tls13` comes through.
///
/// ⛔ **`plain` does NOT use this**, because `plain`'s handshake is in this
/// module and can call [`wrap`] directly. `tls13`'s is not: a TLS stack is I/O
/// and lives in `crate::tls13`, so it needs one narrow entry point rather than
/// `wrap`'s visibility.
///
/// ⚠ **cfg-gated with its one caller.** In a build without `tls13` (the wasm
/// lane) nothing reaches it, and an ungated `pub(crate)` here is dead code the
/// feature matrix refuses — which is the matrix working, not a nuisance.
#[cfg(all(feature = "tls13", not(target_arch = "wasm32")))]
pub(crate) fn wrap_len_framed(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    binding: [u8; 32],
    channel: &'static str,
    held_below: Option<Arc<AtomicUsize>>,
) -> SessionLink {
    let mut link = wrap(reader, writer, Session::len_framed(binding), channel);
    link.reader.held_below = held_below;
    link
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
    Ok(wrap(
        reader,
        writer,
        session,
        entity_protocol::channel::CHANNEL_ECS,
    ))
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
        channel: _,
        // A probe helper; §4.0 step 3's disposition is the live dial path's
        // business (`remote::perform_connect_with_dispatch`), not a row's.
        close_received: _,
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

/// Drive the `plain` binding's **initiator** opening (§4.4 §2).
///
/// ⛔ **A dialer reaches this only for an address that NAMED `plain`** (§4
/// rule 1), and **never because another binding failed** (rule 2). Both rules
/// are enforced at the dial site, which is the only place that can see an
/// address and a redial; this function is the bytes.
///
/// ⚠ **A responder that does not accept `plain` closes with no byte**, so the
/// honest failure here is a read that returns EOF having produced nothing —
/// reported as such rather than as a refusal, because there is no refusal: the
/// binding has no frame yet to carry a `status`/`code` pair.
pub async fn plain_initiate(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    mut writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<SessionLink, PeerError> {
    let (open, ri) = entity_session::plain::open_initiator();
    writer
        .write_all(&open)
        .await
        .map_err(|e| failed("plain open write", e))?;
    writer.flush().await.map_err(|e| failed("flush", e))?;

    let mut answer = [0u8; 1 + entity_session::plain::PLAIN_RANDOM_LEN];
    reader
        .read_exact(&mut answer)
        .await
        .map_err(|e| failed("plain answer", e))?;
    let rr = entity_session::plain::read_answer(&answer).map_err(|e| failed("plain answer", e))?;
    let binding = entity_session::plain::binding_value(&ri, &rr);
    Ok(wrap(
        reader,
        writer,
        Session::len_framed(binding),
        entity_protocol::channel::CHANNEL_PLAIN,
    ))
}

/// The `plain` responder's answer, with `"ECP" 0x01` **already consumed** by
/// [`respond_any`].
///
/// ⚠ **Taking the prefix as read is the point, not an accident of
/// refactoring.** §2 requires a responder to decide on the first bytes that fit
/// no binding it serves *without waiting for a whole opening*, so the
/// discriminator has to read before the binding's own driver does.
async fn plain_respond(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    mut writer: Box<dyn AsyncWrite + Unpin + Send>,
) -> Result<SessionLink, PeerError> {
    let mut ri = [0u8; entity_session::plain::PLAIN_RANDOM_LEN];
    reader
        .read_exact(&mut ri)
        .await
        .map_err(|e| failed("plain open", e))?;
    let (answer, rr) = entity_session::plain::answer_responder();
    writer
        .write_all(&answer)
        .await
        .map_err(|e| failed("plain answer write", e))?;
    writer.flush().await.map_err(|e| failed("flush", e))?;
    let binding = entity_session::plain::binding_value(&ri, &rr);
    Ok(wrap(
        reader,
        writer,
        Session::len_framed(binding),
        entity_protocol::channel::CHANNEL_PLAIN,
    ))
}

/// **What a listener serves** (§4.0a): `ecs` always, and each other binding
/// only because its operator said so.
///
/// ⛔ **`ecs` is not a field, and that is deliberate.** It is the floor —
/// *"every peer implements it"* (§5) — so there is no configuration under which
/// a listener declines it, and a `bool` here would invite one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Accepting {
    /// Answer an `"ECP"` opening (§4.4 rule 3). ⚠ **Default `false`:** `plain`
    /// has no confidentiality, and *"publishing a `plain` address is that
    /// responder's consent"* — which a default cannot give on its behalf.
    pub plain: bool,
    /// Answer a TLS `ClientHello` (§4.2). Default `false` **here** while the
    /// peer layer's own default is `true`, matching go's `-accept-tls13`: this
    /// struct is the mechanism and the peer's config is the policy, and a
    /// secure binding being on by default is a policy statement.
    pub tls13: bool,
}

impl Accepting {
    /// Serve the floor and nothing else — what a listener does when its
    /// operator named no other binding.
    pub fn ecs_only() -> Self {
        Self::default()
    }
}

/// Answer whichever registered binding the first bytes open — **the listener's
/// one door** (§4.0a; `plain` §2).
///
/// ⭐ **Three bindings, one port, decided inside three bytes.** `0x16` is a TLS
/// record, and `"ECS"` and `"ECP"` differ at the third byte, so a listener never
/// has to guess and never has to be told out of band which binding a dialer
/// will speak. The bytes it has already read are handed back to the chosen
/// binding's driver, which then reads its first flight whole.
///
/// ⛔ **Anything that fits no binding this listener serves is closed with NO
/// BYTE** — including a binding this peer implements but its operator did not
/// enable. There is nothing yet that could carry a refusal: no session, no
/// frame, no `request_id`. ⚠ **So "closed with no byte" is the conformant
/// answer and an empty reply is not evidence of a defect** — §4.4 rule 3's
/// check drives exactly this.
pub async fn respond_any(
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    accepting: Accepting,
) -> Result<SessionLink, PeerError> {
    respond_any_counted(
        reader,
        writer,
        accepting,
        crate::preauth::PreauthGauge::inert(),
    )
    .await
}

/// [`respond_any`] for a responder that judges §4.10(g): `gauge` is the one its
/// raw reader counts into, and while it is armed a `tls13` responder reads one
/// TLS record at a time (DRAFT 6: the unit `tls13` reads whole).
pub(crate) async fn respond_any_counted(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    accepting: Accepting,
    #[cfg_attr(
        not(all(feature = "tls13", not(target_arch = "wasm32"))),
        allow(unused_variables)
    )]
    gauge: Arc<crate::preauth::PreauthGauge>,
) -> Result<SessionLink, PeerError> {
    let mut head = [0u8; 3];
    reader
        .read_exact(&mut head)
        .await
        .map_err(|e| failed("the first bytes of a channel opening", e))?;

    // `"ECS"`/`"ECP"` share two bytes, so the third is the discriminator and
    // the fourth (the version) belongs to the binding, not to this decision.
    #[cfg(all(feature = "tls13", not(target_arch = "wasm32")))]
    const TLS_HANDSHAKE_RECORD: u8 = 0x16;
    let ecs = &entity_session::OFFER_PREFIX[..3];
    let plain = &entity_session::plain::PLAIN_PREFIX[..3];

    // ⚠ **A build without the `tls13` feature has no arm here, and that is
    // visible rather than silent:** a `ClientHello` falls through to the
    // catch-all and is closed with no byte, naming the bytes it arrived as. The
    // feature is in `default`, and the one lane that turns it off is `make
    // wasm`, where no `tls13` listener exists to reach.
    #[cfg(all(feature = "tls13", not(target_arch = "wasm32")))]
    if head[0] == TLS_HANDSHAKE_RECORD && accepting.tls13 {
        return crate::tls13::respond_bounded(replay(head.to_vec(), reader), writer, gauge).await;
    }
    if head == *ecs {
        return respond(replay(head.to_vec(), reader), writer).await;
    }
    if head == *plain && accepting.plain {
        // The version byte is `plain`'s, so it is checked here rather than in
        // `plain_respond`: a `"ECP" 0x02` is a binding this peer does not
        // serve, and it gets rule 3's answer — no byte.
        let mut version = [0u8; 1];
        reader
            .read_exact(&mut version)
            .await
            .map_err(|e| failed("plain version", e))?;
        if version[0] != entity_session::plain::PLAIN_PREFIX[3] {
            return Err(PeerError::ConnectionError(format!(
                "a plain opening at version {:#04x}, not 0x01 (§4.4): closed with no byte",
                version[0]
            )));
        }
        return plain_respond(reader, writer).await;
    }
    Err(PeerError::ConnectionError(format!(
        "the first bytes {:02x?} open no binding this responder serves (§4.0a): closed with no byte",
        head
    )))
}

/// Put bytes already read back in front of a reader, so the binding's own
/// driver reads its first flight whole.
fn replay(
    head: Vec<u8>,
    rest: Box<dyn AsyncRead + Unpin + Send>,
) -> Box<dyn AsyncRead + Unpin + Send> {
    Box::new(std::io::Cursor::new(head).chain(rest))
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
    Ok(wrap(
        reader,
        writer,
        session,
        entity_protocol::channel::CHANNEL_ECS,
    ))
}

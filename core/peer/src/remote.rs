//! Outbound connections and remote execute.
//!
//! Provides client-side connection management: resolve transport address from tree,
//! connect via configured transport, perform hello/authenticate handshake, send
//! authenticated EXECUTE, and cache connections for reuse.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entity_crypto::IdentityKeypair;
use entity_entity::{Entity, EntityUri, Envelope};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};
use entity_wire::{
    decode_envelope, encode_envelope, read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::oneshot;

use crate::transport::Connector;
use crate::PeerError;

// ---------------------------------------------------------------------------
// Platform shims for the multiplexed reader task (Class G / F-WB28).
// Both targets: the task is `future::abortable`, aborted on Drop (K-75).
// Native: tokio::spawn + tokio::time::timeout.
// WASM:  wasm_bindgen_futures::spawn_local + gloo_timers TimeoutFuture for
//        per-request deadlines.
// ---------------------------------------------------------------------------

/// ⛔ **ONE STOP, BOTH TARGETS** (K-75, `entity-browser-rust`
/// `ROUTING-2026-11-30-b-entity-core-rust-K-75-ON-WASM-AN-EVICTED-CONNECTION-IS-NEVER-CLOSED`).
/// The reader task holds the read half AND a clone of the write half (it
/// answers §5.1 pings), so it is what keeps a transport open. On wasm this was
/// `()` — "the loop ends at stream EOF" — but the far end sends no EOF to a
/// socket we never close, so an evicted connection kept its WebSocket and its
/// task for the life of the page: 199 sockets to one peer, then the browser's
/// cap refused every new one. An `AbortHandle` is target-free, so the native
/// rows drive the same stop the browser relies on; only the spawner differs.
type ReaderTaskHandle = futures_util::future::AbortHandle;

#[cfg(not(target_arch = "wasm32"))]
fn spawn_reader_task<F>(f: F) -> ReaderTaskHandle
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let (task, handle) = futures_util::future::abortable(f);
    tokio::spawn(task);
    handle
}

#[cfg(target_arch = "wasm32")]
fn spawn_reader_task<F>(f: F) -> ReaderTaskHandle
where
    F: std::future::Future<Output = ()> + 'static,
{
    let (task, handle) = futures_util::future::abortable(f);
    wasm_bindgen_futures::spawn_local(async move {
        let _ = task.await;
    });
    handle
}

/// Await `fut` with a per-request deadline. Returns `Err(())` on timeout.
#[cfg(not(target_arch = "wasm32"))]
async fn request_timeout<T>(
    dur: Duration,
    fut: oneshot::Receiver<T>,
) -> Result<Result<T, oneshot::error::RecvError>, ()> {
    tokio::time::timeout(dur, fut).await.map_err(|_| ())
}

#[cfg(target_arch = "wasm32")]
async fn request_timeout<T>(
    dur: Duration,
    fut: oneshot::Receiver<T>,
) -> Result<Result<T, oneshot::error::RecvError>, ()> {
    use futures::future::{select, Either};
    let ms = dur.as_millis() as u32;
    let timer = gloo_timers::future::TimeoutFuture::new(ms);
    futures::pin_mut!(timer);
    futures::pin_mut!(fut);
    match select(timer, fut).await {
        Either::Left(_) => Err(()),
        Either::Right((res, _)) => Ok(res),
    }
}

/// Await `fut` until `deadline`. `Err(())` if the deadline passed first; the
/// future is dropped, which is how an abandoned dial releases its socket.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn until_deadline<F: std::future::Future>(
    deadline: web_time::Instant,
    fut: F,
) -> Result<F::Output, ()> {
    let left = deadline.saturating_duration_since(web_time::Instant::now());
    tokio::time::timeout(left, Box::pin(fut))
        .await
        .map_err(|_| ())
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn until_deadline<F: std::future::Future>(
    deadline: web_time::Instant,
    fut: F,
) -> Result<F::Output, ()> {
    use futures::future::{select, Either};
    let left = deadline.saturating_duration_since(web_time::Instant::now());
    let timer = gloo_timers::future::TimeoutFuture::new(left.as_millis() as u32);
    futures::pin_mut!(timer);
    let fut = Box::pin(fut);
    match select(timer, fut).await {
        Either::Left(_) => Err(()),
        Either::Right((out, _)) => Ok(out),
    }
}

/// Default per-request response deadline. Independent of
/// [`DEFAULT_ESTABLISH_TIMEOUT`]. Per-request, NOT per-connection — concurrent
/// requests on the same connection each have their own clock per V7 §6
/// transport-reentry contract point (c).
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The connection-establishment deadline: one dial — the transport connect
/// and the §4.0/§4.1/§4.6 handshake over it — ends by this, connected or
/// failed (`K-73`).
///
/// ⛔ **No spec clock names it, and a dial with none never ends.** A
/// counterpart that accepts the socket and never answers (a wedged peer, a
/// half-open relay) leaves `connect` or a handshake `read_frame` waiting
/// forever, and under §10.3 obligation 5's single-flight gate one stuck dial
/// is a stuck PEER: every later pool miss waits behind it. `entity-browser-rust`
/// measured 1,996 dispatches entering and none leaving over 50 minutes.
///
/// Every road that opens a connection reads it: the lazy `get_or_connect`
/// dial, the explicit `connect_and_pool`, the handshake after a §10.3
/// traversal (whose traversal carries its own budget), and the public
/// `perform_connect*` entry points. 10 s is far above an honest handshake
/// (two round trips after the transport opens) and well inside a caller's
/// [`DEFAULT_REQUEST_TIMEOUT`].
pub const DEFAULT_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// RemoteEndpoint — outbound-pool abstraction across stream + request/response
// transports (PROPOSAL-TRANSPORT-FAMILY-LIVE-REACHABILITY §7.3, R1).
// ---------------------------------------------------------------------------
//
// The `Connector` trait returns a `Connection { reader, writer }` —
// fits TCP / WS / Memory / MessagePort, all stream-style full-duplex
// transports. HTTP is request/response per POST (half-duplex per
// connection) and CANNOT be expressed as AsyncRead/AsyncWrite halves
// without lying about boundaries.
//
// `RemoteEndpoint` is the sibling abstraction at the *pool* layer:
// any outbound endpoint that's gone through the handshake and holds a
// connection-grant cap can implement it. The pool holds
// `Arc<dyn RemoteEndpoint>`, and `send_execute` takes `&dyn RemoteEndpoint`
// — both `RemoteConnection` (stream multiplexed) and `HttpConnection`
// (POST-per-request, future) fit.
//
// Trait design:
// - Accessors (`remote_peer_id`, `remote_identity_hash`, `capability`,
//   `auth_included`) expose what `send_execute` needs to build a signed
//   EXECUTE envelope.
// - `next_request_id()` lets each transport own its sequencing (the
//   multiplexed stream uses atomic-counter `req-N`; HTTP needs its own).
// - `dispatch_envelope(envelope)` is the transport primitive: "send
//   this envelope, return the parsed response." For the stream
//   transport it registers a pending oneshot, writes the frame, awaits.
//   For HTTP it does a POST round-trip.
// - `transport_type()` for diagnostics.
//
// Pinned-`Future`-as-return-type rather than `async fn in trait` so the
// trait stays object-safe across native (Send) and WASM (?Send) builds
// via the existing `async_trait` cfg pattern used elsewhere in this
// crate.

/// Boxed future returned by `RemoteEndpoint::dispatch_envelope`.
#[cfg(not(target_arch = "wasm32"))]
pub type DispatchFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<entity_protocol::ParsedResponse, PeerError>>
            + Send
            + 'a,
    >,
>;
#[cfg(target_arch = "wasm32")]
pub type DispatchFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<entity_protocol::ParsedResponse, PeerError>> + 'a>,
>;

/// Outbound endpoint trait — implemented by `RemoteConnection` (stream)
/// and `HttpConnection` (POST). Pool holds `Arc<dyn RemoteEndpoint>`.
///
/// `Send + Sync` are required on both native and WASM: the pool stores
/// `Arc<dyn _>` (Arc requires Sync on its contents to be Send) and
/// `RemoteConnection`/`HttpConnection` are both already Send+Sync by
/// construction (their underlying writers are `Box<dyn AsyncWrite +
/// Unpin + Send>` even on WASM; Mutex + Box give Sync). The
/// **futures returned by `dispatch_envelope`** are the only piece
/// that differs by platform — see [`DispatchFuture`].
pub trait RemoteEndpoint: Send + Sync {
    fn remote_peer_id(&self) -> &str;
    fn remote_identity_hash(&self) -> Hash;
    fn capability(&self) -> &Entity;
    /// The capability this endpoint may author an **originating** dispatch
    /// under, when the caller supplies no explicit `dispatch_cap`.
    ///
    /// `None` means *this endpoint holds no originating authority* — distinct
    /// from holding a bad one. Defaults to [`capability`](Self::capability),
    /// which is correct for a dialed endpoint: it carries the grant the remote
    /// issued to us.
    ///
    /// It is **not** correct for an acceptor. `InboundReentryEndpoint` holds the
    /// cap it *minted for the remote* — grantee = the counterpart — so the old
    /// blanket fallback authored requests under a capability that was never
    /// ours. The far side answers `401 unresolvable_grantee`, and supplying the
    /// missing identity would only turn that into `403 grantee_mismatch`;
    /// neither names the real condition, which is that nothing was ever granted
    /// to us. Returning `None` makes that failure local and named instead of a
    /// misleading authz status from a peer.
    ///
    /// See `docs/SPEC-AMBIGUITIES.md`, "§6.5 symmetric originate" — how an
    /// acceptor acquires originating authority is a genuine spec gap, and this
    /// method deliberately does not invent one.
    fn originating_capability(&self) -> Option<Entity> {
        Some(self.capability().clone())
    }
    /// Install an originating capability acquired *after* construction — the
    /// §6.5 reciprocal reentry grant (mutual minting) — **with its proof**: the
    /// granter identity and the granter's signature over it, which every
    /// wield carries (SIGNALING step 1, go `-20-e` §1, GR-20e-1). Default
    /// no-op: only an acceptor endpoint (`InboundReentryEndpoint`) has an
    /// authority slot to fill; a dialed endpoint already carries the grant the
    /// remote issued it.
    fn set_originating_capability(&self, _cap: Entity, _proof: HashMap<Hash, Entity>) {}
    /// The entities that prove [`originating_capability`](Self::originating_capability)
    /// when it is not the handshake's — `None` means *the handshake's
    /// [`auth_included`](Self::auth_included) is the proof*, which is every
    /// endpoint until a `connect:renew` lands on a dialed one.
    fn originating_included(&self) -> Option<HashMap<Hash, Entity>> {
        None
    }
    /// ⭐ Install a grant a `connect:renew` delivered, with its proof. `false`
    /// when this endpoint has no slot for one — the default, and every
    /// endpoint but a dialed [`RemoteConnection`].
    fn install_renewed_grant(&self, _cap: Entity, _included: HashMap<Hash, Entity>) -> bool {
        false
    }

    /// May this end send an **unsolicited request** — a `connect:ping` — to the
    /// counterpart on this connection? (`EXTENSION-NETWORK` §5.0, 1.15 ①.)
    ///
    /// ⛔ **`true` by default, and the default is correct for every DIALED
    /// endpoint.** The rule binds the *accepting* end only: *"a ping is a
    /// request, and core forbids a responder to send an unsolicited request to
    /// an initiator that has not indicated it accepts inbound dispatch: such a
    /// client-style initiator does not read inbound EXECUTEs, and the request
    /// corrupts its next read (§4.1)."* A peer we dialed is by construction an
    /// end that serves requests on this connection — we are sending it one
    /// right now — so a dialed endpoint is never gated.
    ///
    /// [`InboundReentryEndpoint`] overrides it: see
    /// [`InboundReentryEndpoint::note_initiator_serves_inbound`].
    ///
    /// ⚠ **Gating is not demotion.** Until this turns true the accepting end
    /// *detects the loss of that connection by transport failure alone* — it
    /// sends no ping, and therefore counts no miss. A loop that treated the
    /// gate as a failed ping would demote every client-style initiator within
    /// the detection bound, which is the opposite of what 1.15 ① is for.
    fn may_originate_keepalive(&self) -> bool {
        true
    }

    /// ⛔ **THE BINDING THIS ENDPOINT'S SESSION RAN OVER, BECAUSE THE AUTHOR
    /// HAS TO KNOW IT `[MUST]`** (§4.2a; §4.0a *"What a binding that is not
    /// secure costs"*).
    ///
    /// > *"Over `plain` … a request can be presented again within its signed
    /// > lifetime (§4.2a)"* — so **every request authored over a binding that
    /// > is not secure carries `expires_at`**, and only the author can set it,
    /// > because the signature covers it and a carrier cannot re-sign.
    ///
    /// ⭐ **On the trait and not just on `RemoteConnection`, because the
    /// authoring site holds a `&dyn RemoteEndpoint`.** `send_execute` is the
    /// one outbound authoring path in this crate; it needs the answer, and an
    /// inherent method on one implementor is invisible there.
    ///
    /// ⚠ **The default is `ecs` for the endpoints that run no §4.0 session at
    /// all** — the §6.11(b) inbound-reentry endpoint answers over a session
    /// the *other* side established and the HTTP endpoint has none. Both are
    /// secure-or-absent rather than `plain`: no registered non-secure binding
    /// reaches either, and defaulting to the floor keeps the obligation off
    /// paths that cannot be `plain`. An endpoint that ever CAN be `plain`
    /// overrides this, and `RemoteConnection` does.
    fn channel(&self) -> &str {
        entity_protocol::channel::CHANNEL_ECS
    }

    /// The `content_hash_format` this connection's wire surface is authored
    /// under: the EXECUTE root and the signature over it (§4.5a item 1).
    ///
    /// ⛔ **The negotiated active value, never the home** — a SHA-384 home that
    /// negotiated down to SHA-256 authored its requests at `0x01` on a `0x00`
    /// connection, and no run caught it because every run put both ends at one
    /// format (go `-22-d`, G-22d-1). ⚠ **Required, with no default, on
    /// purpose**: a default is the home or the floor, and either one is wrong
    /// on some connection without failing anywhere.
    fn active_hash_format(&self) -> u8;

    fn auth_included(&self) -> &HashMap<Hash, Entity>;
    fn next_request_id(&self) -> String;
    fn transport_type(&self) -> &'static str;
    /// Send one already-encoded EXECUTE **frame** (the wire CBOR bytes)
    /// verbatim and return the parsed response, demuxed by `request_id`.
    ///
    /// This is the byte-exact send path the RELAY terminal hop (§3.1.1)
    /// requires: the relay writes an opaque inner envelope's raw bytes into
    /// the destination's inbound frame *without decoding or re-encoding them*
    /// — exactly the bytes a direct connection would have carried. The
    /// `request_id` MUST equal the one embedded in `frame` (the demux key the
    /// caller extracted from the inner envelope, or `next_request_id()` for
    /// locally-built frames).
    fn dispatch_raw<'a>(&'a self, request_id: String, frame: Vec<u8>) -> DispatchFuture<'a>;

    /// Send one EXECUTE envelope; return the parsed response. Convenience
    /// wrapper over [`dispatch_raw`](Self::dispatch_raw) that encodes the
    /// envelope to a frame. The `request_id` MUST match the one embedded in
    /// the envelope (and is what `next_request_id()` returned); we pass it
    /// separately so stream transports can register their demux entry without
    /// re-parsing the envelope they were just handed.
    fn dispatch_envelope<'a>(
        &'a self,
        request_id: String,
        envelope: Envelope,
    ) -> DispatchFuture<'a> {
        let frame = encode_envelope(&envelope);
        self.dispatch_raw(request_id, frame)
    }

    /// Wall-clock ms of the last successful exchange on this endpoint,
    /// or 0 when unknown/never. Drives the §5.4 adaptive keepalive
    /// suppression ("skip ping during active message exchange") — a
    /// diagnostic hint, never a correctness input. Default 0 keeps
    /// endpoints that don't track activity (reentry, test fakes) on the
    /// always-ping path.
    fn last_activity_ms(&self) -> u64 {
        0
    }
}

/// The transport error a dispatch over a connection whose reader has ended
/// reports. Named so the §A1 demotion it triggers carries a `last_error` that
/// says *why* rather than repeating a deadline that never elapsed.
///
/// **One string for both roles, on purpose.** §6.5 opens ONE data channel per
/// pair and the offerer rule decides which side dialed, so the same link is a
/// [`RemoteConnection`] here and an [`InboundReentryEndpoint`] on the
/// counterpart. Two spellings of *the reader that would answer this has ended*
/// would let the two roles drift apart, which is exactly how this defect
/// survived: the dialer's half was found and the acceptor's half was not.
pub const READER_ENDED_ERROR: &str = "connection is over: the transport reader ended";

/// Pending response demultiplexer table — keyed by `request_id`.
///
/// Public so the accept-side message loop can share one table with an
/// [`InboundReentryEndpoint`] (§6.11(b)): the loop routes inbound
/// EXECUTE_RESPONSE frames in, the endpoint registers awaiters.
pub type Pending = Arc<Mutex<HashMap<String, PendingEntry>>>;

/// One outstanding request: who is waiting, and **which request they sent**.
///
/// ⛔ **The hash is §3a's whole caller-side test** (carried-request DRAFT 3):
/// *"A caller accepts a response only when … its `request` is the content hash
/// of a request the caller sent and has not had answered."* Correlating by
/// `request_id` alone cannot do it — two authors on one session may choose the
/// same id, and `request` is what tells them apart (§6.11 (b)) — so the hash is
/// remembered beside the awaiter rather than re-derived later, by which time the
/// frame is gone.
pub struct PendingEntry {
    /// The content hash of the EXECUTE this awaiter sent.
    pub request: entity_hash::Hash,
    /// The awaiter.
    pub tx: oneshot::Sender<entity_protocol::ParsedResponse>,
}

/// Construct an empty [`Pending`] demux table.
pub fn new_pending() -> Pending {
    Arc::new(Mutex::new(HashMap::new()))
}

/// A cached outbound connection to a remote peer.
///
/// Class G / F-WB28: multiplexed transport (Option A). A reader task owns
/// the read half and demuxes inbound EXECUTE_RESPONSE frames by
/// `request_id` into per-request oneshot channels. The write half lives
/// behind a short `tokio::sync::Mutex` that's held only across the
/// `write_frame` call — never across await on a response. This satisfies
/// the V7 §6.x transport reentry contract (multiple in-flight EXECUTEs
/// per pooled connection; response routing by request_id; per-request
/// deadlines at the request layer).
pub struct RemoteConnection {
    /// Write half — Mutex held only briefly during `write_frame`. Wrapped
    /// in `Arc` so the reader task can share it: on the §6.11(b) dialer-side
    /// reentry path the reader dispatches an inbound EXECUTE and writes the
    /// EXECUTE_RESPONSE back over this same write half (serialized with
    /// outbound request frames by the inner `Mutex`).
    writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Unpin + Send>>>,
    /// Demux table for in-flight requests. When the reader task ends
    /// (connection broken), all senders are dropped; awaiters see a
    /// `RecvError` and translate it to a connection error.
    pending: Pending,
    /// Capability token received during handshake (grants us access on the remote peer).
    pub capability: Entity,
    /// ⭐ **The grant a `connect:renew` delivered, once one has** (§4.4) — what
    /// policy gives us *now*, which supersedes [`Self::capability`] for every
    /// request this connection originates. `None` until the first renew.
    ///
    /// ⛔ A slot beside the handshake grant rather than a replacement of it:
    /// `capability` is read by reference at the sites that need the
    /// **handshake's** token (the session entity, the delegation parent), and
    /// the only question a renew changes is *what do we present*, which
    /// [`RemoteEndpoint::originating_capability`] already owns.
    ///
    /// ⛔ **The token travels WITH the entities that prove it** — its granter's
    /// identity and signature, from the renew response's `included`. A request
    /// ships its proof from [`RemoteEndpoint::originating_included`]; sending
    /// the handshake's `auth_included` beside a renewed token is a request whose
    /// chain no signature verifies, and the remote answers `403
    /// capability_denied`. Measured: that was this slot's first version.
    renewed: Mutex<Option<(Entity, HashMap<Hash, Entity>)>>,
    /// All entities from the authenticate response's included map.
    /// Needed for capability chain verification on subsequent requests.
    pub auth_included: HashMap<Hash, Entity>,
    /// Remote peer ID (verified during handshake).
    pub remote_peer_id: String,
    /// Remote peer's identity entity hash (content hash of their system/peer entity).
    pub remote_identity_hash: Hash,
    /// Reader-task handle, aborted on `Drop` on both targets. The task owns
    /// the read half and a clone of the write half, so until it ends the
    /// transport stays open however many `Arc`s to this connection are gone
    /// (K-75: see [`ReaderTaskHandle`]).
    reader_task: ReaderTaskHandle,
    /// Set by the reader task as it exits — this connection's read half is
    /// finished, so it can never answer another request.
    ///
    /// **The asymmetry this closes.** [`InboundReentryEndpoint`] gets this for
    /// free: its send is a channel push, and the accept loop dropping the
    /// receiver makes the next `writer_tx.send` fail *immediately*. A dialed
    /// connection writes into a socket / `MessagePort` write half, which happily
    /// accepts bytes nobody will ever read — so a dispatch issued after the
    /// reader died used to register its demux entry, write, and block the full
    /// [`DEFAULT_REQUEST_TIMEOUT`] before anyone learned anything. The reader
    /// already clears `pending` on exit, which fails the requests that were
    /// **in flight**; this flag is what fails the ones that arrive **after**.
    ///
    /// It is a *report*, not a demotion: the §A1 seam discipline puts the
    /// liveness write at the dispatch caller that holds `peer_id`, never inside
    /// a transport primitive. This makes the transport error observable at once;
    /// `liveness::demote_peer_on_transport_error` at the §10-step-1 send site
    /// still owns the eviction and the `suspect` write.
    reader_ended: Arc<AtomicBool>,
    /// Wall-clock ms of the last successful response on this connection
    /// (see `RemoteEndpoint::last_activity_ms`). 0 = none yet.
    last_activity_ms: AtomicU64,
    /// §6.5 (b): whether this dial minted and sent the reciprocal reentry grant.
    ///
    /// Diagnostic, not authority — the *acceptor* decides what it does with the
    /// grant, and this side never learns that. It exists because "no grant
    /// arrived" at a cross-impl acceptor is otherwise indistinguishable between
    /// "the dialer classified the establishment as asymmetric and correctly
    /// minted nothing" and "the dialer minted and the acceptor dropped it" —
    /// which is exactly the ambiguity that left the V3 direction-B cell reported
    /// as unscorable instead of as a result.
    reciprocal_grant_sent: bool,
    /// **How many responses §3a discarded on this connection** (carried-request
    /// DRAFT 3 §3a: *"A caller SHOULD count the responses it discards. It is
    /// the only sign that someone on the path is writing them."*).
    ///
    /// ⚠ **A counter, not a log line, because the signal is the RATE.** One
    /// discard is a race or a peer mid-upgrade; a stream of them is somebody on
    /// the path writing answers, and nothing else in the protocol surfaces that
    /// at all — the request simply times out.
    discarded_responses: Arc<AtomicU64>,
    /// **The name of the channel binding this connection's session ran over**
    /// (§4.0a, §4.3) — recorded into
    /// `system/connection.parameters.channel` (CH-PY-3).
    ///
    /// ⚠ **Carried rather than re-derived at the write site**: the write happens
    /// after the handshake returns, where the live session state is already
    /// gone, and a value re-derived there would be *this peer's default* rather
    /// than *what ran* — which is the exact distinction CH-PY-3 makes the field
    /// required to preserve.
    channel: String,
    /// §4.5a item 1: the active `content_hash_format` the handshake negotiated,
    /// taken from the session that ran — what every EXECUTE this connection
    /// sends is authored under.
    active_hash_format: u8,
    /// ⛔ **§4.0 STEP 3 — DID THIS SESSION END AT A RECEIVED `CLOSE`?** Shared
    /// with the session reader, which sets it when a `CLOSE` message opens.
    /// Read together with [`Self::channel`] through
    /// [`crate::session_link::CloseDisposition::read`], which is the one place
    /// the binding's security is applied.
    ///
    /// ⚠ **Both halves are needed and neither is enough.** A `CLOSE` over a
    /// binding that is not secure proves nothing — anyone on the path can write
    /// one — so a peer that answered *not admitted* from this flag alone would
    /// invite a resend of work that may have run. That is why the disposition
    /// is computed from the pair and never from the flag.
    close_received: Arc<AtomicBool>,
}

impl Drop for RemoteConnection {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

impl RemoteConnection {
    /// §6.5 (b) diagnostic: did this dial mint and send the reciprocal reentry
    /// grant? See the field for why it is worth reporting.
    pub fn reciprocal_grant_sent(&self) -> bool {
        self.reciprocal_grant_sent
    }

    /// Has this connection's reader exited? A `true` connection can never
    /// answer another request — see the `reader_ended` field. For a caller that
    /// *caches* a connection outside the pool (the §6.5 carrier), this is the
    /// check that stops it handing out a dead one.
    pub fn reader_ended(&self) -> bool {
        self.reader_ended.load(Ordering::Acquire)
    }

    /// The channel binding this connection's session ran over (§4.3).
    ///
    /// ⚠ **Also the `RemoteEndpoint::channel` override** — kept as an inherent
    /// method too because `connect_and_pool` reads it off the concrete type
    /// before the endpoint is boxed.
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// Responses §3a discarded on this connection (see the field).
    pub fn discarded_responses(&self) -> u64 {
        self.discarded_responses.load(Ordering::Relaxed)
    }

    /// ⛔ **§4.0 *Close* (3) and *What a caller learns* — the ONE place this
    /// connection turns "the session ended under your request" into the fact
    /// §4.0 says the caller gets `[MUST]`.**
    ///
    /// ⭐ **One function, because the two call sites are the same question
    /// asked a few microseconds apart** — a reader that ended before the
    /// request was registered, and one that ended after — and the §4.0 answer
    /// does not depend on which. Splitting it is how one of the two ends up
    /// reporting the pessimistic fact forever while the other is fixed.
    ///
    /// ⚠ **`CloseDisposition::read` takes the channel this session actually
    /// ran**, never a default; see its own definition for why the pair is
    /// irreducible.
    fn session_ended_error(&self, what: &str) -> PeerError {
        let disposition = crate::session_link::CloseDisposition::read(
            self.close_received.load(Ordering::Acquire),
            &self.channel,
        );
        let detail = format!(
            "{what} ({}, channel {}, §4.0 Close step 3)",
            disposition.as_str(),
            self.channel
        );
        match disposition {
            crate::session_link::CloseDisposition::NotAdmitted => PeerError::NotAdmitted(detail),
            crate::session_link::CloseDisposition::OutcomeUnknown => {
                PeerError::ConnectionBroken(detail)
            }
        }
    }
}

impl RemoteEndpoint for RemoteConnection {
    // §4.2a: what the author needs to know about this session's binding. The
    // field is set from the session that actually ran (CH-PY-3), never
    // defaulted — see the field's own note.
    fn channel(&self) -> &str {
        &self.channel
    }
    fn active_hash_format(&self) -> u8 {
        self.active_hash_format
    }
    fn remote_peer_id(&self) -> &str {
        &self.remote_peer_id
    }
    fn remote_identity_hash(&self) -> Hash {
        self.remote_identity_hash
    }
    fn capability(&self) -> &Entity {
        &self.capability
    }
    /// The renewed grant if a `connect:renew` delivered one, else the
    /// handshake's — a dialed endpoint always holds originating authority.
    fn originating_capability(&self) -> Option<Entity> {
        Some(
            self.renewed
                .lock()
                .unwrap()
                .as_ref()
                .map(|(cap, _)| cap.clone())
                .unwrap_or_else(|| self.capability.clone()),
        )
    }
    fn originating_included(&self) -> Option<HashMap<Hash, Entity>> {
        self.renewed
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, inc)| inc.clone())
    }
    /// ⭐ A dialed endpoint's slot, filled by [`renew_held_grant`].
    fn install_renewed_grant(&self, cap: Entity, included: HashMap<Hash, Entity>) -> bool {
        *self.renewed.lock().unwrap() = Some((cap, included));
        true
    }
    fn auth_included(&self) -> &HashMap<Hash, Entity> {
        &self.auth_included
    }
    fn next_request_id(&self) -> String {
        // F108: fresh and unpredictable per call — see `fresh_request_id` for
        // why the counter this replaced was a defect and not a style choice.
        fresh_request_id()
    }
    fn transport_type(&self) -> &'static str {
        "stream"
    }
    fn dispatch_raw<'a>(&'a self, request_id: String, frame: Vec<u8>) -> DispatchFuture<'a> {
        Box::pin(async move {
            // ⛔ A frame is output: the write scope it leaves from is kept
            // first, so nothing it depends on can be lost after a peer heard it
            // (`PLAN-2026-11-17-b` §1; -K's *recorded before it leaves*).
            entity_store::scope::commit_now().await?;
            let (tx, rx) = oneshot::channel();
            {
                // ⛔ **§3a: remember the NAME OF THE ENVELOPE this awaiter sent**
                // (carried-request DRAFT 6). *"The sender computes it over the
                // envelope it wrote."*
                //
                // ⚠ **The root's hash is no longer the name**, and this is the
                // caller half of F120: a copy of our frame with the author's
                // signature altered has **our root** and **a different
                // envelope**, so a refusal of the copy must not match what we
                // are waiting on. Keying this on `root.content_hash` is the
                // planted defect go's `session_broken_copy_refusal_names_the_copy`
                // row turns red.
                //
                // A frame whose envelope does not decode is not one we built, so
                // the zero hash here can match no response's `request` — the
                // fail-closed direction, unchanged.
                let request = entity_wire::decode_envelope(&frame)
                    .map(|e| entity_wire::envelope_name(&e))
                    .unwrap_or_else(|_| entity_hash::Hash::zero());
                let mut p = self.pending.lock().unwrap();
                p.insert(request_id.clone(), PendingEntry { request, tx });
            }

            // The reader owns the read half; once it has ended, nothing will
            // ever route a response back into `pending` and writing more bytes
            // at the far side is pointless. Fail now rather than at the request
            // deadline (see the `reader_ended` field).
            //
            // Checked AFTER registering the demux entry, which is what makes it
            // race-free in both directions: a reader that ended *before* this
            // insert is caught here, and one that ends *after* it drops our
            // sender in its own `pending.clear()`, resolving the await below at
            // once. Ordering the check first would leave the window between the
            // check and the insert uncovered.
            if self.reader_ended.load(Ordering::Acquire) {
                self.pending.lock().unwrap().remove(&request_id);
                return Err(self.session_ended_error(READER_ENDED_ERROR));
            }

            let write_res = {
                let mut writer = self.writer.lock().await;
                write_frame(&mut *writer, &frame).await
            };
            if let Err(e) = write_res {
                self.pending.lock().unwrap().remove(&request_id);
                return Err(PeerError::ConnectionError(format!("send execute: {}", e)));
            }

            match request_timeout(DEFAULT_REQUEST_TIMEOUT, rx).await {
                Ok(Ok(r)) => {
                    self.last_activity_ms
                        .store(crate::liveness::now_ms(), Ordering::Relaxed);
                    Ok(r)
                }
                Ok(Err(_)) => {
                    // ⛔ **§4.0 STEP 3 — THE REQUEST WAS OUTSTANDING WHEN THE
                    // DIRECTION ENDED, AND WHICH FACT THAT IS DEPENDS ON THE
                    // BINDING `[MUST]`.** The sender was dropped by the reader
                    // task's `pending.clear()`, which runs on exit: this is
                    // precisely *"outstanding at the other end's `CLOSE`"* or
                    // *"after `connection_broken`"*, and before this they were
                    // one string.
                    self.pending.lock().unwrap().remove(&request_id);
                    Err(self.session_ended_error("the session ended before a response"))
                }
                Err(_) => {
                    self.pending.lock().unwrap().remove(&request_id);
                    Err(PeerError::ConnectionError(format!(
                        "request {} timed out after {:?}",
                        request_id, DEFAULT_REQUEST_TIMEOUT
                    )))
                }
            }
        })
    }

    fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }
}

/// A bidirectional endpoint over an **accepted** (server-side) connection,
/// for GUIDE-CONFORMANCE §7a / V7 §6.11(b) reentry: a handler dispatching
/// back to the peer that dialed *us* must reuse the same socket, because
/// that peer may have no listener of its own (the validator's B-role-no-
/// listener case).
///
/// Unlike [`RemoteConnection`], this type does NOT own a reader task — the
/// accept-side message loop (`connection::handle_connection`) already owns
/// the read half, multiplexing inbound EXECUTEs (dispatched as requests)
/// and inbound EXECUTE_RESPONSEs (routed to the shared `pending` table).
/// This endpoint only owns the *send* side: it encodes an outbound EXECUTE
/// frame, registers a oneshot in `pending`, and pushes the frame onto the
/// same writer channel the message loop drains.
pub struct InboundReentryEndpoint {
    /// Shared writer channel — the accept loop's serial frame writer.
    ///
    /// **`None` once that loop has torn down, and that absence IS the closed
    /// state** (see [`InboundReentryEndpoint::connection_over`]). Interior-
    /// mutable because the endpoint is shared as `Arc<dyn RemoteEndpoint>` and
    /// the teardown reaches it from outside.
    writer_tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
    /// Shared demux table — the accept read loop delivers EXECUTE_RESPONSE
    /// frames here, keyed by `request_id`.
    pending: Pending,
    /// The peer that dialed us (verified at handshake).
    remote_peer_id: String,
    /// That peer's authored identity content_hash.
    remote_identity_hash: Hash,
    /// Placeholder connection grant. The reentry dispatch path always passes
    /// an explicit `dispatch_cap` (the in-band reentry capability, §7a.2a),
    /// so `send_execute` never reads this — it exists only to satisfy the
    /// trait. Holds the capability we minted for the remote at handshake.
    capability: Entity,
    /// Empty — the reentry authority chain rides via `chain_bundle`
    /// (`extra_included`), not the connection's auth set.
    auth_included: HashMap<Hash, Entity>,
    /// §6.5 mutual minting: the reciprocal reentry capability the *remote* (the
    /// dialer) minted FOR us after the handshake — `granter = the dialer`,
    /// `grantee = us` — paired with its supporting chain entities (the cap's
    /// signature and the granter's identity — which do NOT travel with our
    /// dispatches: wielding is by reference, and the granter resolves the cap
    /// from the ledger it minted it into). `None` until the `reentry-grant`
    /// frame arrives; once set,
    /// [`originating_capability`](RemoteEndpoint::originating_capability) returns
    /// the cap, giving this acceptor authority to originate spontaneously back
    /// over the one §6.5 data channel (trigger (b)). Interior-mutable because
    /// the endpoint is shared as `Arc<dyn RemoteEndpoint>` and the grant lands
    /// after construction. See PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING.
    held_grant: Mutex<Option<Entity>>,
    /// ⭐ **1.15 ①'s gate: has the initiator shown it serves inbound requests
    /// on this connection?** (`EXTENSION-NETWORK` §5.0.)
    ///
    /// Starts `false`. The accepting end runs its keepalive loop *"toward the
    /// initiator only once the initiator has shown it serves inbound requests
    /// on that connection — by core's inbound-dispatch signal, or by sending a
    /// `connect:ping` of its own, since every end that implements this
    /// extension serves pings."*
    ///
    /// ⚠ **This tree has only the second trigger, and that is a stated
    /// limitation rather than an oversight.** There is no *"indicated it
    /// accepts inbound dispatch"* signal anywhere in this implementation —
    /// core §4.1 names the concept for the leg-3 `authenticate` rule and
    /// defines no field carrying it, and we do not send a proactive leg 3
    /// either. So the ping trigger is the whole of it. The cost is bounded and
    /// one-directional: a *peer* dials us, its own loop pings within one idle
    /// interval, and we start probing then — exactly the case §5.0 says
    /// *"between two peers nothing is lost."* A core-only client that never
    /// pings is never probed, which is the intended outcome.
    initiator_serves_inbound: std::sync::atomic::AtomicBool,
    /// ⭐ The proof of a grant a `connect:renew` put in [`Self::held_grant`] —
    /// `None` while `held_grant` is the §6.5 reciprocal grant, which is wielded
    /// **by reference** (the granter resolves it from its own ledger). A
    /// renewed grant is in no ledger, so it travels with its proof, as on a
    /// dialed connection ([`RemoteConnection::renewed`]).
    renewed_included: Mutex<Option<HashMap<Hash, Entity>>>,
    /// Wall-clock ms of the last successful exchange on this connection, in
    /// **either** direction — a reentry dispatch that got its response, and
    /// (through [`Self::note_activity`]) any inbound frame the accept loop
    /// answered. 0 = none yet.
    ///
    /// ⚠ **Needed because §5.0 put a keepalive loop on this endpoint, and §5.4
    /// counts an answered INBOUND ping as activity `[MUST]`.** The trait's
    /// default was `0`, which kept every endpoint that did not track activity on
    /// the always-ping path — correct when nothing pinged from here, and wrong
    /// the moment a loop does: two loops started together at establishment would
    /// each ping every interval forever, having no way to observe that the other
    /// end's ping had just been answered microseconds earlier. §5.4's own words:
    /// *"an end that wakes shortly after answering the other end's ping observes
    /// recent activity and sends nothing."*
    last_activity_ms: AtomicU64,
    /// §4.5a item 1: the active format the accepted session negotiated.
    active_hash_format: u8,
}

impl InboundReentryEndpoint {
    /// `active_hash_format` is the accepted session's negotiated format
    /// (§4.5a item 1), what every EXECUTE this endpoint sends is authored under.
    pub fn new(
        remote_peer_id: String,
        remote_identity_hash: Hash,
        capability: Entity,
        writer_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        pending: Pending,
        active_hash_format: u8,
    ) -> Self {
        Self {
            active_hash_format,
            writer_tx: Mutex::new(Some(writer_tx)),
            pending,
            remote_peer_id,
            remote_identity_hash,
            capability,
            auth_included: HashMap::new(),
            held_grant: Mutex::new(None),
            initiator_serves_inbound: std::sync::atomic::AtomicBool::new(false),
            renewed_included: Mutex::new(None),
            last_activity_ms: AtomicU64::new(0),
        }
    }

    /// Record that this connection exchanged a frame successfully — called by
    /// the accept loop for **every inbound frame it answered**, which is §5.4's
    /// *"any successful message exchange"* including *"an inbound keepalive ping
    /// this peer answered."*
    ///
    /// Impl-internal freshness only (§A4): it feeds the §5.4 adaptive
    /// suppression and MUST NOT be read as a reason to rewrite the
    /// `system/peer/status` tree entity, which is transition-written.
    pub fn note_activity(&self) {
        self.last_activity_ms
            .store(crate::liveness::now_ms(), Ordering::Relaxed);
    }

    /// The initiator sent us a `connect:ping` on this connection, so it reads
    /// inbound EXECUTEs and this end may now run its own loop toward it
    /// (`EXTENSION-NETWORK` §5.0, 1.15 ①).
    ///
    /// ⛔ **Only a `connect:ping` sets this — NOT any inbound frame.** An
    /// ordinary inbound EXECUTE proves the initiator *sends* requests, which
    /// is what every client does and is not the question. The question is
    /// whether it *serves* them, and §5.0 names exactly two things that answer
    /// it: core's inbound-dispatch signal (which this tree has no carrier for)
    /// and a ping of the initiator's own, *"since every end that implements
    /// this extension serves pings."* Widening this to "we answered a frame"
    /// would restore the unsolicited request the rule exists to prevent, on
    /// precisely the client-style initiators it protects.
    pub fn note_initiator_serves_inbound(&self) {
        self.initiator_serves_inbound.store(true, Ordering::Relaxed);
    }

    /// The accept loop that answers this endpoint has torn down. Drop the
    /// writer handle: later dispatches fail at once instead of at the request
    /// deadline, and the socket's write half is released.
    ///
    /// **Dropping the sender rather than raising a flag beside it, and the
    /// difference is not cosmetic.** This endpoint's `resp_tx` clone is what
    /// keeps the accept loop's writer task parked, and that task owns the
    /// connection's write half — so an endpoint that outlives its loop while
    /// still holding a sender holds a half-open socket open with it. Measured:
    /// a peer whose server task had been killed took the full 30s
    /// [`DEFAULT_REQUEST_TIMEOUT`] to fail, because the counterpart's socket was
    /// never closed and no EOF ever reached it. One piece of state means *this
    /// connection is over*, and releasing it is the same act as recording it.
    ///
    /// Called by the accept loop's teardown guard, which deliberately does NOT
    /// deregister the endpoint: `demote_peer_on_transport_error` fires only
    /// while the failed endpoint is still the bound one, so deregistering here
    /// would disarm the §A1 demotion the next dispatch is about to trigger.
    pub fn connection_over(&self) {
        self.writer_tx.lock().unwrap().take();
    }
}

impl RemoteEndpoint for InboundReentryEndpoint {
    fn active_hash_format(&self) -> u8 {
        self.active_hash_format
    }
    /// 1.15 ① at the accepting end: gated until the initiator has pinged us.
    /// See [`InboundReentryEndpoint::note_initiator_serves_inbound`].
    fn may_originate_keepalive(&self) -> bool {
        self.initiator_serves_inbound
            .load(std::sync::atomic::Ordering::Relaxed)
    }
    fn remote_peer_id(&self) -> &str {
        &self.remote_peer_id
    }
    fn remote_identity_hash(&self) -> Hash {
        self.remote_identity_hash
    }
    fn capability(&self) -> &Entity {
        &self.capability
    }
    /// §6.5 mutual minting: the reciprocal capability the dialer granted us,
    /// once the `reentry-grant` frame has landed (our `held_grant` slot). Before
    /// that it is `None` — no originating authority — but that is now a transient
    /// startup window, not the permanent gap it was. `self.capability` remains
    /// the cap we MINTED FOR the remote (grantee = the counterpart) and is NOT a
    /// valid originating cap; only the `held_grant` cap (granter = the remote,
    /// grantee = us) is. Normative text:
    /// `PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING` in `entity-system-architecture`.
    ///
    /// The §7a.2a reentry flow is unaffected: it passes the caller-minted cap
    /// explicitly as `dispatch_cap`, which takes precedence over this.
    fn originating_capability(&self) -> Option<Entity> {
        self.held_grant.lock().unwrap().clone()
    }
    fn set_originating_capability(&self, cap: Entity, proof: HashMap<Hash, Entity>) {
        // ⛔ **SIGNALING step 1: a reciprocal grant is wielded WITH its chain,
        // never by reference** (go `-20-e` §1). The proof replaces whatever
        // renewed proof was here, which belonged to a different token. Step 2 —
        // a granter that stops resolving by reference — waits until every seat
        // carries; until then our receive half keeps resolving
        // (`minted_reentry_grants`).
        *self.renewed_included.lock().unwrap() = Some(proof);
        *self.held_grant.lock().unwrap() = Some(cap);
    }
    fn originating_included(&self) -> Option<HashMap<Hash, Entity>> {
        self.renewed_included.lock().unwrap().clone()
    }
    /// ⭐ An accepted connection's renewed grant replaces the reciprocal one
    /// in `held_grant`, and carries its proof.
    fn install_renewed_grant(&self, cap: Entity, included: HashMap<Hash, Entity>) -> bool {
        *self.held_grant.lock().unwrap() = Some(cap);
        *self.renewed_included.lock().unwrap() = Some(included);
        true
    }
    fn auth_included(&self) -> &HashMap<Hash, Entity> {
        &self.auth_included
    }
    fn next_request_id(&self) -> String {
        // F108, on the reentry direction too: §4.1 makes the session symmetric,
        // so a dialer serving and originating on one connection has the same
        // obligation about its own ids.
        fresh_request_id()
    }
    fn transport_type(&self) -> &'static str {
        "inbound-reentry"
    }
    fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }
    fn dispatch_raw<'a>(&'a self, request_id: String, frame: Vec<u8>) -> DispatchFuture<'a> {
        Box::pin(async move {
            // ⛔ A frame is output: the write scope it leaves from is kept
            // first, so nothing it depends on can be lost after a peer heard it
            // (`PLAN-2026-11-17-b` §1; -K's *recorded before it leaves*).
            entity_store::scope::commit_now().await?;
            let (tx, rx) = oneshot::channel();
            {
                // ⛔ **§3a: remember the NAME OF THE ENVELOPE this awaiter sent**
                // (carried-request DRAFT 6). *"The sender computes it over the
                // envelope it wrote."*
                //
                // ⚠ **The root's hash is no longer the name**, and this is the
                // caller half of F120: a copy of our frame with the author's
                // signature altered has **our root** and **a different
                // envelope**, so a refusal of the copy must not match what we
                // are waiting on. Keying this on `root.content_hash` is the
                // planted defect go's `session_broken_copy_refusal_names_the_copy`
                // row turns red.
                //
                // A frame whose envelope does not decode is not one we built, so
                // the zero hash here can match no response's `request` — the
                // fail-closed direction, unchanged.
                let request = entity_wire::decode_envelope(&frame)
                    .map(|e| entity_wire::envelope_name(&e))
                    .unwrap_or_else(|_| entity_hash::Hash::zero());
                let mut p = self.pending.lock().unwrap();
                p.insert(request_id.clone(), PendingEntry { request, tx });
            }

            // The accept loop that would route our response is finished. Same
            // placement and same race reasoning as
            // `RemoteConnection::dispatch_raw`: checked after the insert, so a
            // loop that ended before it is caught here and one that ends after
            // it drops our sender in the teardown's own `pending.clear()`.
            let writer = self.writer_tx.lock().unwrap().clone();
            let Some(writer) = writer else {
                self.pending.lock().unwrap().remove(&request_id);
                return Err(PeerError::ConnectionError(READER_ENDED_ERROR.to_string()));
            };

            // Push the outbound EXECUTE frame onto the accept loop's serial
            // writer channel. The accept-side read loop will route the
            // matching EXECUTE_RESPONSE back into `pending`.
            if writer.send(frame).is_err() {
                self.pending.lock().unwrap().remove(&request_id);
                return Err(PeerError::ConnectionError(
                    "reentry: accept-side writer channel closed".to_string(),
                ));
            }

            match request_timeout(DEFAULT_REQUEST_TIMEOUT, rx).await {
                Ok(Ok(r)) => {
                    // A response arrived over this connection — §5.4 activity,
                    // same as the dialer-side `RemoteConnection::dispatch_raw`.
                    self.note_activity();
                    Ok(r)
                }
                Ok(Err(_)) => {
                    self.pending.lock().unwrap().remove(&request_id);
                    Err(PeerError::ConnectionError(
                        "reentry: connection closed before response".to_string(),
                    ))
                }
                Err(_) => {
                    self.pending.lock().unwrap().remove(&request_id);
                    Err(PeerError::ConnectionError(format!(
                        "reentry request {} timed out after {:?}",
                        request_id, DEFAULT_REQUEST_TIMEOUT
                    )))
                }
            }
        })
    }
}

/// Connection pool for outbound connections, keyed by peer_id.
///
/// Pool holds `Arc<dyn RemoteEndpoint>` so it can store both
/// `RemoteConnection` (stream-multiplexed: TCP/WS/Memory/MessagePort)
/// and `HttpConnection` (POST-per-request) under one map (R1 — the
/// Go-style polymorphic remote-pool refactor).
///
/// `inbound` is a separate registry of [`InboundReentryEndpoint`]s for
/// accepted connections (§6.11(b)). It is kept distinct from `conns` so
/// that an outbound dispatch to a peer that IS independently dialable still
/// prefers a fresh dial / pooled outbound connection; the inbound endpoint
/// is consulted only as a fallback when transport resolution misses.
pub struct RemoteState {
    conns: Mutex<HashMap<String, Arc<dyn RemoteEndpoint>>>,
    inbound: Mutex<HashMap<String, Arc<dyn RemoteEndpoint>>>,
    /// EXTENSION-NETWORK §10.3 obligation 5 — the per-peer establishment
    /// single-flight gate map. Keyed by target `peer_id`; the value is a
    /// `tokio::sync::Mutex` a caller holds (async) across its `establish_live`
    /// so concurrent/repeated pool-misses for the same peer serialise onto ONE
    /// negotiation instead of each spawning a fresh one. Without it, N misses
    /// each mint a fresh `RTCPeerConnection` / `session_id` / offer → N deposits
    /// pile into the rendezvous bucket and the channel opens only on lucky
    /// overlap — the fan-in face of the obligation-4 discipline.
    ///
    /// The (sync) `Mutex` guards only the cheap get-or-insert of the gate `Arc`;
    /// the gate itself is held async across the establishment. Entries are GC'd
    /// by [`DialGuard`] when the last holder drops, so a hub dialing many peers
    /// does not leak gates (bounded memory).
    ///
    /// ⛔ **The gate carries the last dial's failure, so a queue ends with the
    /// dial it waited on** (`K-73`). A bounded dial alone still turns N queued
    /// misses into N consecutive dials, each its own full
    /// [`DEFAULT_ESTABLISH_TIMEOUT`]; a caller that arrived while a dial was in
    /// flight and finds it failed answers that failure instead
    /// ([`DialGuard::failed_while_waiting`]). One that arrives after dials anew.
    dialing: Mutex<HashMap<String, DialGate>>,
    /// The **sequential** twin of `dialing`: per-peer consecutive-failure
    /// bookkeeping for the §10.3 seam, so a caller that keeps re-dispatching to
    /// an unreachable peer spaces its consultations out instead of running them
    /// at whatever rate it happens to dispatch. See
    /// [`crate::live_establish::ESTABLISH_FREE_CONSULTATIONS`] for the ruling
    /// this implements and why it needs no new signal from the seam.
    ///
    /// Entries exist only for peers with a *current* failure streak: any pooled
    /// connection clears one ([`RemoteState::note_establish_success`], called
    /// from both pool-insert paths), and an entry nobody has retried for a whole
    /// cap beyond its cooldown is pruned on the next failure — so this map is
    /// bounded by the peers being retried right now, not by every peer ever
    /// consulted.
    establish_backoff: Mutex<HashMap<String, EstablishBackoff>>,
    /// The peer's ONE retention set (post-`0.8.3.30` C §2 item 3c's *held*),
    /// so the dialer can retain the connection capability it HOLDS and keep
    /// the responder's signature over it (C item 3a: *"the holder of a
    /// capability keeps its links' signatures while it holds the
    /// capability"*). [`RemoteState::new`] makes a private one; the peer
    /// builder shares its own through [`RemoteState::with_retentions`].
    pub retentions: Arc<entity_store::Retentions>,
}

/// One peer's consecutive-failure streak at the §10.3 seam.
#[derive(Debug, Clone, Copy)]
struct EstablishBackoff {
    /// Consultations that have failed in a row. Cleared by a pooled connection,
    /// never by time — a peer that fails, gets skipped, then fails again keeps
    /// climbing instead of oscillating back to full rate.
    consecutive: u32,
    /// Earliest instant at which the next consultation for this peer may run.
    next_allowed: web_time::Instant,
}

impl Default for RemoteState {
    fn default() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
            inbound: Mutex::new(HashMap::new()),
            dialing: Mutex::new(HashMap::new()),
            establish_backoff: Mutex::new(HashMap::new()),
            retentions: Arc::new(entity_store::Retentions::new()),
        }
    }
}

/// RAII holder for the per-peer establishment single-flight gate (§10.3
/// obligation 5), returned by [`RemoteState::dial_gate`]. Holds the async gate
/// lock for the caller's whole establishment; on drop it releases the lock and
/// GCs the map entry if no other caller still references the gate — so the
/// `dialing` map stays bounded (no leaked gate per distinct peer ever dialed).
pub struct DialGuard<'a> {
    pool: &'a RemoteState,
    peer_id: String,
    gate: DialGate,
    held: Option<tokio::sync::OwnedMutexGuard<Option<FailedDial>>>,
    /// When this caller asked for the gate — before it waited.
    arrived: web_time::Instant,
}

/// The per-peer gate: the lock, and what the last dial under it ended in.
type DialGate = Arc<tokio::sync::Mutex<Option<FailedDial>>>;

/// A dial that ended in a connection error, and when it did.
struct FailedDial {
    at: web_time::Instant,
    error: String,
}

impl DialGuard<'_> {
    /// The failure of the dial that was in flight when this caller arrived,
    /// if it failed. `None` if the last failure predates this caller — a
    /// caller arriving after a failure gets a dial of its own.
    pub(crate) fn failed_while_waiting(&self) -> Option<String> {
        self.held
            .as_ref()
            .and_then(|slot| slot.as_ref())
            .filter(|failed| failed.at >= self.arrived)
            .map(|failed| failed.error.clone())
    }

    /// Record how the dial under this gate ended, for the callers queued
    /// behind it. Only a connection failure is shared — it is a fact about
    /// the counterpart; anything else (a store that could not be read) is
    /// this caller's own and a waiter learns it by trying.
    pub(crate) fn record(&mut self, outcome: Result<(), &PeerError>) {
        let Some(slot) = self.held.as_mut() else {
            return;
        };
        match outcome {
            Ok(()) => **slot = None,
            Err(PeerError::ConnectionError(error)) => {
                **slot = Some(FailedDial {
                    at: web_time::Instant::now(),
                    error: error.clone(),
                })
            }
            Err(_) => {}
        }
    }
}

impl Drop for DialGuard<'_> {
    fn drop(&mut self) {
        // Release the async gate FIRST: the `OwnedMutexGuard` holds its own
        // `Arc` clone of `gate`, which must be gone before we count references
        // or the GC decision below would never fire.
        self.held.take();
        // GC under the `dialing` sync lock. `dial_gate` clones the gate `Arc`
        // while holding this same lock, so no caller can be mid-clone here and
        // the strong-count reading is stable for the removal decision. When we
        // are the only holder the refs are exactly: this `self.gate` (1) + the
        // map entry (1) == 2; remove then. A blocked waiter (still inside
        // `dial_gate`'s `lock_owned().await`, holding ≥1 extra ref) pushes the
        // count above 2 and keeps the entry alive. A concurrent fresh dial that
        // arrives after removal simply mints a new gate and — because the
        // winner pooled its connection before returning — finds it via the
        // post-gate `get` double-check rather than re-establishing.
        let mut map = self.pool.dialing.lock().unwrap();
        if Arc::strong_count(&self.gate) == 2 {
            map.remove(&self.peer_id);
        }
    }
}

impl RemoteState {
    pub fn new() -> Self {
        Self::default()
    }

    /// A pool over the peer's shared retention set.
    pub fn with_retentions(retentions: Arc<entity_store::Retentions>) -> Self {
        Self {
            retentions,
            ..Self::default()
        }
    }

    /// Get an existing pooled endpoint, or None.
    pub fn get(&self, peer_id: &str) -> Option<Arc<dyn RemoteEndpoint>> {
        self.conns.lock().unwrap().get(peer_id).cloned()
    }

    /// Acquire the per-peer single-flight establishment gate (§10.3
    /// obligation 5). The returned [`DialGuard`] is held (async) by the caller
    /// across its establishment so only one `establish_live` is in flight per
    /// peer; concurrent callers await the gate, then reuse the pooled result
    /// (double-checked by the caller via [`get`](Self::get)). A per-peer gate —
    /// distinct peers establish concurrently. The map entry is GC'd when the
    /// last holder drops the guard, so the map does not grow unboundedly.
    ///
    /// Held across the *whole* remainder of `get_or_connect` (dial or traversal
    /// arm), not just the WebRTC arm, so concurrent dials to the same peer also
    /// coalesce. No re-entrancy deadlock: the establish seam negotiates
    /// transport through a *carrier* peer (a different `peer_id` ⇒ a different
    /// gate), never by re-dialing the same target through `get_or_connect`.
    pub async fn dial_gate(&self, peer_id: &str) -> DialGuard<'_> {
        let arrived = web_time::Instant::now();
        let gate = self
            .dialing
            .lock()
            .unwrap()
            .entry(peer_id.to_string())
            .or_default()
            .clone();
        // Hold the async gate across establishment. `lock_owned` keeps its own
        // `Arc` clone alive inside the guard — `DialGuard::drop` releases it
        // *before* counting references so the GC decision is not skewed by it.
        let held = gate.clone().lock_owned().await;
        DialGuard {
            pool: self,
            peer_id: peer_id.to_string(),
            gate,
            held: Some(held),
            arrived,
        }
    }

    /// How long until the §10.3 seam may be consulted again for `peer_id`, or
    /// `None` if it may be consulted now.
    ///
    /// The sequential bound described on
    /// [`crate::live_establish::ESTABLISH_FREE_CONSULTATIONS`]. Read at the call
    /// site *after* the seam lookup, so a peer with no establisher registered
    /// never accumulates a streak for a consultation that never happened.
    pub fn establish_cooldown_remaining(&self, peer_id: &str) -> Option<std::time::Duration> {
        let map = self.establish_backoff.lock().unwrap();
        let entry = map.get(peer_id)?;
        entry
            .next_allowed
            .checked_duration_since(web_time::Instant::now())
            .filter(|d| !d.is_zero())
    }

    /// Record that a §10.3 consultation for `peer_id` is being *made*, and
    /// compute when the next one may run.
    ///
    /// **The consultation is counted at its start, not at its outcome, and that
    /// is load-bearing.** Recording on the `Err` return instead looks equivalent
    /// and measured worse by a factor of ~1.7: a consultation whose future is
    /// *dropped* — the caller's dispatch timed out, the surface moved on — never
    /// returns anything to record, while the negotiation it started has already
    /// deposited into someone else's carrier. Counting the ask rather than the
    /// answer is also the simpler contract, and the honest one: this is a rate
    /// limit on how often the caller may *consult*, which is the thing a carrier
    /// feels.
    ///
    /// It follows that every outcome counts alike — `NoPath`, `Refused`,
    /// `NotAttempted`, and cancellation. §10.3 already makes all three error
    /// variants the same fall-through, and the call site cannot know what a
    /// policy spent before producing one. (A per-variant schedule is a plausible
    /// refinement; it needs a reason beyond symmetry.)
    pub fn note_establish_attempt(&self, peer_id: &str) {
        use crate::live_establish::{
            ESTABLISH_BACKOFF_BASE, ESTABLISH_BACKOFF_CAP, ESTABLISH_FREE_CONSULTATIONS,
        };
        let now = web_time::Instant::now();
        let mut map = self.establish_backoff.lock().unwrap();

        // Prune streaks nobody is retrying any more. An entry whose cooldown
        // elapsed a whole cap ago has had no consultation in that window, so the
        // pressure this bound exists to relieve is gone and the streak carries
        // no information worth the memory. Peers still being retried refresh
        // `next_allowed` on every attempt and so are never pruned.
        map.retain(|_, b| now <= b.next_allowed + ESTABLISH_BACKOFF_CAP);

        let entry = map.entry(peer_id.to_string()).or_insert(EstablishBackoff {
            consecutive: 0,
            next_allowed: now,
        });
        entry.consecutive = entry.consecutive.saturating_add(1);
        let delay = match entry.consecutive.checked_sub(ESTABLISH_FREE_CONSULTATIONS) {
            // Still inside the grace window — full rate, no spacing at all.
            None | Some(0) => std::time::Duration::ZERO,
            Some(over) => ESTABLISH_BACKOFF_BASE
                .saturating_mul(1u32.checked_shl(over - 1).unwrap_or(u32::MAX))
                .min(ESTABLISH_BACKOFF_CAP),
        };
        entry.next_allowed = now + delay;
    }

    /// Clear any §10.3 failure streak for `peer_id` — called from both
    /// pool-insert paths, so *any* connection that reaches the pool resets the
    /// backoff whether it came from a dial or from the seam.
    ///
    /// Deliberately keyed on **pooling**, not on the seam returning `Ok`: a path
    /// that opens and then fails its handshake never becomes a usable
    /// connection, and clearing on `Ok` would let that case retry at full rate
    /// forever — the exact shape this bound exists to stop.
    pub fn note_establish_success(&self, peer_id: &str) {
        self.establish_backoff.lock().unwrap().remove(peer_id);
    }

    /// Insert a `RemoteConnection` (stream transport) into the pool.
    /// Returns the existing entry if another task connected in the
    /// meantime (race resolution).
    pub fn insert(&self, peer_id: &str, conn: RemoteConnection) -> Arc<dyn RemoteEndpoint> {
        self.insert_endpoint(peer_id, Arc::new(conn))
    }

    /// Insert any `RemoteEndpoint` impl into the pool (used by HTTP
    /// outbound which produces an `HttpConnection` rather than a
    /// `RemoteConnection`).
    pub fn insert_endpoint(
        &self,
        peer_id: &str,
        endpoint: Arc<dyn RemoteEndpoint>,
    ) -> Arc<dyn RemoteEndpoint> {
        // A connection reached the pool: whatever produced it, this peer is
        // reachable right now, so any §10.3 failure streak is stale.
        self.note_establish_success(peer_id);
        let mut conns = self.conns.lock().unwrap();
        if let Some(existing) = conns.get(peer_id) {
            return existing.clone();
        }
        conns.insert(peer_id.to_string(), endpoint.clone());
        endpoint
    }

    /// Unconditionally bind `endpoint` as the pooled outbound connection
    /// for `peer_id`, replacing (and dropping) any prior binding.
    ///
    /// For EXPLICIT (re-)dials — `Peer::connect_to` — where the caller
    /// just completed a fresh handshake and intends it to be the live
    /// binding. `insert_endpoint`'s keep-existing semantics are the race
    /// resolution for concurrent implicit dials; applied to an explicit
    /// re-dial they would pin a stale dead connection until a dispatch
    /// error evicts it. A replaced binding's keepalive loop notices the
    /// swap on its next tick and exits.
    pub fn rebind_endpoint(&self, peer_id: &str, endpoint: Arc<dyn RemoteEndpoint>) {
        // Same reasoning as `insert_endpoint`: a live binding clears the streak.
        self.note_establish_success(peer_id);
        self.conns
            .lock()
            .unwrap()
            .insert(peer_id.to_string(), endpoint);
    }

    /// Remove an endpoint from the pool (e.g., on error). The dropped
    /// `Arc` may keep the endpoint alive for any in-flight callers;
    /// transport-specific resources (e.g., the stream's reader task)
    /// are released when the last `Arc` drops — on both targets (K-75; gate
    /// `an_evicted_connection_releases_its_transport.rs`).
    pub fn remove(&self, peer_id: &str) {
        self.conns.lock().unwrap().remove(peer_id);
    }

    /// Register a bidirectional endpoint over an accepted (inbound)
    /// connection for §6.11(b) reentry, keyed by the dialer's peer_id.
    /// Distinct from the outbound `conns` pool — see [`RemoteState`].
    pub fn register_inbound(&self, peer_id: &str, endpoint: Arc<dyn RemoteEndpoint>) {
        self.inbound
            .lock()
            .unwrap()
            .insert(peer_id.to_string(), endpoint);
    }

    /// Look up a reentry endpoint for an accepted connection from `peer_id`.
    pub fn get_inbound(&self, peer_id: &str) -> Option<Arc<dyn RemoteEndpoint>> {
        self.inbound.lock().unwrap().get(peer_id).cloned()
    }

    /// Evict `endpoint` from the outbound pool iff it is still the bound
    /// entry for `peer_id` (`Arc::ptr_eq`), returning whether it was.
    ///
    /// This is the Amendment 12 §A1 no-clobber guard at the pool: a
    /// transport-error demotion fires only when the failed connection is
    /// still the currently-bound one — a concurrent re-dial that already
    /// replaced it owns liveness now and MUST NOT be clobbered.
    pub fn evict_outbound_if_bound(
        &self,
        peer_id: &str,
        endpoint: &Arc<dyn RemoteEndpoint>,
    ) -> bool {
        let mut map = self.conns.lock().unwrap();
        if let Some(existing) = map.get(peer_id) {
            if Arc::ptr_eq(existing, endpoint) {
                map.remove(peer_id);
                return true;
            }
        }
        false
    }

    /// [`evict_outbound_if_bound`](Self::evict_outbound_if_bound) for the
    /// §6.11(b) inbound-reentry registry (its registration is that path's
    /// binding).
    pub fn evict_inbound_if_bound(
        &self,
        peer_id: &str,
        endpoint: &Arc<dyn RemoteEndpoint>,
    ) -> bool {
        let mut map = self.inbound.lock().unwrap();
        if let Some(existing) = map.get(peer_id) {
            if Arc::ptr_eq(existing, endpoint) {
                map.remove(peer_id);
                return true;
            }
        }
        false
    }

    /// ⛔ **S-9 §7.7 — *"Binding a revocation, or a deny entry without
    /// `before`, ends every session with that key"* `[MUST]`** (rev 4, L-10).
    ///
    /// Returns how many pooled endpoints were dropped.
    ///
    /// > *"its sessions close as truncated (§4.0), and a `connect:renew` from
    /// > it is `401 peer_revoked`. A key that is revoked mid-session
    /// > authenticates nothing more on that session than on a new one."*
    ///
    /// ⚠ **Both registries, and the asymmetry is the bug waiting to happen.**
    /// `conns` holds endpoints we dialed and `inbound` holds §6.11(b) reentry
    /// endpoints over connections dialed *at* us — a revoked key is as
    /// dangerous on the one it opened as on the one we opened to it, and
    /// clearing only the pool we happened to think of leaves the other live
    /// with no symptom at all.
    pub fn end_sessions_with(&self, peer_id: &str) -> usize {
        let mut dropped = 0;
        if self.conns.lock().unwrap().remove(peer_id).is_some() {
            dropped += 1;
        }
        if self.inbound.lock().unwrap().remove(peer_id).is_some() {
            dropped += 1;
        }
        dropped
    }
}

/// Dial `addr`, perform the handshake, and rebind the result as the pooled
/// outbound endpoint — the shared body of `Peer::connect_to` and the network
/// handler's connect-if-needed seam (`network_link::PeerNetworkLink::
/// ensure_connected`). Writes the R6 held-session entity, the §3.13
/// `active` connection transition, and the §A3 `connected` status (both
/// dialer-side), then rebinds the endpoint (explicit dial ⇒ this fresh
/// connection becomes the binding unconditionally — a re-dial after the old
/// conn died must not leave the corpse pooled) and starts §5 keepalive.
///
/// **Public so owned-`Arc<PeerShared>` callers dial through the SAME primitive
/// as `Peer::connect_to`.** Every binding that needed to connect from an owned
/// shared handle (to avoid holding a `&Peer` borrow across the network await) —
/// the SDK `PeerContext::connect_to`, the wasm worker host, the browser app's
/// Direct arm — had reimplemented connect as a bare `perform_connect_with_dispatch`
/// plus `remote.insert`, silently dropping all four post-handshake writes above.
/// Most consequentially there was no `system/peer/status=connected` write, so the
/// Amendment 12 §A3 liveness surface was never produced for connections those arms
/// established. Call THIS instead (it takes `&Arc<PeerShared>`, so there is no
/// `&Peer`-across-await problem to dodge); do not hand-roll the handshake.
///
/// ⛔ **A dial is one write scope** (`entity_store::scope`,
/// `PLAN-2026-11-18-a` step 1): the held grant, the session entity, the
/// connection state and the liveness status it writes commit together before
/// the endpoint is handed back, and a commit that failed is the dial's `Err`.
/// Called from a dispatch it joins that scope; from the app, a worker message
/// or a spawned delivery it is its own root, where it wrote unscoped before.
pub async fn connect_and_pool(
    shared: &Arc<crate::PeerShared>,
    addr: &str,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    let (dialed, kept) = entity_store::scope::run(connect_and_pool_unscoped(shared, addr)).await;
    dialed.and_then(|endpoint| kept.map(|()| endpoint).map_err(PeerError::from))
}

/// [`connect_and_pool`]'s body, outside a scope.
async fn connect_and_pool_unscoped(
    shared: &Arc<crate::PeerShared>,
    addr: &str,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    // §4.0a: the address names its binding, and the transport beneath it is
    // what the connector dials. `ecs` for an address that names none.
    let (channel, transport_addr) = crate::session_link::split_dial_address(addr);
    // ⛔ K-73: this road is bounded exactly as the lazy one is — one deadline
    // for the connect and the handshake.
    let deadline = web_time::Instant::now() + DEFAULT_ESTABLISH_TIMEOUT;
    let conn = until_deadline(deadline, shared.connector.connect(&transport_addr))
        .await
        .map_err(|()| {
            PeerError::ConnectionError(format!(
                "connect to {}: no connection within the {:?} establishment deadline",
                addr, DEFAULT_ESTABLISH_TIMEOUT
            ))
        })?
        .map_err(|e| PeerError::ConnectionError(format!("connect to {}: {}", addr, e)))?;
    // §6.11(b): hand the reader a reentry dispatch context so deliveries
    // the remote pushes back over this connection (e.g. subscription
    // notifications when we run no listener it could dial) are dispatched
    // locally and answered, rather than dropped as unexpected EXECUTEs.
    let remote = perform_connect_granting(
        conn,
        &shared.keypair,
        shared.config.home_hash_format,
        Some(shared.clone()),
        None,
        // §4.4: dial-by-address. No §3 rendezvous key was mutually brought, so
        // this is the **asymmetric** establishment §6.6 describes — one party
        // requested service — and it MUST NOT mint the reciprocal grant.
        false,
        channel,
        deadline,
    )
    .await?;
    let remote_peer_id = remote.remote_peer_id.clone();
    // §6.5 dialer-side ingestion — the step this road used to skip (`K-27`).
    keep_the_held_connection_grant(
        &remote,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        &shared.remote.retentions,
        &remote_peer_id,
    )
    .await;
    // R6 §9: write dialer-side held_capability before pooling.
    write_held_session_entity(
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        shared.peer_id.as_str(),
        &remote,
    )
    .await?;
    // §3.13 establish transition (ruling C) + §A3 `connected` write
    // (§6.2, dialer side) carrying the `connection` path ref.
    let conn_path = crate::connection_state::write_connection_active(
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        shared.peer_id.as_str(),
        &remote.remote_peer_id,
        &remote.remote_identity_hash,
        crate::connection_state::transport_label(addr),
        addr,
        // CH-PY-3: the binding this session ran over, recorded and never
        // defaulted.
        Some(remote.channel()),
    )
    .await;
    crate::liveness::write_connected_status(
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        shared.peer_id.as_str(),
        &remote.remote_peer_id,
        &remote.remote_identity_hash,
        conn_path,
    )
    .await;
    let endpoint: Arc<dyn RemoteEndpoint> = Arc::new(remote);
    shared
        .remote
        .rebind_endpoint(&remote_peer_id, endpoint.clone());
    crate::keepalive::spawn_keepalive(
        shared,
        remote_peer_id,
        &endpoint,
        crate::keepalive::Role::Dialed,
    );
    Ok(endpoint)
}

/// Get or create a pooled connection to a remote peer.
///
/// Returns a mutex-guarded connection. The caller must lock it for the
/// duration of their request-response exchange.
///
/// On connection failure, the pool entry is NOT created.
/// On send/recv failure, the caller should call `pool.remove(peer_id)`.
///
/// ⛔ **A dial is one write scope** (`entity_store::scope`,
/// `PLAN-2026-11-18-a` step 1): the held grant, the session entity, the
/// connection state and the liveness status it writes commit together before
/// the endpoint is handed back, and a commit that failed is the dial's `Err`.
/// Called from a dispatch it joins that scope; from the app, a worker message
/// or a spawned delivery it is its own root, where it wrote unscoped before.
#[allow(clippy::too_many_arguments)]
pub async fn get_or_connect(
    pool: &RemoteState,
    peer_id: &str,
    keypair: &IdentityKeypair,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    connector: &dyn Connector,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    let (dialed, kept) = entity_store::scope::run(get_or_connect_unscoped(
        pool,
        peer_id,
        keypair,
        content_store,
        pipeline,
        local_peer_id,
        connector,
        home_format,
        reentry,
        None,
    ))
    .await;
    dialed.and_then(|endpoint| kept.map(|()| endpoint).map_err(PeerError::from))
}

/// ⛔ **As [`get_or_connect`] with no reentry, but a dial it makes still sends
/// this peer's `authenticate.grant`** (core §4.4: *"a serving peer that dials
/// sends `grant`"*; go `-25-s`: the capability system has no exempt
/// connections). For the relay forwarder: its next-hop links stay
/// response-only — never a way back into this peer — so `reentry` is `None`,
/// and `grant_from` is read by the dial's grant mint and by nothing else.
#[cfg(feature = "relay")]
#[cfg(feature = "relay")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn get_or_connect_granting(
    pool: &RemoteState,
    peer_id: &str,
    keypair: &IdentityKeypair,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    connector: &dyn Connector,
    home_format: u8,
    grant_from: Option<Arc<crate::PeerShared>>,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    let (dialed, kept) = entity_store::scope::run(get_or_connect_unscoped(
        pool,
        peer_id,
        keypair,
        content_store,
        pipeline,
        local_peer_id,
        connector,
        home_format,
        None,
        grant_from,
    ))
    .await;
    dialed.and_then(|endpoint| kept.map(|()| endpoint).map_err(PeerError::from))
}

/// [`get_or_connect`]'s body, outside a scope.
#[allow(clippy::too_many_arguments)]
async fn get_or_connect_unscoped(
    pool: &RemoteState,
    peer_id: &str,
    keypair: &IdentityKeypair,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    connector: &dyn Connector,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
    grant_from: Option<Arc<crate::PeerShared>>,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    // Check pool first
    if let Some(conn) = pool.get(peer_id) {
        tracing::debug!(remote_peer = %peer_id, "reusing pooled connection");
        return Ok(conn);
    }

    // §10.3 obligation 5 — single-flight establishment per peer. Hold the
    // per-peer gate across the dial/traversal below so only ONE `establish_live`
    // (fresh RTCPeerConnection / session_id / offer over WebRTC) is ever in
    // flight per peer. Without it, N pool-misses each spawn a fresh negotiation
    // → N deposits pile into the rendezvous bucket and the channel opens only on
    // lucky overlap — brute force that hammers the shared carrier (the fan-in
    // face of the obligation-4 discipline). Held to the end of the function.
    let mut dial_gate = pool.dial_gate(peer_id).await;
    // Double-check: another caller may have established while we awaited the
    // gate — reuse its pooled connection rather than dial a second time.
    if let Some(conn) = pool.get(peer_id) {
        tracing::debug!(remote_peer = %peer_id, "reusing pooled connection (post-gate)");
        return Ok(conn);
    }
    // ⛔ K-73: the dial this caller queued behind failed — end with it, rather
    // than starting another that waits out its own deadline while the rest of
    // the queue waits behind THAT one.
    if let Some(error) = dial_gate.failed_while_waiting() {
        return Err(PeerError::ConnectionError(format!(
            "the dial to {} in flight when this request arrived failed: {}",
            peer_id, error
        )));
    }

    let dialed = dial_under_gate(
        pool,
        peer_id,
        keypair,
        content_store,
        pipeline,
        local_peer_id,
        connector,
        home_format,
        reentry,
        grant_from,
    )
    .await;
    dial_gate.record(dialed.as_ref().map(|_| ()));
    dialed
}

/// [`get_or_connect_unscoped`]'s dial, run under the per-peer gate after the
/// pool missed. Every error it returns is recorded on the gate for the callers
/// queued behind it.
#[allow(clippy::too_many_arguments)]
async fn dial_under_gate(
    pool: &RemoteState,
    peer_id: &str,
    keypair: &IdentityKeypair,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    connector: &dyn Connector,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
    grant_from: Option<Arc<crate::PeerShared>>,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    let location_index: &dyn LocationIndex = pipeline;
    // Resolve address and connect.
    //
    // §6.11(b) reentry fallback: if this peer has no dialable transport
    // address (e.g. a validator / browser peer that dialed us but runs no
    // listener), reuse an accepted inbound connection from it — dispatch
    // back over the same socket. Consulted ONLY on resolution miss, so
    // peers that ARE independently dialable keep the normal dial path
    // (matches Go's "inbound fallback fires only when transport-profile
    // resolution misses" ruling).
    let addr = match resolve_transport_address(
        peer_id,
        content_store,
        location_index,
        local_peer_id,
    )
    .await
    {
        Ok(a) => a,
        // ⛔ A profile this peer could not READ is not a resolution miss: the
        // fallbacks below are for a peer with no durable profile.
        Err(PeerError::Storage(e)) => return Err(PeerError::Storage(e)),
        Err(e) => {
            if let Some(inbound) = pool.get_inbound(peer_id) {
                tracing::debug!(
                    remote_peer = %peer_id,
                    "reentry: no transport address; dispatching over accepted inbound connection"
                );
                return Ok(inbound);
            }
            // §10 step 3b — the EXTENSION-NETWORK §10.3 live-establishment seam
            // (A14). Durable-profile resolution has failed, but the peer may be
            // reachable *right now* by traversal. `None` — including nothing
            // registered — falls through to the same error as before, which is
            // A14's byte-identical no-regression property.
            //
            // Consulted AFTER §6.11(b) inbound reentry: reusing a socket the
            // peer already opened to us is strictly cheaper than punching a new
            // one, and reentry is part of resolving *this* peer rather than an
            // escalation past it. Flagged to arch rather than assumed.
            //
            // Ordered BEFORE the §10.2 delivery fallback (MUST, §10.3) — which
            // this tree does not implement, so the ordering holds trivially and
            // is not evidence for the rule. See the punch scope checkpoint.
            if let Some(path) = try_establish_live(pool, peer_id, reentry.as_ref()).await {
                let punched_addr = path.connection.remote_addr.clone();
                return adopt_transport_connection(
                    pool,
                    peer_id,
                    keypair,
                    content_store,
                    pipeline,
                    local_peer_id,
                    home_format,
                    reentry,
                    grant_from,
                    path.connection,
                    &punched_addr,
                    // §7.4.1: the establisher reports the role; this path never
                    // guesses one, which is what produced the crossed handshake.
                    path.role,
                    // §4.4: and it reports whether a §3 rendezvous key was
                    // mutually brought, which decides the reciprocal mint.
                    path.established_via_rendezvous_key,
                    // The traversal spent its own budget; the handshake over
                    // the path it opened gets one of its own (K-73).
                    web_time::Instant::now() + DEFAULT_ESTABLISH_TIMEOUT,
                )
                .await;
            }
            return Err(e);
        }
    };

    tracing::debug!(remote_peer = %peer_id, addr = %addr, transport = connector.transport_type(), "connecting to remote peer");

    // ⛔ K-73 / §4.10(i) (`-41-B` G14, DRAFT 10): ONE deadline for the
    // establishment — every transport road below, its connect AND the
    // handshake after it.
    let deadline = web_time::Instant::now() + DEFAULT_ESTABLISH_TIMEOUT;

    // R1 (PROPOSAL-TRANSPORT-FAMILY-LIVE-REACHABILITY §7.3): branch
    // by URL scheme. `http://` / `https://` use the request/response
    // HttpConnection path (POST per EXECUTE, X-Entity-Session
    // correlation); everything else (`tcp://` / `ws://` / `wss://` /
    // `memory://` / `xworker://` / future schemes the user wired
    // through MultiConnector) goes through the stream-transport
    // Connector + perform_connect.
    #[cfg(all(feature = "http-live", not(target_arch = "wasm32")))]
    {
        if addr.starts_with("http://") || addr.starts_with("https://") {
            // Fenced today (A-R14-2: no I/O, an immediate refusal), and under
            // the deadline anyway, so un-fencing it cannot bring back an
            // unbounded connect (go G-01d-2).
            let http = until_deadline(
                deadline,
                crate::http_connection::HttpConnection::connect(&addr, keypair, home_format),
            )
            .await
            .map_err(|()| {
                PeerError::ConnectionError(format!(
                    "http connect to {} at {}: no connection within the {:?} establishment deadline",
                    peer_id, addr, DEFAULT_ESTABLISH_TIMEOUT
                ))
            })?
            .map_err(|e| {
                    PeerError::ConnectionError(format!(
                        "http connect to {} at {}: {}",
                        peer_id, addr, e
                    ))
                })?;
            // §3.13 establish transition (ruling C, full-conformance
            // surface): record how we are attached, then the Amendment 12
            // §A3 `connected` write (§6.2, dialer side) carrying the
            // `connection` path ref.
            let conn_path = crate::connection_state::write_connection_active(
                content_store,
                pipeline,
                local_peer_id,
                http.remote_peer_id(),
                &http.remote_identity_hash(),
                crate::connection_state::transport_label(&addr),
                &addr,
                // ⚠ **No registered binding ran here**: `http-poll` has no §4.0
                // session (`A-R14-2`), so there is no name to record and
                // inventing `"ecs"` would be a record of something that did not
                // happen. Filed as `A-R15-1`.
                None,
            )
            .await;
            crate::liveness::write_connected_status(
                content_store,
                pipeline,
                local_peer_id,
                http.remote_peer_id(),
                &http.remote_identity_hash(),
                conn_path,
            )
            .await;
            let endpoint: Arc<dyn RemoteEndpoint> = Arc::new(http);
            let won = pool.insert_endpoint(peer_id, endpoint.clone());
            if Arc::ptr_eq(&won, &endpoint) {
                if let Some(ref shared) = reentry {
                    crate::keepalive::spawn_keepalive(
                        shared,
                        peer_id.to_string(),
                        &won,
                        crate::keepalive::Role::Dialed,
                    );
                }
            }
            return Ok(won);
        }
    }

    // ⛔ **THE BINDING SCHEME IS STRIPPED BEFORE THE CONNECTOR SEES IT, AND
    // THE FULL ADDRESS IS WHAT THE SESSION LAYER READS `[MUST]`** (§4.0a; S-26,
    // second half).
    //
    // `split_dial_address` returns *(the binding this address names, the
    // transport address beneath it)*. The connector dials the second; the
    // first reaches the session through `adopt_transport_connection`, which
    // re-splits `addr` for exactly that. **So this call gets `transport_addr`
    // and `adopt_transport_connection` gets `addr`** — two different values on
    // purpose, and conflating them is a defect in whichever direction you
    // conflate them.
    //
    // ⛔ **MEASURED, not foreseen, and it is S-26's own lesson arriving a
    // second time in one commit.** Teaching the *resolver* to emit
    // `plain://host:port` (R-6) made every such dial fail at the connector:
    // `strip_prefix("tcp://").unwrap_or(addr)` left the scheme on, so the TCP
    // connector tried to resolve `plain://127.0.0.1:34481` as a host and port.
    // go's row then reported *"the target never dialed the counterpart's plain
    // profile"* — a different sentence from the *"opened with ECS"* it
    // reported before, which is how we knew the resolver half had landed and
    // the dial half had not.
    //
    // ⚠ **`connect_and_pool` already did this and this path did not.** One
    // address string, two dial sites, and only one of them split it — the
    // unit row for R-6 asserts the resolver's RETURN VALUE and so could not
    // see the second site at all. The instrument was the cross-impl row, as
    // `CONFORMANCE-GATES.md` says it is for anything with a seam in it.
    let (_binding, transport_addr) = crate::session_link::split_dial_address(&addr);
    let transport_conn = until_deadline(deadline, connector.connect(&transport_addr))
        .await
        .map_err(|()| {
            PeerError::ConnectionError(format!(
                "connect to {} at {}: no connection within the {:?} establishment deadline",
                peer_id, addr, DEFAULT_ESTABLISH_TIMEOUT
            ))
        })?
        .map_err(|e| {
            PeerError::ConnectionError(format!("connect to {} at {}: {}", peer_id, addr, e))
        })?;

    adopt_transport_connection(
        pool,
        peer_id,
        keypair,
        content_store,
        pipeline,
        local_peer_id,
        home_format,
        reentry,
        grant_from,
        transport_conn,
        &addr,
        // An ordinary dial settles §7.4.1 for free: exactly one side dialed, so
        // this side is the client. Unchanged behaviour, now stated.
        crate::live_establish::HandshakeRole::Initiator,
        // §4.4: this arm dialed a *resolved transport endpoint* — a durable
        // profile address. No §3 key was mutually brought, so no reciprocal
        // mint. (Resolution is not authority: §7 ruling, 2026-08-05.)
        false,
        deadline,
    )
    .await
}

/// Run the handshake over an established transport connection and take it all
/// the way to a pooled, keepalive'd endpoint.
///
/// **Extracted so the §10.3 traversal path and the ordinary dial path are the
/// same code, not merely the same shape.** A13/A14 put two MUSTs on a punched
/// connection — that it is an *ordinary* transport, never published as a
/// durable `system/peer/transport/*` profile, and that it runs §5 keepalive —
/// and both hold here structurally: a traversal connection reaches the pool
/// through this function or not at all, and this function publishes no profile.
///
/// `addr` is the human-readable remote endpoint used for the §3.13 connection
/// state write and its transport label. A traversal caller passes the punched
/// connection's own `remote_addr`, which is the observed peer address — a
/// session-scoped fact recorded on the *connection*, never on a transport
/// profile (`EXTENSION-NETWORK.md` §6.7.3).
#[allow(clippy::too_many_arguments)]
async fn adopt_transport_connection(
    pool: &RemoteState,
    peer_id: &str,
    keypair: &IdentityKeypair,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
    grant_from: Option<Arc<crate::PeerShared>>,
    transport_conn: crate::transport::Connection,
    addr: &str,
    role: crate::live_establish::HandshakeRole,
    established_via_rendezvous_key: bool,
    deadline: web_time::Instant,
) -> Result<Arc<dyn RemoteEndpoint>, PeerError> {
    // §7.4.1 `[cross-peer seam — MUST]`: the handshake role follows the
    // signaling role, and only the establisher knows it. An ordinary dial is
    // always `Initiator` — exactly one side dialed, so the role is free — and
    // that path is unchanged. A traversed path is the case this exists for.
    if role == crate::live_establish::HandshakeRole::Responder {
        return serve_traversed_connection(peer_id, reentry, transport_conn).await;
    }
    // The dispatch context is threaded to the reader (reentry) AND to the
    // §5 keepalive spawn below — clone the Arc before the move.
    let keepalive_shared = reentry.clone();
    // §4.0a: whichever binding this address names. A traversed path carries no
    // scheme, so it is `ecs` — the floor, and the only binding a browser leg
    // can complete (channel §5).
    let (channel, _) = crate::session_link::split_dial_address(addr);
    let conn = perform_connect_granting(
        transport_conn,
        keypair,
        home_format,
        reentry,
        grant_from,
        // §4.4: the establisher's own classification, carried on `LivePath`.
        // True for both establishers in this crate — the §7 punch meets at the
        // §3.2 `pair` key and the §6.5 browser leg at its rendezvous key — but
        // it is the key that decides, never the fact of having traversed.
        established_via_rendezvous_key,
        channel,
        deadline,
    )
    .await
    .map_err(|e| PeerError::ConnectionError(format!("handshake with {}: {}", peer_id, e)))?;

    // §6.5 envelope-signature ingestion, dialer side — see
    // [`keep_the_held_connection_grant`], which both dial roads call.
    keep_the_held_connection_grant(&conn, content_store, pipeline, &pool.retentions, peer_id).await;

    // R6 (PROPOSAL §9 rulings) — write the dialer-side
    // `held_capability` on `/{local_peer_id}/system/peer/session/
    // {remote_peer_id}`. Preserves any pre-existing
    // `minted_capability` from a prior inbound dial from this peer
    // (§9.1 R6-a — one entity per peer, two cap fields).
    write_held_session_entity(content_store, pipeline, local_peer_id, &conn).await?;

    // §3.13 establish transition (ruling C, full-conformance surface):
    // record how we are attached, then the Amendment 12 §A3 `connected`
    // write (§6.2, dialer side) carrying the `connection` path ref.
    let conn_path = crate::connection_state::write_connection_active(
        content_store,
        pipeline,
        local_peer_id,
        &conn.remote_peer_id,
        &conn.remote_identity_hash,
        crate::connection_state::transport_label(addr),
        addr,
        Some(conn.channel()),
    )
    .await;
    crate::liveness::write_connected_status(
        content_store,
        pipeline,
        local_peer_id,
        &conn.remote_peer_id,
        &conn.remote_identity_hash,
        conn_path,
    )
    .await;

    // Insert into pool (handles race if another task connected
    // simultaneously). §5 keepalive runs per pooled outbound connection:
    // only the endpoint that WON the slot spawns a loop (a race loser is
    // dropped and must not ping).
    let endpoint: Arc<dyn RemoteEndpoint> = Arc::new(conn);
    let won = pool.insert_endpoint(peer_id, endpoint.clone());
    if Arc::ptr_eq(&won, &endpoint) {
        if let Some(ref shared) = keepalive_shared {
            crate::keepalive::spawn_keepalive(
                shared,
                peer_id.to_string(),
                &won,
                crate::keepalive::Role::Dialed,
            );
        }
    }
    Ok(won)
}

/// §7.4.1's responder half: **serve** the HELLO exchange on a traversed path,
/// then dispatch back over the same connection.
///
/// > §7.4.1 `[cross-peer seam — MUST]`: *"the peer that answered with
/// > `connect-response` — the responder — **serves** it."*
///
/// The counterpart is running the client half concurrently. If this side ran
/// the client half too — which is what every traversed path did before this
/// existed — both peers send HELLO and each reads the other's request where it
/// expected its own response. That is §7.4.1's first named failure, and it is
/// what `entity-browser-rust`'s rung-1 hit the moment the data channel finally
/// stayed open:
///
/// ```text
/// parse hello response: invalid: expected system/protocol/execute/response,
/// got system/protocol/execute
/// ```
///
/// # Why this still returns a usable outbound endpoint
///
/// We are here because dispatch wanted to *send* something, so serving is not
/// enough on its own — but it is sufficient, because serving is exactly how a
/// peer acquires a reentry endpoint. `handle_connection` completes the server
/// handshake and registers an `InboundReentryEndpoint` (`connection.rs`), which
/// is the same object §6.11(b)'s reentry fallback hands back for a peer that
/// dialed us and runs no listener. So the responder dispatches back over the
/// socket it just served, with no punch-aware branch anywhere below — §10.3
/// obligation 1's "a traversed connection is an ordinary transport".
///
/// The wait is a poll rather than a signal because registration happens inside
/// `handle_connection` after the auth exchange, and plumbing a notification out
/// of it would reach into the shared accept path for one caller's benefit. The
/// budget is deliberately short: the handshake is already in flight on an open
/// connection, so this is waiting on a round trip, not on traversal.
///
/// # Why the future is boxed
///
/// This closes a real cycle: `handle_connection` runs `dispatch_request`,
/// dispatch can reach the §10.3 seam, and the seam can land back here. That is
/// reachable in practice — peer A serves B while dispatching to C, and C is B —
/// so it is not an artefact to be designed away. An `async fn` would make the
/// opaque future type infinitely sized (`cycle detected when borrow-checking
/// handle_connection`); a `dyn Future` is concrete and breaks it.
fn serve_traversed_connection(
    peer_id: &str,
    reentry: Option<Arc<crate::PeerShared>>,
    conn: crate::transport::Connection,
) -> ServedHandshake<'_> {
    Box::pin(async move {
        // Serving needs the peer's own dispatch context — there is no way to answer
        // a HELLO without the identity and handlers behind it. A seam registered on
        // a context that cannot serve is a wiring error, not a traversal failure.
        let shared = reentry.ok_or_else(|| {
            PeerError::ConnectionError(format!(
                "§7.4.1: {} answered the §6.5 negotiation, so this peer must SERVE the \
             handshake, but no dispatch context was threaded to the seam",
                peer_id
            ))
        })?;

        let serving = shared.clone();
        // Detached on purpose: this loop lives as long as the connection does, and
        // outlives the dispatch that triggered it. Same shape as the accept loop in
        // `server.rs`, which is the point — the responder is served by exactly the
        // path an accepted connection is.
        crate::runtime::spawn(async move {
            // `Box::pin` breaks a genuine async cycle: `handle_connection` dispatches,
            // dispatch can reach the §10.3 seam, and the seam can land back here. The
            // recursion is real (peer A serves B while dispatching to C, which is B)
            // and only reachable through a spawn, so an indirection is the whole fix
            // — without it the opaque future type is infinitely sized.
            let served = Box::pin(crate::connection::handle_connection(conn, serving)).await;
            if let Err(e) = served {
                tracing::warn!(error = %e, "§7.4.1: serving a traversed connection failed");
            }
        });

        // `handle_connection` registers on `shared.remote`, so read it from there
        // rather than from a `pool` handle that may not be the same `RemoteState`.
        for _ in 0..RESPONDER_REENTRY_POLLS {
            if let Some(endpoint) = shared.remote.get_inbound(peer_id) {
                // §6.5 mutual minting: the counterpart (the dialer) sends its
                // reciprocal reentry grant a beat AFTER its client handshake
                // completes — just after the endpoint registers here. We are
                // about to dispatch back over this endpoint, so wait briefly for
                // the grant to land, otherwise this first dispatch races it and
                // fails with `no originating authority`. Best-effort: if it never
                // arrives (a counterpart that sends none), fall through and
                // return the endpoint anyway — unchanged pre-mutual-minting
                // behavior. See PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING.
                for _ in 0..REENTRY_GRANT_POLLS {
                    if endpoint.originating_capability().is_some() {
                        break;
                    }
                    crate::runtime::sleep_ms(RESPONDER_REENTRY_POLL_MS).await;
                }
                tracing::debug!(
                    remote_peer = %peer_id,
                    have_grant = endpoint.originating_capability().is_some(),
                    "§7.4.1: served the traversed handshake; dispatching back over it"
                );
                return Ok(endpoint);
            }
            crate::runtime::sleep_ms(RESPONDER_REENTRY_POLL_MS).await;
        }
        Err(PeerError::ConnectionError(format!(
            "§7.4.1: served the traversed path to {} but no reentry endpoint appeared \
         within {}ms — the counterpart never completed the client handshake",
            peer_id,
            RESPONDER_REENTRY_POLLS * RESPONDER_REENTRY_POLL_MS
        )))
    })
}

/// The boxed return of [`serve_traversed_connection`]. `Send` follows the same
/// split the rest of this crate uses: unconditional natively, dropped on wasm32
/// where the browser handles behind a `Connection` are not `Send`.
#[cfg(not(target_arch = "wasm32"))]
type ServedHandshake<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Arc<dyn RemoteEndpoint>, PeerError>> + Send + 'a>,
>;
#[cfg(target_arch = "wasm32")]
type ServedHandshake<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Arc<dyn RemoteEndpoint>, PeerError>> + 'a>,
>;

/// How long the §7.4.1 responder waits for its own `handle_connection` to
/// finish the server handshake and register the reentry endpoint. Short by
/// design: the connection is already open and the counterpart's HELLO is in
/// flight, so this waits on one round trip.
const RESPONDER_REENTRY_POLLS: u64 = 200;
const RESPONDER_REENTRY_POLL_MS: u64 = 25;
/// §6.5 mutual minting: how many `RESPONDER_REENTRY_POLL_MS` beats the responder
/// waits for the dialer's reciprocal reentry grant to land before dispatching
/// back (≈1s). Short — the grant is one frame the counterpart sends immediately
/// after its handshake, already in flight on the open channel.
///
/// **This is our production bound and it is deliberately not
/// [`RECIPROCAL_GRANT_VECTOR_FLOOR_MS`]** — see that constant for why the two
/// must not be merged.
const REENTRY_GRANT_POLLS: u64 = 40;

/// The **conformance-vector** floor for the §6.5 (b) grant-received wait
/// (EXTENSION-SIGNALING §6.5 (b) *Delivery + timing*, arch ruling 2026-08-05 Q3;
/// `entity-core-go`'s `peer.ReciprocalGrantVectorFloor` is the same 2s).
///
/// A vector that waits only as long as *this* peer's production bound fails a
/// slower-but-correct counterpart, which is a conformance verdict about our own
/// impatience rather than about the peer under test. So a test that measures the
/// reciprocal grant waits the floor.
///
/// **It must never be collapsed into [`REENTRY_GRANT_POLLS`]**, in either
/// direction: the production bound is impl-local by ruling (§11.4) and MAY be
/// shorter — ours is, at ≈1s — while the floor is a cross-impl tolerance that
/// MUST NOT shrink to whatever we happen to run today. They are the same order
/// of magnitude by coincidence, and a future tuning of one is not a licence to
/// move the other.
pub const RECIPROCAL_GRANT_VECTOR_FLOOR_MS: u64 = 2000;

/// Consult the §10.3 seam, if one is registered on this dispatch context.
///
/// `None` covers all three of "no traversal extension installed", "no carrier
/// configured", and "traversal was attempted and failed" — deliberately
/// indistinguishable to the ladder, because §10.3 makes a failed traversal a
/// *fall-through*, never an error. A platform without the §7.3 socket options
/// lands here too.
async fn try_establish_live(
    pool: &RemoteState,
    peer_id: &str,
    reentry: Option<&Arc<crate::PeerShared>>,
) -> Option<crate::live_establish::LivePath> {
    let seam = reentry?.live_establish.as_ref()?;

    // The sequential bound (see `live_establish::ESTABLISH_FREE_CONSULTATIONS`).
    // Obligation 5 already bounds *concurrent* consultations per peer at the
    // pool; this bounds *consecutive* ones, which is what an unreachable peer
    // actually produces — the caller re-dispatches, each consultation is
    // individually conformant, and the series is unbounded.
    //
    // Read AFTER the seam lookup on purpose: a peer with no establisher
    // registered must not accumulate a streak for a consultation that never
    // happened, or the additive no-regression property would acquire state.
    if let Some(remaining) = pool.establish_cooldown_remaining(peer_id) {
        tracing::debug!(
            remote_peer = %peer_id,
            cooldown_ms = remaining.as_millis() as u64,
            "step 3b: skipping the §10.3 seam — consecutive failures for this peer \
             are being spaced out; falling through as if no path came up"
        );
        return None;
    }

    tracing::debug!(
        remote_peer = %peer_id,
        "step 3b: no durable profile; consulting the §10.3 live-establishment seam"
    );
    // Charge the consultation BEFORE awaiting it, not on its result. A dropped
    // future (dispatch timeout, abandoned surface) produces no result to charge,
    // and the negotiation it started has already reached the carrier — so
    // recording at the outcome silently exempts exactly the attempts a loaded or
    // impatient caller makes most of. The streak is cleared when a connection
    // reaches the pool (`note_establish_success` from the insert paths), never
    // on `Ok` here: a path that opens and then fails its handshake is not a
    // reachable peer.
    pool.note_establish_attempt(peer_id);
    // §10.3: the seam MUST carry a deadline. This is the *dispatch* caller, so
    // the policy owns its own exchange budget (§7.2 — up to 3). The §4.1
    // reconnection path constructs `EstablishCtx::reconnect` instead, which
    // caps the policy at one third-party exchange (§7.2.1); that call site
    // arrives with rung 4.
    let ctx = crate::live_establish::EstablishCtx::dispatch(
        web_time::Instant::now() + crate::live_establish::DEFAULT_TRAVERSAL_BUDGET,
    );
    match seam.establish_live(ctx, peer_id).await {
        Ok(path) => Some(path),
        // **Every variant falls through identically.** The seam carries a reason
        // so this line can name it; it is not a branch. §10.3 makes a failed
        // traversal a fall-through and §7.1 step 6 makes relay the outcome, so
        // turning `Refused` into a dispatch error here would be a conformance
        // break rather than a refinement.
        //
        // `Refused` is `warn!` and the rest `debug!` purely because a policy
        // decision about a *reachable* counterpart is the one an operator must
        // not read as a NAT problem — the mis-read that cost this cohort three
        // separate per-impl patches before the reason survived the seam at all.
        Err(e) => {
            match &e {
                crate::live_establish::LiveEstablishError::Refused { .. } => tracing::warn!(
                    remote_peer = %peer_id,
                    error = %e,
                    "§10.3: the live path was REFUSED by policy, not by connectivity; \
                     falling through to relay"
                ),
                _ => tracing::debug!(
                    remote_peer = %peer_id,
                    error = %e,
                    "§10.3: no live path; falling through"
                ),
            }
            None
        }
    }
}

/// §6.5 envelope-signature ingestion on the dialer side, plus the retention
/// that keeps the held connection grant alive while it is held.
///
/// ⛔ **ONE FUNCTION BECAUSE THERE ARE TWO DIAL ROADS (`K-27`).** This block
/// used to sit inline in `adopt_transport_connection` (the lazy
/// `get_or_connect` road) and nowhere in [`connect_and_pool`] (the explicit
/// `connect_to` road every binding uses). A peer that dialled explicitly
/// therefore held the responder's capability with neither its signature nor
/// the granter's identity resolvable locally, so `collect_chain_bundle`
/// returned `Unreachable` on it, the credential relaxed nothing, and every
/// outbound sub-dispatch whose handler grant left `peers` absent was refused
/// by PD-2 at Dimension 4 — `revision:pull`, measured from
/// `entity-browser-rust`. The lazy road worked, which is why nothing went red.
/// Gate: `revision::tests::a_two_peer_pull_over_an_explicit_dial_merges_the_remotes_records`
/// in `bindings/sdk`.
async fn keep_the_held_connection_grant(
    conn: &RemoteConnection,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    retentions: &entity_store::Retentions,
    peer_id: &str,
) {
    // §6.5 envelope-signature ingestion, dialer side.
    //
    // The inbound EXECUTE path has always run this (`connection.rs`, before
    // handler resolution); the **connect response** never did, and it is the one
    // envelope that carries the signature over the capability the responder just
    // minted for us. So this peer held a connection grant whose granter's
    // signature was in `auth_included` — live, in memory, on the connection —
    // and bound at no path, which means `collect_chain_bundle` could not find it
    // (it resolves signatures only through the §3.5 invariant pointer) and any
    // chain rooted at that grant was unverifiable **locally**.
    //
    // That was invisible until 0.8.2.17: the far side verifies against its own
    // store, where its own signature is bound, so every cross-peer dispatch
    // worked. PD-2's presented-authority arm is the first code that has to
    // verify a target-minted credential *here*, and it failed `MissingSignature`
    // at the chain root on `follow(Continuation)`'s standing leg — a legitimate
    // credential, refused for want of a signature we were holding.
    //
    // Best-effort by the same rule as the inbound path: a malformed or
    // unresolvable signature is skipped, and only a genuine path conflict is an
    // error — which is not fatal to a connection that is otherwise established,
    // so it is logged rather than propagated.
    keep_a_held_grant(
        &conn.capability,
        &conn.auth_included,
        content_store,
        pipeline,
        retentions,
        peer_id,
    )
    .await;
}

/// The body of [`keep_the_held_connection_grant`], over any grant this peer
/// holds from `peer_id` and the entities that arrived with it — the
/// handshake's, and a `connect:renew`'s ([`renew_held_grant`]).
async fn keep_a_held_grant(
    held: &Entity,
    included: &HashMap<Hash, Entity>,
    content_store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    retentions: &entity_store::Retentions,
    peer_id: &str,
) {
    let included: std::collections::BTreeMap<Hash, Entity> =
        included.iter().map(|(h, e)| (*h, e.clone())).collect();
    // `None` root: `auth_included` is the handshake's collected set and the
    // authenticate response's root is not retained here. Nothing is lost —
    // §4.6's handshake signature targets the **authenticate params entity**,
    // not the EXECUTE root, so 0.8.3.18's subject does not occur on this
    // carrier. See `ingest_envelope_signatures`' parameter doc.
    // ⛔ **The dialer HOLDS this capability, so it keeps its granter's
    // signature** (post-`0.8.3.30` C §2 items 3a, 3b: *"a peer that
    // receives such a capability and will present it onward keeps its
    // links' signatures itself"*). Carrying persists nothing, so the token
    // is retained while it is held — until its `expires_at` — and then the
    // responder's signature over it is kept through `keep`.
    retentions.retain_until(
        &entity_store::effect_at("connection/held", &held.content_hash.to_hex()),
        held.content_hash,
        entity_capability::CapabilityToken::from_entity(held)
            .ok()
            .and_then(|t| t.expires_at),
    );
    // Through the awaited keep (step 5): an identity this peer could not READ
    // and a keep the store could not do are logged here, as a path conflict
    // was — the connection stands either way.
    if let Err(e) = crate::ingest::ingest_envelope_signatures_async(
        None,
        &included,
        content_store,
        pipeline,
        retentions,
    )
    .await
    {
        tracing::warn!(
            peer = %peer_id,
            error = %e,
            "connect-response signature ingestion failed; chains rooted at \
             this connection grant may not verify locally"
        );
    }
}

/// ⭐ **`connect:renew`, dialer side** (§4.4) — ask `peer_id` for the grant its
/// policy gives us **now**, over the connection already pooled to it, and
/// present that grant from here on.
///
/// The responder half has always been here (`connection.rs`, the `"renew"`
/// arm, sharing `authenticate`'s body); nothing ever sent it. So a grant the
/// remote authored **after** our handshake — a folder shared with a peer it is
/// already connected to — stayed unreachable until one side re-dialled
/// (`entity-browser-rust` `B-104`). A renew is the protocol's own answer and
/// needs neither a torn-down connection nor an address.
///
/// The response is read exactly as the handshake reads `authenticate`'s: the
/// `token` hash in the result, the token entity in `included`, its granter's
/// signature kept and the token retained while held ([`keep_a_held_grant`]).
///
/// ⛔ **An endpoint that cannot hold a renewed grant is an error, not a
/// silent success** — [`RemoteEndpoint::install_renewed_grant`] says whether it
/// took it, rather than this reporting a renew the next request will not
/// present.
///
/// ⛔ **A renew is one write scope**, as a dial is ([`connect_and_pool`]): the
/// rewritten session capability and the kept grant commit before the token's
/// hash is handed back.
pub async fn renew_held_grant(
    shared: &Arc<crate::PeerShared>,
    peer_id: &str,
) -> Result<Hash, PeerError> {
    let (renewed, kept) =
        entity_store::scope::run(renew_held_grant_unscoped(shared, peer_id)).await;
    renewed.and_then(|token| kept.map(|()| token).map_err(PeerError::from))
}

/// [`renew_held_grant`]'s body, outside a scope.
async fn renew_held_grant_unscoped(
    shared: &Arc<crate::PeerShared>,
    peer_id: &str,
) -> Result<Hash, PeerError> {
    // ⛔ **Either direction.** After a mutual (rendezvous) establishment who
    // dialled is a race, so the counterpart may hold the connection we
    // ACCEPTED — measured in two browsers: the first version looked only at the
    // outbound pool and answered *"no connection"* to a peer it was talking to.
    let endpoint = shared
        .remote
        .get(peer_id)
        .or_else(|| shared.remote.get_inbound(peer_id))
        .ok_or_else(|| {
            PeerError::ConnectionError(format!("connect:renew: no connection to {peer_id}"))
        })?;
    let request_id = endpoint.next_request_id();
    // §4.4 / §3.8: no `author`, no `capability`, empty params.
    let params = Entity::new_with_format(
        "core/entity",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .map_err(|e| PeerError::ConnectionError(format!("connect:renew params: {e}")))?;
    let execute = entity_protocol::build_connect_execute(
        &request_id,
        "renew",
        &params,
        endpoint.active_hash_format(),
    )
    .map_err(|e| PeerError::ConnectionError(format!("connect:renew frame: {e}")))?;
    let resp = endpoint
        .dispatch_envelope(request_id, Envelope::new(execute))
        .await?;
    if resp.status != 200 {
        return Err(PeerError::ConnectionError(format!(
            "connect:renew refused: {}",
            refusal_detail(resp.status, &resp.result)
        )));
    }
    let grant: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice())
        .map_err(|e| PeerError::ConnectionError(format!("connect:renew: decode grant: {e}")))?;
    let token = grant
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("token")))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| Hash::from_bytes(b).ok())
        .ok_or_else(|| {
            PeerError::ConnectionError("connect:renew: no token hash in the grant".into())
        })?;
    let cap = resp.included.get(&token).cloned().ok_or_else(|| {
        PeerError::ConnectionError("connect:renew: the token entity is not in included".into())
    })?;
    keep_a_held_grant(
        &cap,
        &resp.included,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        &shared.remote.retentions,
        peer_id,
    )
    .await;
    rewrite_held_session_capability(
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        &shared.peer_id.to_string(),
        peer_id,
        &cap,
    )
    .await?;
    if endpoint.install_renewed_grant(cap, resp.included.clone()) {
        Ok(token)
    } else {
        Err(PeerError::ConnectionError(format!(
            "connect:renew: a {} endpoint cannot hold a renewed grant",
            endpoint.transport_type()
        )))
    }
}

/// ⭐ **A renewed grant replaces the session row's `held_capability`** — the
/// standing credential `connection::outbound_sub_dispatch_authorized` presents
/// when a handler sub-dispatches to this peer (`K-27` §3).
///
/// Without it a renew reached the endpoint and nothing else: a direct dispatch
/// presented the new grant, while a handler's sub-dispatch (`revision:pull`'s
/// inner `fetch`) still presented the handshake's, and was refused for exactly
/// the resource the renew was for. Found by `entity-browser-rust`'s kept-folder
/// road: a folder shared live, *let them keep it in sync* turned on after the
/// connection, renew `Ok`, pull `403`.
///
/// No session row means nothing to replace — there is no standing credential to
/// relax with either way — so it is logged and left. ⛔ **A row that cannot be
/// READ is `Err`**, and the renew fails: left unrewritten, a sub-dispatch kept
/// presenting the old grant while the renew answered `Ok`.
async fn rewrite_held_session_capability(
    content_store: &dyn ContentStore,
    location_index: &dyn entity_store::WritePipeline,
    local_peer_id: &str,
    remote_peer_id: &str,
    cap: &Entity,
) -> Result<(), entity_store::StoreError> {
    let Some(hex) =
        load_peer_id_hex(remote_peer_id, content_store, location_index, local_peer_id).await?
    else {
        tracing::debug!(
            remote_peer_id,
            "connect:renew: no identity hash; session row not rewritten"
        );
        return Ok(());
    };
    let path = format!("/{local_peer_id}/system/peer/session/{hex}");
    // ⛔ B1: one writer of the row, read to commit (`crate::session_slot`).
    let _slot = crate::session_slot::lock(&path).await;
    let prior = match location_index.lookup(&path).await? {
        Some(h) => content_store
            .load(&h)
            .await?
            .and_then(|e| crate::session_entity::PeerSession::from_entity(&e).ok()),
        None => None,
    };
    let Some(prior) = prior else {
        tracing::debug!(path = %path, "connect:renew: no session row to rewrite");
        return Ok(());
    };
    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let held = crate::session_entity::CapabilityRef {
        hash: cap.content_hash,
        chain: vec![cap.content_hash],
    };
    let _ = content_store.put(cap.clone());
    match content_store.put(prior.with_held(held, now_ms).to_entity()) {
        Ok(hash) => {
            let cascade = location_index
                .set_async(&path, hash, entity_store::ExecutionContext::default())
                .await;
            if !cascade.binding_committed {
                tracing::warn!(path = %path, "connect:renew: session row rewrite refused");
            }
        }
        Err(e) => {
            tracing::warn!(path = %path, error = %e, "connect:renew: session row not rewritten")
        }
    }
    entity_store::scope::commit_now().await
}

/// R6 dialer-side write: record the cap received from remote at handshake
/// as `held_capability` on the local session entity at
/// `/{local_peer_id}/system/peer/session/{remote_peer_id}`. Preserves
/// any pre-existing `minted_capability` (granter-side bookkeeping from
/// a prior inbound dial). Errors are logged + ignored — a failure
/// here forces the next dial to re-write, no correctness loss.
/// ⛔ **A prior row that cannot be READ writes nothing** (logged): written
/// over as if absent, it dropped the row's `minted_capability`.
///
/// ⛔ **B1: it holds the row's slot from the read to the commit**
/// (`crate::session_slot`) — racing a mint, it restored a stale
/// `minted_capability` and left the fresh token named by nothing. The one
/// `Err` is that commit's: a refused one drops the dial's pending writes, so
/// the dial must not answer success.
pub(crate) async fn write_held_session_entity(
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
    conn: &RemoteConnection,
) -> Result<(), entity_store::StoreError> {
    // v7.64 §1.4: path-segment is hex of remote's `system/peer` content_hash.
    let path = format!(
        "/{}/{}",
        local_peer_id,
        crate::session_entity::PeerSession::relative_path(&conn.remote_identity_hash)
    );
    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    // Decode the cap-token to extract expires_at; tolerate failure.
    let expires_at = entity_capability::CapabilityToken::from_entity(&conn.capability)
        .ok()
        .and_then(|t| t.expires_at);

    // Cap is handshake-minted root cap ⇒ chain length 1. Delegated
    // caps would walk back via `parent`; not in R6 minimum.
    let held = crate::session_entity::CapabilityRef {
        hash: conn.capability.content_hash,
        chain: vec![conn.capability.content_hash],
    };

    // R6-g: remote_public_key is optional. Read from the identity the
    // handshake **verified** — the entity whose content hash is
    // `conn.remote_identity_hash` — not from whichever `system/peer` the frame
    // carries first (F160, post-`0.8.3.29`: *is anything selected before the
    // verify runs?*). `None` when absent or undecodable, as before.
    //
    // ⚠ The key written here is what a later session read reports as the
    // remote's, so a first-match pick meant a planted `system/peer` could put
    // a stranger's key into our own session record while every honest
    // handshake looked identical.
    let remote_public_key = conn
        .auth_included
        .get(&conn.remote_identity_hash)
        .and_then(extract_pubkey_from_peer_entity);

    let _slot = crate::session_slot::lock(&path).await;
    // Read existing session entity (if any) and merge, preserving
    // any pre-existing minted_capability.
    let read = match location_index.lookup(&path).await {
        Ok(Some(h)) => content_store.load(&h).await,
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    let existing = match read {
        Ok(found) => found.and_then(|e| crate::session_entity::PeerSession::from_entity(&e).ok()),
        Err(e) => {
            tracing::warn!(
                path = %path,
                error = %e,
                "R6 dialer: the session row could not be read; not overwritten"
            );
            return Ok(());
        }
    };

    let session_to_write = match existing {
        Some(prior) => prior.with_held(held, now_ms),
        None => crate::session_entity::PeerSession::new_held(
            conn.remote_peer_id.clone(),
            conn.remote_identity_hash,
            remote_public_key,
            held,
            now_ms,
            expires_at,
        ),
    };

    // Persist cap entity + session entity. Tolerate put failure.
    if let Err(e) = content_store.put(conn.capability.clone()) {
        tracing::warn!(
            error = %e,
            "R6 dialer: content_store.put(cap_entity) failed; session entity will reference unresolvable hash"
        );
    }
    match content_store.put(session_to_write.to_entity()) {
        Ok(session_hash) => {
            // step 5: the dial API (`remote::get_or_connect`, `pub`) carries the
            // index as `&dyn LocationIndex`, which cannot reach the pipeline's
            // awaited write; step 5 threads the pipeline through it. A
            // bookkeeping row: a failure forces the next dial to re-write.
            #[allow(clippy::disallowed_methods)]
            location_index.set(&path, session_hash);
            tracing::debug!(
                path = %path,
                "R6 dialer: wrote held_capability to session entity"
            );
        }
        Err(e) => {
            tracing::warn!(
                path = %path,
                error = %e,
                "R6 dialer: content_store.put(session_entity) failed"
            );
        }
    }
    entity_store::scope::commit_now().await
}

/// Extract the 32-byte ed25519 public key from a `system/peer` identity
/// entity's CBOR `data` field. Returns None on any decode/shape error
/// (tolerated — `remote_public_key` is optional per R6-g).
fn extract_pubkey_from_peer_entity(entity: &Entity) -> Option<Vec<u8>> {
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = match value {
        ciborium::Value::Map(m) => m,
        _ => return None,
    };
    map.into_iter().find_map(|(k, v)| match (k, v) {
        (ciborium::Value::Text(s), ciborium::Value::Bytes(b)) if s == "public_key" => Some(b),
        _ => None,
    })
}

/// Reserved profile-id that takes precedence in the D1 selection rule.
/// A peer publishing more than one profile of the same transport-type
/// uses this id for the canonical / preferred entry.
pub const PROFILE_ID_PRIMARY: &str = "primary";

/// Recommended profile-id for the canonical HTTP profile when a peer
/// also publishes a TCP `primary` profile (PROPOSAL-TRANSPORT-FAMILY-
/// LIVE-REACHABILITY §7.3 G1). Publishing both TCP and HTTP under the
/// same `primary` profile-id silently overwrites the first
/// (location-index `set` replaces the hash at that path) — the
/// "mix and match" target peer becomes single-transport. Conventional
/// avoidance: TCP uses `primary` (carries D1 precedence as before);
/// HTTP uses `primary-http`. Operators publishing multiple HTTP
/// endpoints continue with their own profile-ids (`cdn-mirror`, etc.).
pub const PROFILE_ID_PRIMARY_HTTP: &str = "primary-http";

/// [`load_peer_id_hex`] as a [`Hash`] — the remote's `system/peer` identity
/// hash, which is what `grantee` / `granter` / `signer` comparisons take.
///
/// Exists because the hex form is a *path segment* (v7.64 §1.4) while every
/// authorization comparison is over the hash itself, and round-tripping through
/// a string at each call site is how the two drift. Public for the SDK, which
/// needs the delivering engine's identity to mint a conformant `deliver_token`
/// (`EXTENSION-SUBSCRIPTION` §1.2 / `ENTITY-CORE-PROTOCOL` §1.4).
///
/// Through reads that may wait and fail ([`load_peer_id_hex`]): `Ok(None)` when neither source resolves, and ⛔
/// **`Err` when a session or a profile could not be READ** — never *cannot
/// resolve*.
pub async fn load_peer_identity_hash(
    peer_id: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
) -> Result<Option<Hash>, entity_store::StoreError> {
    Ok(
        load_peer_id_hex(peer_id, content_store, location_index, local_peer_id)
            .await?
            .and_then(|hex| identity_hash_from_hex(&hex)),
    )
}

/// The `{peer_id_hex}` path segment as the identity [`Hash`] it names — one
/// decoding, both forms.
fn identity_hash_from_hex(hex: &str) -> Option<Hash> {
    if !hex.len().is_multiple_of(2) || hex.is_empty() {
        return None;
    }
    let mut bytes = vec![0u8; hex.len() / 2];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Hash::from_bytes(&bytes).ok()
}

/// Derive a remote peer's `{peer_id_hex}` — the lowercase hex of its
/// `system/peer` entity content_hash, used as the path segment for
/// `system/peer/transport/{peer_id_hex}/...` and `system/peer/session/...`
/// (V7 §1.4 v7.64).
///
/// Identity-multihash-form PeerIDs (`hash_type = 0x00`, e.g. canonical
/// Ed25519) recover the public key from the PID itself and compute the
/// hash locally — zero lookup. SHA-256-form PeerIDs (`hash_type = 0x01`,
/// the canonical form for Ed448 and any key exceeding the v7.65 §4
/// substrate floor) cannot recover the public key from the digest alone;
/// the hash is instead read from the cached `system/peer/session/{hex}`
/// entity written at handshake, which records `remote_peer_id` (Base58)
/// → `remote_identity_hash`. Returns `Ok(None)` only when neither path
/// resolves (identity-form derivation impossible AND no cached session).
///
/// This is the outbound-dial analogue of the inbound `canonical_peer_id`
/// root-check fix (commit 1e1c817): both make the Ed448 SHA-256-form PID
/// resolvable against state the peer already holds.
///
/// Through reads that may wait and fail: `Ok(None)`
/// when neither source resolves, and ⛔ **`Err` when a session or a profile
/// could not be READ** — never skipped, because the entry skipped may be the
/// one that names `peer_id`, and the answer is then *cannot derive* or a later
/// source's, not this peer's.
pub async fn load_peer_id_hex(
    peer_id: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
) -> Result<Option<String>, entity_store::StoreError> {
    if let Some(hex) = entity_crypto::PeerId::from(peer_id).identity_hex_local() {
        return Ok(Some(hex));
    }
    let session_prefix = format!("/{}/system/peer/session/", local_peer_id);
    for entry in entity_store::scan_all(location_index, &session_prefix).await? {
        let Some(entity) = content_store.load(&entry.hash).await? else {
            continue;
        };
        if let Some(hex) = session_names_peer(&entity, peer_id) {
            return Ok(Some(hex));
        }
    }
    let transport_prefix = format!("/{}/system/peer/transport/", local_peer_id);
    for entry in entity_store::scan_all(location_index, &transport_prefix).await? {
        let Some(entity) = content_store.load(&entry.hash).await? else {
            continue;
        };
        if let Some(hex) = profile_names_peer(&entry.path, &entity, peer_id, &transport_prefix) {
            return Ok(Some(hex));
        }
    }
    Ok(None)
}

/// Source 1's match: a session entity whose `remote_peer_id` is `peer_id`.
fn session_names_peer(entity: &Entity, peer_id: &str) -> Option<String> {
    let session = crate::session_entity::PeerSession::from_entity(entity).ok()?;
    (session.remote_peer_id == peer_id).then(|| session.remote_identity_hash.to_hex())
}

/// Source 2's match: a live transport profile embedding `peer_id`, whose hex
/// is the first path segment after `transport_prefix`.
fn profile_names_peer(
    path: &str,
    entity: &Entity,
    peer_id: &str,
    transport_prefix: &str,
) -> Option<String> {
    let profile_peer_id = match entity.entity_type.as_str() {
        crate::transport_profile::TYPE_PEER_TRANSPORT_TCP => {
            crate::transport_profile::TcpProfileData::from_entity(entity)
                .ok()
                .map(|p| p.peer_id)
        }
        crate::transport_profile::TYPE_PEER_TRANSPORT_HTTP => {
            crate::transport_profile::HttpProfileData::from_entity(entity)
                .ok()
                .map(|p| p.peer_id)
        }
        _ => None,
    };
    if profile_peer_id.as_deref() != Some(peer_id) {
        return None;
    }
    // `path` is `/{local}/system/peer/transport/{hex}/{id}`.
    let hex = path.strip_prefix(transport_prefix)?.split('/').next()?;
    (!hex.is_empty()).then(|| hex.to_string())
}

/// Resolve a peer's transport address from the tree.
///
/// **Wire shape (EXTENSION-NETWORK §6.5, v1.4 Amendment 2).** Profile
/// entities live at `system/peer/transport/{peer_id}/{profile-id}` —
/// the path carries an extra per-peer profile identifier (`primary`,
/// `cdn-mirror`, etc.) so a peer MAY advertise multiple profiles of
/// the same type (e.g., redundant tcp endpoints). The entity TYPE is
/// the transport name (`system/peer/transport/tcp` per §6.5.2a) and
/// the entity DATA is the full §4.1 profile shape.
///
/// **Selection algorithm (D1 — transport-family Chunk C
/// amendments §1.1).** Deterministic ordered candidate list:
/// 1. The reserved profile-id `primary` first, if present.
/// 2. Then the remaining live profiles **sorted lexicographically by
///    profile-id**.
///
/// Try each in order; return the first profile whose `endpoint.url` is
/// non-empty and decodes cleanly. `advertised_at` is **NOT** a selection
/// key (D3 — wall-clock, skew-prone). Malformed siblings logged into
/// diagnostics but do NOT abort the walk.
///
/// **Supported live-transport profiles (Chunk C + D).** Both
/// `system/peer/transport/tcp` and `system/peer/transport/http` profiles
/// are decoded; their shared `endpoint.url` shape (D4) is returned with
/// its scheme prefix (`tcp://`, `https://`, etc.). The outbound
/// connector dispatcher (MultiConnector) routes by scheme.
///
/// **Legacy flat shape retired (Chunk C, BREAKING).** The pre-Amendment-2
/// shape `system/peer/transport/{peer_id}` with `{address}` field is
/// no longer accepted; callers that wrote the flat shape MUST republish
/// as `system/peer/transport/tcp` profiles per §6.5.2a.
///
/// ⛔ **A profile that cannot be READ is `PeerError::Storage`, never skipped**
/// (PLAN-2026-11-18-a step 3): its `priority` decides the order, so skipping
/// it dialed a different endpoint. A profile not held, or one that does not
/// decode, is a diagnostic and the walk goes on, as before.
pub async fn resolve_transport_address(
    peer_id: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_peer_id: &str,
) -> Result<String, PeerError> {
    // v7.64 §1.4: path-segment is `{peer_id_hex}` (hex of remote's
    // `system/peer` content_hash), not Base58. Identity-form PIDs derive
    // locally; SHA-256-form (the canonical form for Ed448 and other keys
    // exceeding the v7.65 §4 substrate floor) recovers the hex from the
    // cached session entity written at handshake (v7.67 Phase 2).
    let peer_hex = load_peer_id_hex(peer_id, content_store, location_index, local_peer_id)
        .await?
        .ok_or_else(|| {
            PeerError::ConnectionError(format!(
                "cannot derive {{peer_id_hex}} for PeerID {} (identity-form derivation failed and no cached system/peer/session entity found)",
                peer_id
            ))
        })?;
    let prefix = format!("/{}/system/peer/transport/{}/", local_peer_id, peer_hex);
    let entries = entity_store::scan_all(location_index, &prefix).await?;
    if entries.is_empty() {
        return Err(PeerError::ConnectionError(format!(
            "no transport profile for peer {} (checked prefix {})",
            peer_id, prefix
        )));
    }

    // D1 (Q1 ratified §8.9) — selection by
    // `(effective_priority asc, profile-id lex)`. Effective priority:
    //   - explicit `priority` on the profile entity wins (DNS-SRV
    //     semantics, lower = more preferred).
    //   - profile-id "primary" with no explicit priority defaults to
    //     `0` (preserves the pre-Q1 primary-first convention).
    //   - any other profile-id with no explicit priority defaults to
    //     `100` (spec default).
    // Reading `priority` requires materializing each entity, so we
    // build a `(priority, profile_id, entry)` triple eagerly. Profile
    // entities are tiny; in practice the candidate list is ≤5 for any
    // peer, so this is cheap. Entries whose entity can't be fetched
    // from the store are treated as low-priority fallbacks via the
    // default; the inner loop's decode will then surface them as
    // diagnostics.
    let mut triples: Vec<(u32, &str, &entity_store::LocationEntry, Option<Entity>)> =
        Vec::with_capacity(entries.len());
    for e in entries.iter() {
        let profile_id = profile_id_from_path(&e.path, &prefix);
        let loaded = content_store.load(&e.hash).await?;
        let explicit_priority = loaded.as_ref().and_then(extract_priority_from_entity);
        let effective = explicit_priority.unwrap_or_else(|| {
            if profile_id == PROFILE_ID_PRIMARY {
                0
            } else {
                100
            }
        });
        triples.push((effective, profile_id, e, loaded));
    }
    triples.sort_by(|a, b| match a.0.cmp(&b.0) {
        std::cmp::Ordering::Equal => a.1.cmp(b.1),
        ord => ord,
    });
    let ordered: Vec<(&entity_store::LocationEntry, Option<Entity>)> = triples
        .into_iter()
        .map(|(_, _, e, loaded)| (e, loaded))
        .collect();

    let mut diagnostics: Vec<String> = Vec::new();
    for (entry, loaded) in ordered {
        let entity = match loaded {
            Some(e) => e,
            None => {
                diagnostics.push(format!("{}: entity not in store", entry.path));
                continue;
            }
        };
        // Accept both tcp (§6.5.2a) and http (§6.5.2c) live profiles —
        // the endpoint.url shape is shared (D4 — `{url: "scheme://..."}`),
        // so we extract the URL uniformly and hand it to the outbound
        // dispatcher which routes by scheme (tcp://, ws://, wss://,
        // http://, https://) via MultiConnector.
        let (endpoint_url, channel) = match entity.entity_type.as_str() {
            crate::transport_profile::TYPE_PEER_TRANSPORT_TCP => {
                match crate::transport_profile::TcpProfileData::from_entity(&entity) {
                    Ok(profile) => (profile.endpoint_url, profile.channel),
                    Err(e) => {
                        diagnostics.push(format!("{}: tcp decode failed: {}", entry.path, e));
                        continue;
                    }
                }
            }
            crate::transport_profile::TYPE_PEER_TRANSPORT_HTTP => {
                match crate::transport_profile::HttpProfileData::from_entity(&entity) {
                    Ok(profile) => (profile.endpoint_url, profile.channel),
                    Err(e) => {
                        diagnostics.push(format!("{}: http decode failed: {}", entry.path, e));
                        continue;
                    }
                }
            }
            other => {
                diagnostics.push(format!(
                    "{}: entity_type {} not a supported live profile",
                    entry.path, other
                ));
                continue;
            }
        };
        if endpoint_url.is_empty() {
            diagnostics.push(format!("{}: empty endpoint.url", entry.path));
            continue;
        }
        // ⛔ **S-26 — THE PROFILE'S `channel` IS WHAT THIS DIAL SPEAKS, AND
        // IT IS APPLIED HERE `[MUST]`** (§4.0a *"A dialer speaks only the
        // binding an address names"*; §3.13 `system/transport.channel`).
        //
        // ⭐ **Applied at RESOLUTION, not at the connect, and that is the
        // whole fix.** The one address string this function returns is what
        // every dial path then hands to `split_dial_address` — so naming the
        // binding in the address is what makes the existing `plain://` /
        // `tls13://` machinery cover a *published profile* too. `split_dial_
        // address` was already right (go confirmed it); the defect was that
        // the profile's name never reached it, and **every profile a
        // counterpart published naming `plain` was dialed over `ecs`.**
        //
        // ⚠ **Invisible to every row we had**, because a same-side dial of
        // our own profiles never names a non-floor binding: the only
        // instrument is a counterpart that publishes one and watches its
        // opening bytes, which is exactly go's
        // `liveness.liveness_plain_dial_carries_expires_at`.
        let endpoint_url = match channel.as_deref() {
            // Absent is the floor (§4.0a), and so is the floor written out:
            // both mean "no binding scheme on the address".
            None | Some(entity_protocol::channel::CHANNEL_ECS) => endpoint_url,
            Some(named) => {
                // The binding scheme implies TCP beneath it (§4.0a's three
                // bindings are all ordered byte streams; `split_dial_address`
                // carries the same note). A profile that names one over an
                // address we cannot compose it with is REFUSED here rather
                // than dialed over the floor — a non-secure binding is never
                // reached by accident, and neither is a secure one skipped.
                let Some(host) = endpoint_url.strip_prefix("tcp://") else {
                    diagnostics.push(format!(
                        "{}: channel {:?} on a {} address — §4.0a's bindings compose with \
                         tcp:// only, so this profile is not dialable as published (A-R16-1)",
                        entry.path,
                        named,
                        endpoint_url
                            .split_once("://")
                            .map_or("scheme-less", |(s, _)| s)
                    ));
                    continue;
                };
                // An unregistered name is refused, never defaulted to the
                // floor — `initiate_on` says why at its own definition, and
                // refusing it HERE means we do not open a socket for it.
                if !entity_protocol::channel::is_registered(named) {
                    diagnostics.push(format!(
                        "{}: channel {:?} names no §4.0a binding; a typo is not a reason to \
                         speak the floor instead",
                        entry.path, named
                    ));
                    continue;
                }
                format!("{named}://{host}")
            }
        };
        return Ok(endpoint_url);
    }

    Err(PeerError::ConnectionError(format!(
        "no usable live profile for peer {} (tried {} profile entries: {})",
        peer_id,
        entries.len(),
        diagnostics.join("; ")
    )))
}

/// Read the optional `priority` field from a transport profile
/// entity's CBOR map without committing to a specific profile-type
/// decoder. Returns `None` on absence, wrong-type, or any decode
/// error — same Gap-A tolerance posture as `advertised_at`.
fn extract_priority_from_entity(entity: &entity_entity::Entity) -> Option<u32> {
    let v: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = match v {
        ciborium::Value::Map(m) => m,
        _ => return None,
    };
    for (k, val) in &map {
        if k.as_text() == Some("priority") {
            if let ciborium::Value::Integer(i) = val {
                return u32::try_from(*i).ok();
            }
            return None;
        }
    }
    None
}

/// Extract the profile-id from a transport profile binding path.
///
/// Per arch ruling §8.4: **profile-id is the final path
/// segment**, independent of whether the location-index layer presents
/// relative or absolute paths. We do two things to land on that:
///
/// 1. Strip the per-peer prefix when it matches (the common case —
///    `list(prefix)` returns paths that start with `prefix`, so this
///    always strips for well-formed entries).
/// 2. From whatever tail remains, take everything after the final
///    `/`. This makes nested-segment paths (`mirror/east`) and
///    relative paths (`primary` with no leading slash) both resolve
///    to the same id; it also makes the result invariant against
///    the Go-side prefix-trim class bug (`PRIMER-ENTITY-MODEL.md`
///    path-double-qualify family) — there's nothing for a stale
///    prefix to misalign against once we're operating on the tail.
///
/// Returns the empty string only if `path` itself is empty.
fn profile_id_from_path<'a>(path: &'a str, prefix: &str) -> &'a str {
    let tail = path.strip_prefix(prefix).unwrap_or(path);
    match tail.rfind('/') {
        Some(idx) => &tail[idx + 1..],
        None => tail,
    }
}

/// Perform client-side handshake: send hello, receive hello response,
/// send authenticate, receive authenticate response with capability grant.
///
/// Returns the RemoteConnection ready for sending EXECUTE messages.
pub async fn perform_connect(
    conn: crate::transport::Connection,
    keypair: &IdentityKeypair,
    home_format: u8,
) -> Result<RemoteConnection, PeerError> {
    // No dispatch context and no §3 key: a bare client handshake (carrier,
    // srflx probe, tests) never mints the reciprocal grant.
    perform_connect_with_dispatch(
        conn,
        keypair,
        home_format,
        None,
        false,
        entity_protocol::channel::CHANNEL_ECS,
    )
    .await
}

/// As [`perform_connect`], but with an optional dialer-side §6.11(b) reentry
/// dispatch context. When `reentry` is `Some(shared)`, the reader task
/// dispatches inbound EXECUTE *requests* (deliveries the remote pushes back
/// over the connection we dialed, because we run no listener it could dial)
/// through `shared`'s handler stack and writes the EXECUTE_RESPONSE back over
/// this connection. `None` keeps the response-only reader (relay forwarder,
/// tests, and any caller with no local dispatch stack) — inbound EXECUTEs are
/// dropped with a warning, the pre-fix behavior.
///
/// Both entry points end within [`DEFAULT_ESTABLISH_TIMEOUT`] of the call,
/// handshake completed or failed (`K-73`).
pub async fn perform_connect_with_dispatch(
    conn: crate::transport::Connection,
    keypair: &IdentityKeypair,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
    established_via_rendezvous_key: bool,
    channel: &str,
) -> Result<RemoteConnection, PeerError> {
    perform_connect_granting(
        conn,
        keypair,
        home_format,
        reentry,
        None,
        established_via_rendezvous_key,
        channel,
        web_time::Instant::now() + DEFAULT_ESTABLISH_TIMEOUT,
    )
    .await
}

/// [`perform_connect_with_dispatch`], plus a `grant_from` that is read by the
/// `authenticate.grant` mint alone (core §4.4) — the context a response-only
/// dialer (the relay forwarder) mints from without becoming a reentry target.
/// Either context makes this peer a serving dialer; `reentry` wins when both
/// are given, and nothing else here reads `grant_from`.
///
/// ⛔ **Ends by `deadline`, completed or failed** (`K-73`): a counterpart that
/// accepted the transport and stopped answering otherwise holds the §4.0 key
/// exchange or a `read_frame` below forever. The caller owns the deadline so
/// one dial — connect and handshake — is one budget.
#[allow(clippy::too_many_arguments)]
async fn perform_connect_granting(
    conn: crate::transport::Connection,
    keypair: &IdentityKeypair,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
    grant_from: Option<Arc<crate::PeerShared>>,
    established_via_rendezvous_key: bool,
    channel: &str,
    deadline: web_time::Instant,
) -> Result<RemoteConnection, PeerError> {
    until_deadline(
        deadline,
        perform_connect_granting_unbounded(
            conn,
            keypair,
            home_format,
            reentry,
            grant_from,
            established_via_rendezvous_key,
            channel,
        ),
    )
    .await
    .map_err(|()| {
        PeerError::ConnectionError(format!(
            "the handshake did not complete within the {:?} establishment deadline: the \
             counterpart accepted the connection and stopped answering",
            DEFAULT_ESTABLISH_TIMEOUT
        ))
    })?
}

/// [`perform_connect_granting`]'s body, with no deadline of its own.
async fn perform_connect_granting_unbounded(
    conn: crate::transport::Connection,
    keypair: &IdentityKeypair,
    home_format: u8,
    reentry: Option<Arc<crate::PeerShared>>,
    grant_from: Option<Arc<crate::PeerShared>>,
    established_via_rendezvous_key: bool,
    channel: &str,
) -> Result<RemoteConnection, PeerError> {
    // ── §4.0: the key exchange, before anything is a frame ─────────────────
    //
    // ⛔ **Nothing crosses in the clear `[MUST]` (§4.0, 0.8.3.26)** — no flag,
    // no fallback, and no redial with an older version byte: *"a suite judged
    // breakable is removed from offers, never kept as a fallback"*, and *"no
    // peer redials with an older one"*. So a dial at a pre-`.26` listener fails
    // here and MUST NOT retry in plaintext.
    let link = crate::session_link::initiate_on(channel, conn.reader, conn.writer).await?;
    let binding = link.binding;
    // §4.0 step 3's observable, taken BEFORE the reader is boxed away. The
    // reader half goes into a task; this is the handle the connection keeps so
    // the question *"did it close or was it truncated?"* can still be asked
    // after that task exits.
    let close_received = Arc::clone(&link.close_received);
    // Re-boxed to the trait objects the reader loop and the writer mutex below
    // already take. ⚠ **This erases `SessionWriter::send_close`**, which is the
    // one §4.0 affordance that is not reachable through `AsyncWrite` — see
    // `R-CLOSE-1`: this peer truncates rather than running §4.0's close
    // sequence, which the spec accounts for (*"ended otherwise, it was
    // truncated"*) and `CH-R4` is the row we asked go for.
    let mut reader: Box<dyn tokio::io::AsyncRead + Unpin + Send> = Box::new(link.reader);
    let mut writer: Box<dyn tokio::io::AsyncWrite + Unpin + Send> = Box::new(link.writer);

    // §4.5: advertise our negotiation surface (preference-ordered formats from
    // our home format; full key_type accept-set). Held on the `Connection` so
    // the first-frame check and the `authenticate` we build read one source.
    // ⛔ **K-1: the proof names the binding that actually ran.** `link.channel`
    // comes out of the handshake driver, not from `channel` as asked for — the
    // two agree, and reading the one the session produced is what keeps them
    // agreeing if a driver ever answers a different binding than it was called
    // for. `session.channel` is then the single source for the proof, for
    // `system/connection.parameters.channel`, and for `is_secure`.
    let mut session = entity_protocol::Connection::for_session_on(
        keypair.peer_id(),
        binding,
        false,
        link.channel,
    );
    session.set_local_advertisement(home_format, keypair.key_type().label());

    // --- §4.1 / §4.7: READ the responder's first frame, and authenticate it ---
    //
    // ⭐ **The initiator identifies itself SECOND, and this read is why `R-FLOW-1`
    // was not a rename `[MUST]` (§4.1, §4.7, 0.8.3.26).** *"Immediately after
    // `M2` the responder sends its first frame … The initiator authenticates the
    // responder from that frame (§4.7) **before it identifies itself**."*
    // Pre-`.26` this function's first act was to *write* a `hello` EXECUTE and
    // hand its nonce out; now it reads, verifies, and only then speaks — so a
    // responder that cannot prove it completed this key exchange never learns
    // which peer dialled it.
    //
    // ⛔ **Any failure ends the session with no frame** (§4.7): an initiator is
    // answering no request, so there is no refusal to emit and nothing to
    // correlate one to. `verify_responder_first_frame` returns an error and this
    // function surfaces it as a connection error; no byte goes back.
    let first_frame_bytes = read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .map_err(|e| {
            PeerError::ConnectionError(format!("read the responder's first frame: {}", e))
        })?;
    let first_frame = decode_envelope(&first_frame_bytes).map_err(|e| {
        PeerError::ConnectionError(format!("decode the responder's first frame: {}", e))
    })?;
    // ⚠ **`None` is a DISCOVERY dial and does not relax the check** (§4.7): it
    // defers *which peer* to the caller, who reads `session.remote_peer_id`
    // and accepts it (trust on first use). This entry point is reached both
    // ways — `perform_connect` by address, and the pooled dialers by peer-id —
    // so the expectation travels with the call rather than being inferred here;
    // `R-DIAL-1` is the item for threading the caller's choice through.
    let remote_hello = session
        .verify_responder_first_frame(&first_frame, None)
        .map_err(|e| PeerError::ConnectionError(e.to_string()))?;

    let active_format = session.active_hash_format;
    let remote_peer_id = remote_hello.peer_id.clone();
    tracing::debug!(
        remote_peer = %remote_peer_id,
        active_format,
        "outbound: authenticated the responder from its first frame; negotiated active \
         content_hash_format"
    );

    // --- §4.6: send `authenticate` with our own session proof ---
    //
    // Authored at the floor, and carrying the declarations §3.8 moved here —
    // see `build_authenticate_envelope`.
    //
    // ⛔ **A serving peer that dials sends `grant` with at least its floor**
    // (core §4.4, *Both ends grant by one rule*; arch A-25i-3). This peer
    // delivered its grant only after the handshake, as SIGNALING §6.5 (b)'s
    // reciprocal frame, and only on a rendezvous; §4.4 says `authenticate`,
    // and the responder's first frame has already given us the identity it
    // names. `reentry` — or, for a response-only dialer, `grant_from` — is
    // what makes this peer a serving one here.
    let dial_grant = match (
        reentry.as_ref().or(grant_from.as_ref()),
        session.remote_identity_hash,
    ) {
        (Some(shared), Some(identity)) if identity != Hash::zero() => {
            authenticate_grant_for(
                shared,
                keypair,
                identity,
                &remote_peer_id,
                session.remote_identity.as_ref(),
                active_format,
            )
            .await
        }
        _ => None,
    };
    let auth_envelope = entity_protocol::build_authenticate_envelope_with_grant(
        keypair,
        &binding,
        &session.local_protocols,
        &session.local_hash_formats,
        &session.local_key_types,
        // K-1, as at the responder: the session's own binding name.
        &session.channel,
        dial_grant.as_ref(),
    )
    .map_err(|e| PeerError::ConnectionError(format!("build authenticate: {}", e)))?;
    let auth_frame = encode_envelope(&auth_envelope);
    write_frame(&mut writer, &auth_frame)
        .await
        .map_err(|e| PeerError::ConnectionError(format!("send authenticate: {}", e)))?;

    tracing::debug!("outbound: sent authenticate");

    // --- Phase 4: Receive authenticate EXECUTE_RESPONSE ---
    let auth_resp_frame = read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE)
        .await
        .map_err(|e| PeerError::ConnectionError(format!("read auth response: {}", e)))?;
    let auth_resp_envelope = decode_envelope(&auth_resp_frame)
        .map_err(|e| PeerError::ConnectionError(format!("decode auth response: {}", e)))?;

    let auth_resp = entity_protocol::parse_execute_response(&auth_resp_envelope)
        .map_err(|e| PeerError::ConnectionError(format!("parse auth response: {}", e)))?;

    if auth_resp.status != 200 {
        return Err(PeerError::ConnectionError(format!(
            "authenticate refused: {}",
            refusal_detail(auth_resp.status, &auth_resp.result)
        )));
    }

    // Extract capability token hash from the grant result
    let grant_data: ciborium::Value = ciborium::from_reader(auth_resp.result.data.as_slice())
        .map_err(|e| PeerError::ConnectionError(format!("decode grant: {}", e)))?;
    let grant_map = grant_data
        .as_map()
        .ok_or_else(|| PeerError::ConnectionError("grant data not a map".into()))?;

    let mut cap_hash = None;
    for (k, v) in grant_map {
        if k.as_text() == Some("token") {
            if let Some(bytes) = v.as_bytes() {
                cap_hash = Hash::from_bytes(bytes).ok();
            }
        }
    }

    let cap_hash = cap_hash.ok_or_else(|| {
        PeerError::ConnectionError("no token hash in authenticate response grant".into())
    })?;

    // Find the capability token entity in included
    let capability = auth_resp_envelope
        .find_included(&cap_hash)
        .cloned()
        .ok_or_else(|| {
            PeerError::ConnectionError(
                "capability token entity not in auth response included".into(),
            )
        })?;

    // Collect all included entities for chain verification on subsequent requests
    let auth_included: HashMap<Hash, Entity> = auth_resp_envelope
        .included
        .iter()
        .map(|(h, e)| (*h, e.clone()))
        .collect();

    // ⛔ **THE VERIFIED IDENTITY, NOT THE FIRST `system/peer` IN THE FRAME —
    // F160, one step above a verify `[MUST]`** (post-`0.8.3.29`).
    //
    // This read `auth_included.values().find(|e| e.entity_type == TYPE_PEER)`:
    // *any* `system/peer` the responder's frame happened to carry, with no
    // derivation test and no tie to the handshake at all. `session` already
    // holds the answer and it is the only trustworthy one — §4.7 derived it
    // from the `system/peer` whose key the proof's signature verified against
    // (`verify_responder_first_frame`, which also refuses a frame carrying
    // more than one `system/peer`, B C-5).
    //
    // ⚠ **The old read was the `hello.timestamp` shape of this class:** it
    // agreed with the verified value on every honest frame, so no row could
    // tell them apart, and diverged only when a second identity was planted —
    // at which point this peer writes a `PeerSession` keyed on a stranger's
    // hash and every later M6 compare against it fails.
    let remote_identity_hash = session.remote_identity_hash.unwrap_or_else(Hash::zero);

    tracing::info!(remote_peer = %remote_peer_id, "outbound: handshake complete");

    // --- §6.5 mutual minting (PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING) ---
    //
    // The handshake is complete, so we finally know the acceptor's authored
    // identity (`remote_identity_hash`) — which we could not know when we built
    // the authenticate request (Hello carries `peer_id` only, the public key
    // first crosses in authenticate). Mint the RECIPROCAL reentry capability now
    // — `granter = us`, `grantee = the acceptor` — and hand it over the
    // just-opened connection as a `reentry-grant` frame. This is what gives the
    // acceptor authority to originate spontaneously back over a single §6.5 data
    // channel (trigger (b)); without it only the dialer holds a grant.
    //
    // **Gated on `established_via_rendezvous_key`** (proposal §4.4 / §7, arch
    // ruling 2026-08-05): only a **symmetric** establishment — one where both
    // peers independently brought the same §3 rendezvous key and met at it —
    // carries the mutual-authorization act that justifies granting the acceptor
    // reach-back. A dial-by-address is asymmetric: one party requested service,
    // and §6.6's one-directional mint stands. This gate is the whole of the
    // narrowing; before it, every full-peer dial granted reciprocal authority
    // that only a rendezvous peer had any business holding.
    //
    // Also guarded on `reentry.is_some()`: the grant only matters if we run a
    // local dispatch stack to serve what the acceptor sends back (the same
    // context the reader loop below uses for inbound EXECUTEs). A relay
    // forwarder / test harness with no dispatch stack drops those anyway. Also
    // skipped when the remote identity is unknown (zero) — a zero grantee is
    // `unresolvable_grantee` and would never verify. Best-effort: a send error
    // is logged, not fatal.
    let mut reciprocal_grant_sent = false;
    if let (true, Some(shared), false) = (
        established_via_rendezvous_key,
        reentry.as_ref(),
        remote_identity_hash == Hash::zero(),
    ) {
        // Q2 (arch ruling 2026-08-05): the reciprocal grant is the grant WE
        // would issue this peer as an inbound dialer — the §4.4 assembly, not
        // the flat floor. One assembly, two callers.
        // ⛔ **THE RECIPROCAL MINT IS A HANDSHAKE MINT, so it reads the same
        // lifetime function `[MUST]`** (S-7 rev 10; go's dialer side used one
        // fixed lifetime for everyone until it hit this). One assembly, two
        // callers — and the lifetime travels with the grants rather than being
        // re-derived here, where the policy entry is not in hand.
        // A policy entry that cannot be READ is the storage pair, never the
        // floor alone: the Err arm below sends nothing.
        // ⛔ **-P at the DIALING end** (post-`0.8.3.33` -P DRAFT 2 §4: *"a
        // token the dialing peer delivers to the peer it dials is a handshake
        // token that peer holds"*). This minted a fresh reciprocal token on
        // every rendezvous dial, recorded it, and named it in no durable slot,
        // so CAP-4's withdrawal could find none of them and each stayed live.
        // It now takes the slot's token when §4.2 allows — the same slot the
        // dialed end's `authenticate` uses, so the two ends reuse each other's
        // token — and otherwise mints, records, and revokes what it replaces.
        let remote_public_key = auth_included
            .get(&remote_identity_hash)
            .and_then(extract_pubkey_from_peer_entity);
        let minted = match crate::connection::assemble_inbound_grants(
            shared,
            &remote_identity_hash,
            &entity_crypto::PeerId::from(remote_peer_id.as_str()),
            entity_capability::wall_clock_ms(),
        )
        .await
        .map_err(PeerError::Storage)
        {
            Ok(assembled) => {
                crate::connection::mint_or_reuse_handshake_token(
                    shared,
                    remote_identity_hash,
                    remote_peer_id.as_str(),
                    remote_public_key,
                    active_format,
                    assembled,
                    entity_capability::wall_clock_ms(),
                )
                .await
            }
            Err(e) => Err(e),
        };
        let recorded =
            minted.and_then(|cap| reentry_grant_envelope_for(keypair, cap, active_format));
        let recorded = match recorded {
            Ok(grant) => entity_store::scope::commit_now()
                .await
                .map(|()| grant)
                .map_err(PeerError::from),
            Err(e) => Err(e),
        };
        match recorded {
            Ok(grant) => {
                let frame = encode_envelope(&grant);
                match write_frame(&mut writer, &frame).await {
                    Ok(()) => {
                        reciprocal_grant_sent = true;
                        // Q1 phase (2): record what we minted for THIS peer, so
                        // that when the acceptor wields it we can resolve the
                        // §7a.2a triple ourselves instead of requiring it
                        // re-inlined in an envelope we authored.
                        //
                        // After the write, never before: the ledger's meaning is
                        // "minted AND delivered". A mint that failed to send is
                        // authority the counterpart never received, and it must
                        // not become wieldable by being named.
                        //
                        // Keyed by the cap's content hash — the value the
                        // counterpart names in its EXECUTE `capability` field
                        // when it wields by reference (§6.5 ruling 2026-08-07).
                        match reciprocal_cap_hash(&grant) {
                            Some(cap_hash) => {
                                shared.minted_reentry_grants.lock().unwrap().record(
                                    remote_peer_id.clone(),
                                    cap_hash,
                                    grant.included.values().cloned().collect(),
                                );
                            }
                            // Unreachable against our own builder; if a future
                            // change to it stops carrying exactly one cap, record
                            // nothing rather than key the ledger on the wrong
                            // entity. Fails closed — the counterpart's wielding
                            // is refused, not mis-authorized.
                            None => tracing::error!(
                                remote_peer = %remote_peer_id,
                                "§6.5: reentry grant carries no unique capability — \
                                 not recording it as minted-and-delivered"
                            ),
                        }
                        tracing::debug!(
                            remote_peer = %remote_peer_id,
                            "§6.5: sent reciprocal reentry grant — acceptor may now originate"
                        )
                    }
                    Err(e) => tracing::debug!(
                        remote_peer = %remote_peer_id, error = %e,
                        "§6.5: failed to send reciprocal reentry grant (best-effort)"
                    ),
                }
            }
            Err(e) => tracing::debug!(
                remote_peer = %remote_peer_id, error = %e,
                "§6.5: could not mint reciprocal reentry cap (best-effort)"
            ),
        }
    }

    // Spawn the reader task — it owns the read half from here on,
    // demuxing inbound frames into per-request oneshot channels.
    // The connection's `Drop` aborts this task; explicit pool removal
    // also drops the `Arc`, which (when no callers hold the conn)
    // triggers the same path.
    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    let reader_ended = Arc::new(AtomicBool::new(false));
    let writer = Arc::new(tokio::sync::Mutex::new(writer));
    // §6.11(b) dialer-side reentry: hand the reader a dispatch context so it can
    // answer inbound EXECUTEs over this same connection. The WRITE HANDLE goes
    // unconditionally — see `spawn_reader_loop`'s `writer` parameter: answering a
    // §5.0 ping needs a writer and no handler stack, and a context-free dialer
    // owes that pong like any other.
    let discarded_responses = Arc::new(AtomicU64::new(0));
    let reader_task = spawn_reader_loop(
        reader,
        pending.clone(),
        reader_ended.clone(),
        remote_peer_id.clone(),
        writer.clone(),
        reentry,
        Some(crate::connection::AuthenticatedSession {
            remote_peer_id: entity_crypto::PeerId::from(remote_peer_id.as_str()),
            remote_identity_hash,
            // The dialer does not retain the responder's raw key — the identity
            // hash is what every grant reference uses (§1.8), and the session
            // entity's `public_key` is written by whichever side handshook with
            // it. Absent here means "not recorded from this direction", which
            // `PeerSession::with_minted` preserves rather than overwrites.
            remote_public_key: None,
            // §3a: the responder's verified identity, from the handshake that
            // just proved it. The dialer does not retain the raw key (above),
            // but it does keep the entity it verified.
            remote_identity: session.remote_identity.clone(),
            // ⛔ §4.5a item 1: what the handshake NEGOTIATED. This read the
            // home, so the responses this dialer sends back over its own dial
            // carried the home on a connection that negotiated down (G-22d-1).
            active_hash_format: session.active_hash_format,
            channel: session.channel.clone(),
            // A dialed session observed no source; (h)'s total still applies.
            handshake_source: String::new(),
        }),
        // ⛔ **§3a: the identity of the peer we asked.** It is the `system/peer`
        // the handshake verified, taken from `auth_included` by the hash we
        // read off the verified signature — never re-derived (§4.5a item 4). A
        // handshake that did not carry it leaves a zero-hash entity here, which
        // verifies no signature at all: the fail-closed direction.
        auth_included
            .get(&remote_identity_hash)
            .cloned()
            .unwrap_or_else(|| Entity::new("system/peer", vec![0xa0]).expect("empty peer entity")),
        // (F113's transition argument was the tenth argument here, read off
        // `session.channel`. `0.8.3.29` threw the switch, so the binding no
        // longer decides it and the argument is gone.)
        discarded_responses.clone(),
    );

    Ok(RemoteConnection {
        writer,
        pending,
        capability,
        renewed: Mutex::new(None),
        auth_included,
        remote_peer_id,
        remote_identity_hash,
        reader_task,
        reader_ended,
        last_activity_ms: AtomicU64::new(0),
        reciprocal_grant_sent,
        discarded_responses,
        // CH-PY-3: what ran, taken from the session that ran it.
        channel: session.channel.clone(),
        active_hash_format: session.active_hash_format,
        close_received,
    })
}

/// The §6.5 reentry-grant frame for an already-minted reciprocal capability:
/// its signature, the `connect` EXECUTE naming it, and our identity. The dial
/// path mints through `connection::mint_or_reuse_handshake_token` (-P: one slot
/// at both ends); the rows' fresh-mint builder wraps here too.
/// The `grant` a serving dialer carries in `authenticate` (core §4.4): floor ∪
/// its policy entry for the dialed identity, minted (or reused, -P) through the
/// one handshake-mint path and recorded before it leaves (-K).
///
/// `None` when this peer grants the identity nothing (an empty floor and no
/// entry), and when the mint cannot be made — logged, and the dial goes ahead
/// without it, as before this was built.
async fn authenticate_grant_for(
    shared: &Arc<crate::PeerShared>,
    keypair: &IdentityKeypair,
    remote_identity_hash: Hash,
    remote_peer_id: &str,
    remote_identity: Option<&Entity>,
    active_format: u8,
) -> Option<entity_protocol::AuthenticateGrant> {
    let minted = async {
        let assembled = crate::connection::assemble_inbound_grants(
            shared,
            &remote_identity_hash,
            &entity_crypto::PeerId::from(remote_peer_id),
            entity_capability::wall_clock_ms(),
        )
        .await
        .map_err(PeerError::Storage)?;
        if assembled.grants.is_empty() {
            return Ok(None);
        }
        let token = crate::connection::mint_or_reuse_handshake_token(
            shared,
            remote_identity_hash,
            remote_peer_id,
            remote_identity.and_then(extract_pubkey_from_peer_entity),
            active_format,
            assembled,
            entity_capability::wall_clock_ms(),
        )
        .await?;
        let signature = cap_signature_entity(keypair, &token, active_format)?;
        // -K: the record is durable before the token leaves this peer.
        entity_store::scope::commit_now().await?;
        Ok::<_, PeerError>(Some(entity_protocol::AuthenticateGrant {
            token,
            carried: vec![signature],
        }))
    }
    .await;
    match minted {
        Ok(grant) => grant,
        Err(e) => {
            tracing::warn!(
                remote_peer = %remote_peer_id, error = %e,
                "core §4.4: could not mint the dialer's `authenticate.grant`; dialing without it"
            );
            None
        }
    }
}

/// The granter's signature over a capability this peer minted. A single-sig
/// root cap is rejected `missing_signature` unless a signature entity (signer =
/// granter) targeting the cap's content hash travels with it
/// (`verify_capability_chain`). Signed exactly as the acceptor signs the
/// connection cap it mints in `build_authenticate_response_envelope`.
fn cap_signature_entity(
    keypair: &IdentityKeypair,
    cap_entity: &Entity,
    active_format: u8,
) -> Result<Entity, PeerError> {
    // §4.5a item 1a: the identity at the floor.
    let local_identity = keypair
        .peer_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;
    let cap_sig_bytes = keypair.sign(&cap_entity.content_hash.to_bytes());
    let cap_sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(cap_sig_bytes),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(local_identity.content_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
        ),
    ]));
    Entity::new_with_format(entity_entity::TYPE_SIGNATURE, cap_sig_data, active_format)
        .map_err(|e| PeerError::ConnectionError(format!("build reciprocal cap sig: {}", e)))
}

pub(crate) fn reentry_grant_envelope_for(
    keypair: &IdentityKeypair,
    cap_entity: Entity,
    active_format: u8,
) -> Result<Envelope, PeerError> {
    // §4.5a item 1a: the identity at the floor.
    let local_identity = keypair
        .peer_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;
    let cap_sig_entity = cap_signature_entity(keypair, &cap_entity, active_format)?;

    let exec = entity_protocol::build_connect_execute(
        "connect-reentry-grant",
        "reentry-grant",
        &cap_entity,
        active_format,
    )
    .map_err(|e| PeerError::ConnectionError(format!("build reentry-grant execute: {}", e)))?;
    let mut envelope = Envelope::new(exec);
    // The reentry-grant carries everything the acceptor needs to later originate
    // under this cap: the cap, its signature, and our (the granter's) identity.
    envelope.include(cap_entity);
    envelope.include(cap_sig_entity);
    envelope.include(local_identity);
    Ok(envelope)
}

/// ⛔ **THE CAPABILITY A §6.5 REENTRY-GRANT FRAME CARRIES IS THE ONE ITS ROOT
/// NAMES, AND THIS IS THE ONE FUNCTION THAT ANSWERS THAT `[MUST]`** — F160's
/// **third spelling**, swept out of all three trees by `entity-core-go`
/// (`-20-a` §2–§3).
///
/// **What it was.** Both halves of the §6.5 mutual mint took *the one*
/// `system/capability/token` out of `included` — the acceptance side by first
/// match in map order, this side by *exactly one or refuse*. Neither asked the
/// root, which has named the cap all along: [`reentry_grant_envelope_for`]
/// hands `cap_entity` to `build_connect_execute`, so the EXECUTE's `params`
/// **is** the cap, in full.
///
/// **Why that is the defect and not a tidiness point.** `included` is outside
/// anything the author signed and is a `BTreeMap<Hash, _>` iterated in
/// content-hash order, so a planted second token is not a coin flip here the
/// way it is in a randomised-map language — it sorts first, or it does not,
/// **deterministically**. Either spelling then hands the outcome to whoever can
/// write the map: the first match picks the decoy (which fails the granter leg,
/// and the honest grant is dropped with it), and *exactly one or refuse* ends
/// the grant outright. ⚠ **That second shape is the one no gate of ours saw** —
/// `signature_lookup_sites.rs` reads `.find(` and `sole_*` against *identity*
/// needles, and a capability token is neither.
///
/// **The consequence, stated narrowly** (go's framing, which holds here): the
/// frame has one author, so a third party plants into its `included` only from
/// on path, which over a secure binding means not at all. What is lost is
/// originating authority — the pre-mutual-minting state — not authority
/// forged. It is reported and fixed as the **class**, not for its severity.
///
/// ⭐ **One function, both sides.** The minting side keys its
/// `minted_reentry_grants` ledger on what it believes it sent, and the
/// accepting side installs what it believes it got; if those two answers come
/// from two pieces of code they can disagree, and the symptom is a counterpart
/// wielding a cap we do not recognise. They are one answer now.
///
/// `None` means **the root names no capability** — `params` absent, not an
/// entity, carrying no `content_hash`, or not a `system/capability/token`.
/// Nothing is picked out of `included` in its place.
pub(crate) fn reentry_grant_cap(grant: &Envelope) -> Option<Entity> {
    let params = entity_wire::cbor_map_field_raw(&grant.root.data, "params")?;
    // `decode_entity`, not `decode_entity_parts`: it **requires** the carried
    // `content_hash`, and here that hash is load-bearing twice over — it is the
    // ledger key the counterpart names when it wields by reference, and it is
    // the target the granter's signature covers. A params entity that omits it
    // is a root that named nothing.
    let cap = entity_wire::decode_entity(params).ok()?;
    if cap.entity_type != entity_types::TYPE_CAP_TOKEN {
        return None;
    }
    Some(cap)
}

/// The §6.5 ledger's resolution key — [`reentry_grant_cap`]'s hash.
///
/// Keyed on the cap's content hash because that is the value the counterpart
/// puts in its EXECUTE `capability` field when it wields by reference (§6.5
/// ruling 2026-08-07).
pub(crate) fn reciprocal_cap_hash(grant: &Envelope) -> Option<Hash> {
    reentry_grant_cap(grant).map(|cap| cap.content_hash)
}

/// Reader task body. Loops reading frames off the connection's read half,
/// decoding them as EXECUTE_RESPONSE, and routing each response to the
/// awaiting caller via its `request_id` oneshot. Frames that don't match
/// a pending entry are logged + dropped.
///
/// Exits on first read error or decode failure — terminating the task
/// drops the `Pending` map's senders, so all in-flight callers' awaits
/// resolve with `RecvError` (translated to a connection error), and raises
/// `ended` so dispatches issued *after* the exit fail at once instead of at
/// the request deadline (see [`RemoteConnection::reader_ended`]).
///
/// It raises a flag and drops senders; it does **not** evict the pooled
/// binding and does **not** write liveness. Both would be the §A1 seam
/// discipline inverted — and evicting here is worse than doing nothing:
/// `demote_peer_on_transport_error`'s no-clobber guard fires only while the
/// failed endpoint is *still* the binding, so an eviction from in here
/// disarms the very demotion the failure is about to trigger, and
/// `escalate_unbound_suspect` (which escalates only from `suspect`) then
/// finds nothing owed. The status entity would sit on `connected` for good.
#[allow(clippy::type_complexity)]
// Nine arguments: the read half, the demux table, the ended flag, the peer's id
// for every log line, the write half (a pong needs one and no handler stack),
// the reentry dispatch context, the authenticated session, and §3a's two. Each
// is a distinct fact the reader cannot derive, and the §3a two least of all:
// *which peer we asked*, and the counter the proposal asks a caller to keep.
// (It was ten; `0.8.3.29`'s switch removed *whether this binding leaves a
// response unprotected*, because the answer no longer varies.)
#[allow(clippy::too_many_arguments)]
fn spawn_reader_loop(
    mut reader: Box<dyn AsyncRead + Unpin + Send>,
    pending: Pending,
    ended: Arc<AtomicBool>,
    remote_peer_id: String,
    // `writer` is the connection's write half, passed **unconditionally** — not
    // only when a dispatch context exists.
    //
    // ⛔ **Because answering a §5.1 `ping` needs a writer and nothing else
    // `[MUST]` (§5.0; §4.2).** Connect is pre-authorized in every connection
    // state and a pong is a pure function of the ping, so a reader that can
    // write a frame can answer one — it does not need a handler stack. Before
    // this the writer arrived only inside `reentry`, so a context-free dialer
    // dropped every inbound EXECUTE including pings, and under §5.0 the ACCEPTOR
    // now pings. See the `ping` arm in the body for what that cost.
    writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Unpin + Send>>>,
    reentry: Option<Arc<crate::PeerShared>>,
    // ⭐ **§4.2a's authenticated session identity, for `connect:renew`** (§4.4).
    //
    // ⚠ **The DIALER owes `renew` too, and that is the non-obvious half.**
    // §4.1: *"The session is symmetric `[MUST]`. Once established, either peer
    // MAY send an EXECUTE. Which end dialed confers no authority."* A serving
    // peer that dials sends `grant` with at least its floor (§4.4), so the end
    // it dialled holds a capability from us and may ask us to renew it — on
    // this connection, which is the only session between us. Passing `None`
    // here would make that request answer `internal_error` on a dialed
    // connection and `200` on an accepted one, for the same protocol.
    session: Option<crate::connection::AuthenticatedSession>,
    // ⛔ **§3a's two caller-side inputs** (carried-request DRAFT 3).
    //
    // `responder_identity` is the `system/peer` of **the peer this caller
    // asked** — the one whose session proof it verified at the handshake, read
    // off the wire and never re-derived (§4.5a item 4). A response signed by
    // anybody else is not an answer from the peer we asked.
    //
    // ⛔ **`require_signed_responses` IS DELETED, not defaulted** (`0.8.3.29`
    // §1.1). The switch is thrown: a response carrying neither a signature nor
    // `request` is discarded over **every** binding, so there is no per-binding
    // input left for this task to take. The reader therefore no longer needs to
    // know anything about the channel — see `verify_response`, where the
    // parameter was removed rather than given a safe default.
    responder_identity: Entity,
    // §3a: *"A caller SHOULD count the responses it discards. It is the only
    // sign that someone on the path is writing them."*
    discarded: Arc<AtomicU64>,
) -> ReaderTaskHandle {
    // §4.5a item 1: the format this dialed session negotiated, which every
    // response this reader sends is authored under. No session (an in-memory
    // fixture with no handshake) is the floor, as before negotiation.
    let active_format = session
        .as_ref()
        .map(|s| s.active_hash_format)
        .unwrap_or(entity_hash::HASH_ALGORITHM_SHA256);
    spawn_reader_task(async move {
        loop {
            let frame = match read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE).await {
                Ok(f) => f,
                Err(e) => {
                    tracing::debug!(
                        remote_peer = %remote_peer_id,
                        error = %e,
                        "reader: read_frame failed, terminating reader task"
                    );
                    break;
                }
            };
            let envelope = match decode_envelope(&frame) {
                Ok(e) => e,
                Err(e) => {
                    // ⛔ **§4.11 arm (f) on the DIALER side** (0.8.2.25). This
                    // was `break`, and `break` here is the most expensive
                    // disposition in the class: this task is the **demux** for
                    // every response in flight on this connection, so ending it
                    // fails all of them — a peer that sends us one undecodable
                    // frame cancels N unrelated admitted requests. §4.9(c)
                    // forbids that for each of them independently, and §4.10's
                    // *"MUST NOT … degrade service to in-flight requests"*
                    // forbids it again.
                    //
                    // The frame was read WHOLE (the length prefix was honoured),
                    // so the stream is synchronized on the next boundary and
                    // there is nothing to resynchronize by closing. `read_frame`
                    // above still `break`s, and correctly: `TruncatedFrame` and a
                    // transport error both leave the stream unusable.
                    //
                    // ⚠ **No coded frame goes back from here, and that is a
                    // deliberate divergence from `entity-core-go`** — routed
                    // rather than quietly taken. §4.11's emission is an
                    // EXECUTE_RESPONSE, and this half of the connection is the
                    // *client*: the only thing we could put on the wire is an
                    // EXECUTE_RESPONSE with an empty `request_id` travelling
                    // client→server, which the server's own loop routes to its
                    // reentry demux, finds no waiter for, and drops. That is a
                    // frame nobody can correlate answering a frame we cannot
                    // correlate. The half of §4.11 that has a caller here is the
                    // survival half, and it is the half we implement.
                    tracing::warn!(
                        remote_peer = %remote_peer_id,
                        error = %e,
                        "reader: undecodable frame refused; keeping the demux alive (§4.11 arm (f))"
                    );
                    continue;
                }
            };
            // §6.11(b) dialer-side reentry: an inbound EXECUTE (not a
            // RESPONSE) on the connection WE dialed is a delivery the remote
            // is pushing back to us — a subscription notification, a
            // continuation join, etc. — because we run no listener it could
            // dial independently. Dispatch it through our handler stack and
            // write the EXECUTE_RESPONSE back over this same write half. The
            // accept-side loop already does the symmetric thing (it routes
            // inbound EXECUTE_RESPONSEs to its reentry demux); without this,
            // a Rust peer acting as a no-listener subscriber silently drops
            // every reentry delivery.
            if envelope.root.entity_type != entity_types::TYPE_EXECUTE_RESPONSE {
                // ⛔ **A §5.1 `ping` is answered WITHOUT a dispatch context
                // `[MUST]` (§5.0).** *"Neither end treats a ping from the other
                // as an error, and each answers every ping it receives."*
                //
                // **This is the obligation §5.0 creates for the DIALER, and it
                // is self-inflicted the moment the acceptor's loop exists.**
                // `entity-core-go` found it on their own tree first and routed
                // it: *"implementing §5.0's accepting-end loop means every
                // DIALER must answer the acceptor's keepalive ping or be
                // demoted/evicted — not just full peers but conformance clients
                // and keystone matrix peers that only dial. This is the kind of
                // both-ends-protocol-loop obligation one side cannot satisfy
                // alone."* Their validator did not answer and it cost them a
                // flaky `t1_2` 502.
                //
                // **Our exposure was wider than theirs**, because it is not a
                // test client: `perform_connect` (no dispatch context) is what
                // `srflx.rs`'s two reflexive probes and `carrier.rs`'s signaling
                // carrier dial with. Those connections would have had every
                // inbound ping dropped, and the acceptor would have demoted and
                // EVICTED a live binding after `max_missed` — on the carrier,
                // the one connection that has to stay up.
                //
                // Answered here rather than by threading a context into those
                // dialers, because a context is not what the obligation needs:
                // §4.2 pre-authorizes connect in every state, and
                // `build_pong_response` reads only the ping. A probe that
                // deliberately carries no handler stack still owes a pong.
                if let Ok(fields) = entity_protocol::decode_execute_fields(&envelope.root.data) {
                    // ⚠ The path test is `strip_peer_prefix` over the normalized
                    // URI, **not** `Connection::is_connect_path`. §4.3 permits
                    // both spellings and an established counterpart sends the
                    // FULLY QUALIFIED one (`/{pid}/system/protocol/connect`),
                    // which `is_connect_path` — it only strips an `entity://`
                    // scheme — silently does not match. Measured: with
                    // `is_connect_path` here the pong arm never fired and
                    // `a12_a_context_free_dialer_answers_the_acceptors_ping`
                    // reddened at `disconnected`/`keepalive-miss`. This is the
                    // same trap `unknown_connect_operation_refusal` records in
                    // `connection.rs`, found the same way — by probing whether a
                    // real ping reached the arm, not by reading it.
                    let bare = entity_entity::EntityUri::strip_peer_prefix(
                        entity_entity::EntityUri::extract_handler_path(&fields.uri),
                    );
                    if fields.operation == "ping" && bare == entity_protocol::CONNECT_PATH {
                        let pong =
                            crate::connection::build_pong_response(&envelope, &fields.request_id);
                        let writer = writer.clone();
                        let peer = remote_peer_id.clone();
                        let pong_shared = reentry.clone();
                        let pong_request = crate::connection::established_name(&envelope);
                        crate::runtime::spawn(async move {
                            // §3a: a pong is an EXECUTE_RESPONSE like any
                            // other. ⚠ Only signable where this dialer has a
                            // reentry context to sign with; a context-free
                            // dialer still answers, unsigned, which a
                            // counterpart hears over a secure binding until the
                            // fold (F113's transition) — recorded here rather
                            // than left as a silent asymmetry.
                            let pong = match pong_shared.as_ref() {
                                Some(sh) => crate::connection::sign_outbound_response(
                                    sh,
                                    pong,
                                    pong_request,
                                    active_format,
                                ),
                                None => pong,
                            };
                            let frame = encode_envelope(&pong);
                            let mut w = writer.lock().await;
                            if let Err(e) = write_frame(&mut *w, &frame).await {
                                tracing::debug!(
                                    remote_peer = %peer,
                                    error = %e,
                                    "§5.0: failed to write pong over the dialed connection"
                                );
                            }
                        });
                        continue;
                    }
                }
                match &reentry {
                    Some(shared) => {
                        let shared = shared.clone();
                        let shared_for_sign = shared.clone();
                        let writer = writer.clone();
                        let peer = remote_peer_id.clone();
                        let session_task = session.clone();
                        // Spawn so the reader keeps draining: the dispatched
                        // handler may itself send a request back over THIS
                        // connection and await its response on this very
                        // reader (mirrors the accept loop's spawned dispatch).
                        crate::runtime::spawn(async move {
                            let response = crate::connection::dispatch_request_on_session(
                                &envelope,
                                shared,
                                Some(peer.as_str()),
                                session_task.as_ref(),
                            )
                            .await;
                            // ⛔ **§3a on the DIALER's direction too.** §4.1
                            // makes the session symmetric, so a dialer serving
                            // an inbound EXECUTE is a responder for that
                            // request and owes the same signed answer naming
                            // the same request. ⚠ A seat that signed only the
                            // accept path would pass every single-direction
                            // row and fail go's PASS 7 multi-peer suite, where
                            // this direction is what carries a relayed request.
                            let response = crate::connection::sign_outbound_response(
                                &shared_for_sign,
                                response,
                                crate::connection::established_name(&envelope),
                                active_format,
                            );
                            let resp_frame = encode_envelope(&response);
                            let mut w = writer.lock().await;
                            if let Err(e) = write_frame(&mut *w, &resp_frame).await {
                                tracing::debug!(
                                    remote_peer = %peer,
                                    error = %e,
                                    "reentry: failed to write EXECUTE_RESPONSE over dialed connection"
                                );
                            }
                        });
                    }
                    None => {
                        tracing::warn!(
                            remote_peer = %remote_peer_id,
                            "reader: inbound EXECUTE with no reentry dispatch context — dropped"
                        );
                    }
                }
                continue;
            }
            let resp = match entity_protocol::parse_execute_response(&envelope) {
                Ok(r) => r,
                Err(e) => {
                    // A frame we can't parse must fail *its own* request fast —
                    // it must never desync the multiplexed connection (we keep
                    // reading: `read_frame` already consumed this frame at its
                    // length boundary, so the next frame is intact) and it must
                    // never leave the awaiting caller to burn the full request
                    // timeout. Best-effort recover the `request_id` (a
                    // top-level response field, independent of the unparseable
                    // `result`) and drop that caller's oneshot: its await then
                    // resolves immediately as a connection error instead of
                    // hanging. If we can't recover the id, drop the frame and
                    // read on (still no desync).
                    let rid = entity_protocol::extract_response_request_id(&envelope);
                    tracing::warn!(
                        remote_peer = %remote_peer_id,
                        error = %e,
                        request_id = rid.as_deref().unwrap_or("<unknown>"),
                        "reader: parse_execute_response failed, failing that request"
                    );
                    if let Some(rid) = rid {
                        pending.lock().unwrap().remove(&rid);
                    }
                    continue;
                }
            };
            let request_id = resp.request_id.clone();
            // Pop the pending entry and deliver. `lock().unwrap()` is fine —
            // never held across await.
            let sender = pending.lock().unwrap().remove(&request_id);
            match sender {
                Some(entry) => {
                    // ⛔ **§3a'S CALLER TEST, and a failed one does NOT end the
                    // wait `[MUST]`** (carried-request DRAFT 3 §3a). *"A
                    // response that fails either test is discarded, and the
                    // request it claims to answer stays outstanding; at the
                    // request's deadline it fails as §6.12's `recv_timeout`."*
                    //
                    // ⭐ **That last clause is the property**: *a forged response
                    // must not be able to end a wait it could not answer.* A
                    // caller that treated a failed check as a failed request
                    // would hand an on-path party exactly the denial it was
                    // reaching for — so the entry is put BACK and the reader
                    // keeps reading.
                    match entity_protocol::verify_response(
                        &envelope,
                        &responder_identity,
                        entry.request,
                    ) {
                        Ok(()) => {
                            // The receiver may have been dropped (e.g., timeout
                            // raced ahead of the response). Best-effort send.
                            let _ = entry.tx.send(resp);
                        }
                        // ⛔ **THE id-ONLY MATCH IS DELETED, AND ITS ABSENCE IS
                        // THE RULE** (carried-request DRAFT 6 §3a: *"no response
                        // is matched by `request_id` alone, because a
                        // `request_id` is bound to nothing the responder
                        // judged"*).
                        //
                        // What stood here accepted a validly-signed refusal that
                        // named no request, on the reasoning that the pending
                        // map is keyed per connection so *"exactly one
                        // outstanding request carries that id"*. **That is true
                        // and it was not enough:** the signature proves only
                        // that the session's peer refused *something*, and every
                        // no-name refusal is a shape an on-path party can
                        // manufacture from our own honest request. Accepting one
                        // hands them a denial for a request that is still
                        // running — F120, which is why DRAFT 5 withdrew the
                        // id-only arm and DRAFT 6 removed the field it rested
                        // on.
                        //
                        // A no-name refusal now falls through to the arm below:
                        // counted, logged, and **the request stays outstanding**
                        // to its deadline. ⚠ The cost is real and was weighed
                        // (§12c): an honest refusal of a frame we broke
                        // ourselves now costs us a `recv_timeout` instead of a
                        // prompt answer. Only a broken sender meets it.
                        Err(why) => {
                            discarded.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(
                                remote_peer = %remote_peer_id,
                                request_id = %request_id,
                                reason = ?why,
                                "§3a: response discarded; the request stays outstanding and \
                                 will fail as `recv_timeout` if nothing valid arrives"
                            );
                            // ⚠ **A caller SHOULD count the responses it
                            // discards** (§3a): *"It is the only sign that
                            // someone on the path is writing them."*
                            pending.lock().unwrap().insert(request_id.clone(), entry);
                        }
                    }
                }
                None => {
                    tracing::warn!(
                        remote_peer = %remote_peer_id,
                        request_id = %request_id,
                        "reader: response with no pending entry — dropped (likely timed-out caller)"
                    );
                }
            }
        }
        // Raise the flag BEFORE clearing, so the two halves cannot leave a
        // gap: a caller that registered its entry just before the clear is
        // failed by the clear, and one that arrives just after it is failed by
        // the flag it is guaranteed to see.
        ended.store(true, Ordering::Release);
        tracing::debug!(
            remote_peer = %remote_peer_id,
            "reader: connection is over — later dispatches will fail immediately"
        );
        // On exit, drop the pending senders so any remaining awaiters
        // resolve immediately with a connection-broken error.
        let mut p = pending.lock().unwrap();
        p.clear();
    })
}

/// ⛔ **A FRESH, UNPREDICTABLE `request_id` PER CALL `[MUST]`** (carried-request
/// proposal DRAFT 3 §4.2a's *a resend is a new request*, F108; §4.2b item 8,
/// RP-3: *"an author chooses it unique among its own requests within their
/// lifetimes, and unpredictable"*).
///
/// ⛔ **THIS REPLACED A PER-CONNECTION COUNTER, AND THE COUNTER WAS AN F108
/// DEFECT AT THIS SEAT.** The ids were `req-1`, `req-2`, … from a sequence
/// reset by every new `RemoteConnection` — so the ordinary resend, *the same
/// call again after a lost connection*, minted `req-1` a second time and
/// produced an EXECUTE **byte-identical to the first**. F108 is exactly that:
///
/// > *"A response names the bytes it answers, not which arrival of them. Two
/// > presentations of one request share every answer, so a party that kept an
/// > answer to the first (a `503 session_closing`, a refusal, a result) can
/// > write it onto the second, and its signature and `request` both verify. A
/// > new `request_id` gives the resend a hash no kept answer names."*
///
/// ⚠ **Found by building F108, not by a failing row.** go's note reads *"go's
/// caller already mints a `request_id` per call, so the caller does not
/// change"* — true of go's 16 random bytes and **not** of a counter that
/// restarts. A per-call counter inside one connection satisfies the letter and
/// the resend case is the one that matters, because it is the case the kept
/// answer exists for.
fn fresh_request_id() -> String {
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    // Hex, like go's, so an id is comparable across seats in a log.
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Build an authenticated EXECUTE envelope for sending to a remote peer.
///
/// Per spec §5.2: author + capability + signature in the envelope.
/// When `deliver_to_params` is provided, includes deliver_to + deliver_token
/// on the EXECUTE per CONTINUATION §3.5 + INBOX §4.5.
///
/// `capability` is the **effective** EXECUTE capability — for an ordinary
/// internal/remote dispatch it is the connection grant; for a cross-peer
/// continuation dispatch the caller passes the continuation's scoped
/// `dispatch_capability` instead (EXTENSION-CONTINUATION §3.6 step 5 / §4.2
/// case 3 — the cap MUST NOT silently fall back to the connection grant,
/// V7 §6.8). `extra_included` carries the **full authority chain** of that
/// cap (EXTENSION-CONTINUATION §4.3 chain transport: the general V7
/// §3.1/§3.2 rule places only the leaf cap; the transitive parent/granter
/// chain is referenced from *within* the cap entities and MUST be bundled
/// explicitly). Empty `extra_included` + connection `capability` is
/// byte-identical to the pre-G2 behavior — every existing caller is
/// unaffected.
/// `audience` is the peer this request is **for** (§4.2a, 0.8.3.26) — the
/// `peer_id` of the peer we are sending to, inside the signed entity.
///
/// ⛔ **IT IS A REQUIRED PARAMETER, NOT AN `Option`, BECAUSE IT IS REQUIRED
/// WITH `author` AND THIS FUNCTION ALWAYS WRITES `author`.** §4.2a makes
/// `audience` *"required on every EXECUTE that carries `author`"*, and this is
/// the only production builder of an author-carrying EXECUTE in the tree — so a
/// bare `&str` here makes the omission unrepresentable and the compiler the
/// gate at every call site. An `Option<&str>` would have let the one production
/// caller keep passing nothing and every test keep compiling, which is how the
/// field was missing in the first place: `AGENTS.md`'s `hello.timestamp` rule is
/// *change the type, not the call sites*, and this is the same rule one
/// parameter down.
///
/// ⚠ **Pass the DESTINATION's peer-id, never the local one and never a value
/// derived from `uri`.** A request taken off its session is valid at no other
/// peer precisely because the receiver compares this against *itself*; deriving
/// it from the `uri` would make the check compare the address with itself and
/// pass by construction. `send_execute` passes `conn.remote_peer_id()`.
#[allow(clippy::too_many_arguments)]
pub fn build_authenticated_execute(
    keypair: &IdentityKeypair,
    capability: &Entity,
    auth_included: &HashMap<Hash, Entity>,
    extra_included: &HashMap<Hash, Entity>,
    request_id: &str,
    uri: &str,
    audience: &str,
    operation: &str,
    params: &Entity,
    resource: Option<&entity_capability::ResourceTarget>,
    deliver_to_params: Option<&DeliverToParams>,
    bounds: Option<&entity_handler::Bounds>,
    format: u8,
) -> Result<Envelope, PeerError> {
    build_authenticated_execute_with(
        keypair,
        capability,
        auth_included,
        extra_included,
        request_id,
        uri,
        audience,
        operation,
        params,
        resource,
        deliver_to_params,
        bounds,
        AuthoredTerms::default(),
        format,
    )
}

/// **What the AUTHOR signs about its own request's lifetime** (carried-request
/// proposal DRAFT 3 §3).
///
/// ⛔ **The field belongs to the author and to nobody else**, which is why it
/// is set here rather than filled in by a sender further down: `expires_at` is
/// the deadline the signature covers. A carrier *cannot* add it — it cannot
/// re-sign. (`once` was the other term; it left the core at `0.8.3.40`.)
///
/// ⚠ **Absent is right for this seat's own live dispatches today.** A request on
/// its author's own session over a **secure** binding needs no `expires_at`
/// (§4.2a). **The door exists because the day that changes — `plain`, or a
/// request we carry for someone — the field has to be the author's to set and
/// not a sender's to invent.**
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthoredTerms {
    /// `expires_at` — ms since the epoch, signed with the request.
    pub expires_at: Option<u64>,
}

/// [`build_authenticated_execute`] with the author's own lifetime terms
/// ([`AuthoredTerms`]).
///
/// ⛔ **`format` is the connection's active `content_hash_format`** (§4.5a
/// item 1): the EXECUTE root and the signature over it are wire surface. Pass
/// [`RemoteEndpoint::active_hash_format`], never the home — `params`, the
/// capability chain and the identity keep their own formats (items 1a, 2, 5).
#[allow(clippy::too_many_arguments)]
pub fn build_authenticated_execute_with(
    keypair: &IdentityKeypair,
    capability: &Entity,
    auth_included: &HashMap<Hash, Entity>,
    extra_included: &HashMap<Hash, Entity>,
    request_id: &str,
    uri: &str,
    audience: &str,
    operation: &str,
    params: &Entity,
    resource: Option<&entity_capability::ResourceTarget>,
    deliver_to_params: Option<&DeliverToParams>,
    bounds: Option<&entity_handler::Bounds>,
    terms: AuthoredTerms,
    format: u8,
) -> Result<Envelope, PeerError> {
    let identity = keypair
        .peer_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;

    // Build EXECUTE data
    let mut fields = vec![
        (entity_ecf::text("audience"), entity_ecf::text(audience)),
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(capability.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("operation"), entity_ecf::text(operation)),
        (entity_ecf::text("request_id"), entity_ecf::text(request_id)),
        (entity_ecf::text("uri"), entity_ecf::text(uri)),
    ];

    // The author's own terms. ⚠ **Pushed unsorted on purpose** — `to_ecf`
    // orders the map and `cbor_map_set_raw` re-sorts after the params splice,
    // so position here is not load-bearing (the comment at the splice records
    // why that was made true).
    if let Some(exp) = terms.expires_at {
        fields.push((
            entity_ecf::text("expires_at"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(exp)),
        ));
    }

    if let Some(rt) = resource {
        let targets_arr: Vec<entity_ecf::Value> = rt.targets.iter().map(entity_ecf::text).collect();
        let mut resource_fields = vec![(
            entity_ecf::text("targets"),
            entity_ecf::Value::Array(targets_arr),
        )];
        if !rt.exclude.is_empty() {
            let exclude_arr: Vec<entity_ecf::Value> =
                rt.exclude.iter().map(entity_ecf::text).collect();
            resource_fields.push((
                entity_ecf::text("exclude"),
                entity_ecf::Value::Array(exclude_arr),
            ));
        }
        fields.push((
            entity_ecf::text("resource"),
            entity_ecf::Value::Map(resource_fields),
        ));
    }

    // Include deliver_to + deliver_token per CONTINUATION §3.5 step 4
    if let Some(dt) = deliver_to_params {
        fields.push((
            entity_ecf::text("deliver_to"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("operation"),
                    entity_ecf::text(&dt.deliver_to_operation),
                ),
                (
                    entity_ecf::text("uri"),
                    entity_ecf::text(&dt.deliver_to_uri),
                ),
            ]),
        ));
        fields.push((
            entity_ecf::text("deliver_token"),
            entity_ecf::Value::Bytes(dt.deliver_token.content_hash.to_bytes().to_vec()),
        ));
    }

    // §3.11 / PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1: bounds MUST ride
    // the cross-peer EXECUTE. Before this the remote branch dropped bounds
    // entirely — `chain_depth`/`chain_id`/`ttl` were lost at every peer hop, so
    // a cross-peer continuation chain had nothing accumulating (Go finding 2).
    // `system/bounds` is a **typed-struct field → a bare CBOR map** (like
    // `deliver_to`), not a `{type,data}` entity wrapper (AGENTS
    // interop invariant). Optional fields are absent when unset (SHOULD-absent).
    if let Some(b) = bounds {
        let mut bounds_fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
        if let Some(ttl) = b.ttl {
            bounds_fields.push((entity_ecf::text("ttl"), entity_ecf::integer(ttl as i64)));
        }
        if let Some(budget) = b.budget {
            bounds_fields.push((
                entity_ecf::text("budget"),
                entity_ecf::integer(budget as i64),
            ));
        }
        if let Some(cd) = b.cascade_depth {
            bounds_fields.push((
                entity_ecf::text("cascade_depth"),
                entity_ecf::integer(cd as i64),
            ));
        }
        if let Some(chd) = b.chain_depth {
            bounds_fields.push((
                entity_ecf::text("chain_depth"),
                entity_ecf::integer(chd as i64),
            ));
        }
        if let Some(ref cid) = b.chain_id {
            bounds_fields.push((entity_ecf::text("chain_id"), entity_ecf::text(cid)));
        }
        if let Some(ref pcid) = b.parent_chain_id {
            bounds_fields.push((entity_ecf::text("parent_chain_id"), entity_ecf::text(pcid)));
        }
        if !b.visited.is_empty() {
            let visited_arr: Vec<entity_ecf::Value> =
                b.visited.iter().map(entity_ecf::text).collect();
            bounds_fields.push((
                entity_ecf::text("visited"),
                entity_ecf::Value::Array(visited_arr),
            ));
        }
        // Only attach `bounds` when it carries something — an all-absent bounds
        // is indistinguishable from no bounds and stays off the wire.
        if !bounds_fields.is_empty() {
            fields.push((
                entity_ecf::text("bounds"),
                entity_ecf::Value::Map(bounds_fields),
            ));
        }
    }

    // §3.4's inline params entity `{content_hash, data, type}`, spliced by
    // `encode_entity` so `data` rides as the caller's RAW bytes (§5.4). The
    // `ciborium::from_reader` + `to_ecf` form this replaces re-encoded every
    // outbound EXECUTE's params — which is the identity for anything our own
    // codec authored, and a silent rewrite for anything else: a `tree:merge`
    // `source_envelope` forwarded to a peer, or GUIDE-CONFORMANCE §7a.2a's
    // in-band reentry capability / granter / signature, whose whole contract
    // is that they round-trip without a decode+re-encode cycle. Added LAST and
    // through `cbor_map_set_raw`, which re-sorts into ECF key order, so the
    // field order this used to depend on is no longer load-bearing.
    let data = entity_wire::cbor_map_set_raw(
        &entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        "params",
        &entity_wire::encode_entity(params),
    )
    .map_err(|e| PeerError::ConnectionError(format!("build execute params: {}", e)))?;
    // §4.5a item 1: under the connection's active format, not `Entity::new`'s
    // home (G-22d-1).
    let execute = Entity::new_with_format(entity_types::TYPE_EXECUTE, data, format)
        .map_err(|e| PeerError::ConnectionError(format!("build execute: {}", e)))?;

    // Sign the EXECUTE entity
    let sig_bytes = keypair.sign(&execute.content_hash.to_bytes());
    let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(sig_bytes),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(execute.content_hash.to_bytes().to_vec()),
        ),
    ]));
    let sig_entity = Entity::new_with_format(entity_entity::TYPE_SIGNATURE, sig_data, format)
        .map_err(|e| PeerError::ConnectionError(format!("build signature: {}", e)))?;

    // Build envelope
    let mut envelope = Envelope::new(execute);
    envelope.include(identity);
    envelope.include(capability.clone());
    envelope.include(sig_entity);

    // Include auth chain entities (granter identity, capability signatures, etc.)
    for (h, ent) in auth_included {
        if envelope.find_included(h).is_none() {
            envelope.include(ent.clone());
        }
    }

    // EXTENSION-CONTINUATION §4.3 chain transport: bundle the full authority
    // chain of the (scoped) EXECUTE capability — parent/granter caps, granter
    // identities, and the per-link bound signatures — so the verifying peer
    // can validate the chain to a root it recognizes. Over-inclusion is free
    // (content-addressed dedup); empty for ordinary connection-grant dispatch.
    for (h, ent) in extra_included {
        if envelope.find_included(h).is_none() {
            envelope.include(ent.clone());
        }
    }

    // Include deliver_token entities for async delivery chain verification
    if let Some(dt) = deliver_to_params {
        envelope.include(dt.deliver_token.clone());
        envelope.include(dt.deliver_token_sig.clone());
        // Include the granter identity (already in envelope as our identity,
        // but ensure it's there for chain verification)
        if envelope
            .find_included(&dt.local_identity.content_hash)
            .is_none()
        {
            envelope.include(dt.local_identity.clone());
        }
    }

    Ok(envelope)
}

/// Send an authenticated EXECUTE to a remote peer over an established connection.
///
/// Returns the parsed response.
///
/// **Concurrency (Class G / F-WB28, Option A — multiplexed transport).**
/// Multiple `send_execute` calls on the same `RemoteConnection` proceed
/// concurrently per V7 §6.x transport-reentry contract: each gets a
/// unique `request_id`; the writer mutex is held only across the brief
/// `write_frame`; the response is awaited via a per-request oneshot
/// channel that the reader task delivers into.
///
/// `dispatch_cap`, when `Some`, is the scoped capability that authorizes
/// *this* EXECUTE (a continuation's `dispatch_capability`); it replaces the
/// connection grant as the EXECUTE capability and MUST NOT fall back to it
/// (EXTENSION-CONTINUATION §3.6 step 5 / §4.2 case 3; V7 §6.8). `chain_bundle`
/// is its full authority chain for envelope transport (§4.3). `None` + empty
/// bundle ⇒ ordinary connection-grant dispatch, unchanged.
#[allow(clippy::too_many_arguments)]
pub async fn send_execute(
    conn: &dyn RemoteEndpoint,
    keypair: &IdentityKeypair,
    uri: &str,
    operation: &str,
    params: &Entity,
    resource: Option<&entity_capability::ResourceTarget>,
    deliver_to_params: Option<&DeliverToParams>,
    dispatch_cap: Option<&Entity>,
    chain_bundle: &HashMap<Hash, Entity>,
    bounds: Option<&entity_handler::Bounds>,
) -> Result<entity_protocol::ParsedResponse, PeerError> {
    let request_id = conn.next_request_id();

    // ⛔ **A CONNECT OPERATION IS SENT BARE, FROM EVERY PATH `[MUST]`** (§4.2a;
    // §4.7 step 4, `0.8.3.29` D-6/D-13). *"A connect EXECUTE carries none of
    // `author`, `capability`, `audience`, `expires_at` and no `once: true`."*
    //
    // ⛔ **THIS IS THE SENDER HALF, AND THIS SEAT HAD GO'S DEFECT EXACTLY.**
    // Our keepalive was always bare (`keepalive.rs` builds through
    // `build_connect_execute_at`), but `Peer::execute` → `make_execute_fn` →
    // here **authored** anything, connect path included — so
    // `client.execute("/{peer}/system/protocol/connect", "ping", …)` sent an
    // `author`, a `capability` and an `audience`. The moment the receiving half
    // of step 4 was built, that call drew `400 invalid_request` from our own
    // peer. go measured the same shape on itself and wrote it down: *"go's
    // general `Execute` authored a connect operation sent through it, and its
    // keepalive did not. Check your own general execute path for the same, not
    // only your keepalive."*
    //
    // ⭐ **Fixed HERE rather than at each caller, because here is the one
    // outbound authoring path**: `send_execute` is what `make_execute_fn`'s
    // remote branch, the SDK and every handler sub-dispatch reach the wire
    // through. A fix at `Peer::execute` would have left the sub-dispatch path
    // authoring, and nothing would have said so.
    //
    // ⚠ **`resource`, `bounds` and `deliver_to` are dropped with the rest, and
    // that is not over-reach:** a connect operation is the session's own, it is
    // answered by the connect handler before verification, and none of the
    // three is read on that path. Carrying them would put unsigned claims on a
    // frame nobody signs.
    if entity_entity::EntityUri::strip_peer_prefix(entity_entity::EntityUri::extract_handler_path(
        uri,
    )) == entity_protocol::CONNECT_PATH
    {
        let execute = entity_protocol::build_connect_execute_at(
            uri,
            &request_id,
            operation,
            params,
            conn.active_hash_format(),
        )
        .map_err(|e| PeerError::ConnectionError(e.to_string()))?;
        let frame = entity_wire::encode_envelope(&Envelope::new(execute));
        return conn.dispatch_raw(request_id, frame).await;
    }

    // §3.6 step 5: the dispatched EXECUTE's capability is the continuation's
    // scoped dispatch_capability when present — never a silent fallback to
    // the broad connection grant (V7 §6.8). Ordinary dispatches pass None.
    // Owned holder for the originating cap in the `None` arm — `originating_
    // capability()` returns an owned `Entity` (§6.5 mutual minting stores it
    // behind interior mutability on the acceptor endpoint), so bind it here and
    // borrow, keeping `effective_cap` a `&Entity` for both arms.
    let originating_owned;
    let effective_cap = match dispatch_cap {
        Some(cap) => cap,
        // Not every endpoint holds originating authority yet. An acceptor's
        // `capability()` is the cap it minted FOR the remote; the valid
        // originating cap is the reciprocal §6.5 grant the remote minted for us
        // (`held_capability`), which lands a beat after channel-open. Until it
        // arrives this is `None` — refuse locally so the failure is named and
        // attributable rather than a misleading `401 unresolvable_grantee`.
        None => {
            originating_owned = conn.originating_capability().ok_or_else(|| {
                PeerError::NoOriginatingAuthority(format!(
                    "no originating authority for {}: this endpoint holds no capability granted \
                     to us by the remote, only one we minted for it. A dispatch over an accepted \
                     connection must carry the caller-minted reentry capability explicitly \
                     (§7a.2a). See docs/SPEC-AMBIGUITIES.md '§6.5 symmetric originate'.",
                    conn.remote_peer_id()
                ))
            })?;
            &originating_owned
        }
    };

    // ⛔ §6.5 mutual minting, **SIGNALING step 1** (arch `-20-e`, relayed in go
    // `-20-e` §1): wielding a reciprocal cap CARRIES it — the cap, the
    // granter's signature over it and the granter identity, which
    // `accept_reentry_grant` kept as the endpoint's `originating_included`.
    // The by-reference wield this replaces (arch `cbe9dff`) is withdrawn in two
    // steps: every acceptor carries first, and only once every seat has
    // shipped that does any granter stop resolving by reference (step 2). A
    // granter that stopped early would break every cross-peer connection from a
    // seat that had not moved.
    // §4.2a's `audience` is the peer we are dialing, read off the endpoint and
    // not off `uri`: the receiver's address gate compares it with its own
    // peer-id, so a value derived from the address we are sending to would be
    // self-confirming. `remote_peer_id()` is the authenticated counterpart.
    let audience = conn.remote_peer_id();
    // ⛔ **A REQUEST AUTHORED OVER A BINDING THAT IS NOT SECURE CARRIES
    // `expires_at` `[MUST]`** (§4.2a; §4.0a *"What a binding that is not secure
    // costs"* — *"a request can be presented again within its signed
    // lifetime"*).
    //
    // ⭐ **ONE SITE, because `send_execute` is this crate's one outbound
    // authoring path** — the same reason the bare-connect fix lives here
    // (`make_execute_fn`'s remote branch, the SDK and every handler
    // sub-dispatch reach the wire through it). A fix at `Peer::execute` would
    // have left the sub-dispatch path authoring without one, and the
    // subscription delivery that go's row drives is exactly a sub-dispatch.
    //
    // ⛔ **`AuthoredTerms` existed with NO caller, and its doc comment is why
    // it stayed that way**: *"`ecs` is the only binding we serve … the door
    // exists because the day either changes — `plain` …"*. That day was
    // `33d6e88`, when this peer began serving all three bindings, and S-26
    // made it dial one. **A comment explaining why a surface is unexercised is
    // a standing instruction not to try, and it never expires on its own**
    // (`TESTING-AND-EVIDENCE.md`) — this one was true when written and had
    // been false for a day.
    //
    // ⚠ **The deadline is the author's, so it is set here and not by the
    // sender further down**: the signature covers it and a carrier cannot
    // re-sign. §4.2a gives no value, so this is a policy choice — the
    // connection's own request timeout, which is the window this caller will
    // actually wait, rather than a number invented for the field.
    //
    // ⚠ **Secure bindings are left ABSENT, not given a far-future value.** A
    // request on its author's own session over a secure binding needs none
    // (§4.2a), and ONE VALUE ONE ENCODING says absent is how *no deadline* is
    // spelled.
    let terms = if entity_protocol::channel::is_secure(conn.channel()) {
        AuthoredTerms::default()
    } else {
        let deadline =
            crate::liveness::now_ms().saturating_add(DEFAULT_REQUEST_TIMEOUT.as_millis() as u64);
        tracing::debug!(
            remote_peer = %audience,
            channel = conn.channel(),
            expires_at = deadline,
            "§4.2a: authoring `expires_at` — this session's binding is not secure"
        );
        AuthoredTerms {
            expires_at: Some(deadline),
        }
    };
    // The proof follows the token: a renewed grant ships the entities its
    // renew delivered, never the handshake's (see `RemoteConnection::renewed`).
    // An explicit `dispatch_cap` carries its own chain in `chain_bundle`.
    let renewed_included = if dispatch_cap.is_none() {
        conn.originating_included()
    } else {
        None
    };
    let envelope = build_authenticated_execute_with(
        keypair,
        effective_cap,
        renewed_included
            .as_ref()
            .unwrap_or_else(|| conn.auth_included()),
        chain_bundle,
        &request_id,
        uri,
        audience,
        operation,
        params,
        resource,
        deliver_to_params,
        bounds,
        terms,
        conn.active_hash_format(),
    )?;

    tracing::debug!(
        remote_peer = %conn.remote_peer_id(),
        request_id = %request_id,
        uri = %uri,
        operation = %operation,
        transport = conn.transport_type(),
        "remote: sending EXECUTE"
    );

    let resp = conn.dispatch_envelope(request_id.clone(), envelope).await?;

    tracing::debug!(
        remote_peer = %conn.remote_peer_id(),
        request_id = %request_id,
        status = resp.status,
        "remote: received response"
    );

    Ok(resp)
}

/// Parameters for including deliver_to on an outbound EXECUTE.
pub struct DeliverToParams {
    /// The deliver_to delivery spec URI.
    pub deliver_to_uri: String,
    /// The deliver_to operation (default "receive").
    pub deliver_to_operation: String,
    /// The deliver_token capability entity (included in envelope).
    pub deliver_token: Entity,
    /// Signature for the deliver_token (included in envelope).
    pub deliver_token_sig: Entity,
    /// Local identity entity as granter (included in envelope).
    pub local_identity: Entity,
}

/// Generate a deliver_token per INBOX §5.1 + CONTINUATION §3.5 step 4.
///
/// Creates a scoped capability token authorizing the remote peer to deliver
/// to the specified inbox URI. The token is signed by the local keypair.
///
/// Per INBOX §5.1:
///   - handlers: system/inbox
///   - resources: the inbox URI
///   - operations: receive
///   - grantee: remote peer identity
///   - delegation_caveats: no_delegation (§5.2)
pub fn generate_deliver_token(
    keypair: &IdentityKeypair,
    remote_identity_hash: Hash,
    deliver_to_uri: &str,
    deliver_to_operation: &str,
) -> Result<DeliverToParams, PeerError> {
    generate_deliver_token_until(
        keypair,
        remote_identity_hash,
        deliver_to_uri,
        deliver_to_operation,
        None,
    )
}

/// How long a result `deliver_token` lives when the dispatch window it is
/// minted in has no end. CONTINUATION §3.6a bounds the token by that window
/// and names no value for an unbounded one; this is go's choice too
/// (`DeliverTokenLifetimeMs`), so a token minted for one delivery is not a
/// standing grant at either seat.
pub const DELIVER_TOKEN_LIFETIME_MS: u64 = 10 * 60_000;

/// ⛔ **The RESULT deliver_token, bounded by its dispatch window**
/// (CONTINUATION §3.6a `[MUST]`: `expires_at <= the continuation's own
/// dispatch window`; go 11-06-b §3 row 4). `window_end` is the earliest
/// `expires_at` on the dispatch capability's chain; the token expires at
/// `min(now + DELIVER_TOKEN_LIFETIME_MS, window_end)`, and **a window that has
/// already ended mints nothing** (§6.2 *Mints at a caller's request* rule 2)
/// → `Err`. [`generate_deliver_token`] minted with no `expires_at` at all.
pub fn generate_result_deliver_token(
    keypair: &IdentityKeypair,
    remote_identity_hash: Hash,
    deliver_to_uri: &str,
    deliver_to_operation: &str,
    window_end: Option<u64>,
) -> Result<DeliverToParams, PeerError> {
    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let end = window_end.map_or(now_ms + DELIVER_TOKEN_LIFETIME_MS, |w| {
        w.min(now_ms + DELIVER_TOKEN_LIFETIME_MS)
    });
    if entity_capability::deliver_to_names_a_pattern(deliver_to_uri, deliver_to_operation) {
        return Err(PeerError::ConnectionError(format!(
            "deliver_token: deliver_to {deliver_to_uri} {deliver_to_operation} names a pattern, \
             not one path and one operation (CONTINUATION §3.6a)"
        )));
    }
    if end <= now_ms {
        return Err(PeerError::ConnectionError(format!(
            "deliver_token: the dispatch window ended at {end}, not later than the mint at \
             {now_ms} — an ended window mints nothing (CONTINUATION §3.6a)"
        )));
    }
    generate_deliver_token_until(
        keypair,
        remote_identity_hash,
        deliver_to_uri,
        deliver_to_operation,
        Some(end),
    )
}

fn generate_deliver_token_until(
    keypair: &IdentityKeypair,
    remote_identity_hash: Hash,
    deliver_to_uri: &str,
    deliver_to_operation: &str,
    expires_at: Option<u64>,
) -> Result<DeliverToParams, PeerError> {
    let identity = keypair
        .peer_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;

    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let token = entity_capability::CapabilityToken {
        minted_under: None,
        grants: vec![entity_capability::deliver_token_grant_for(
            deliver_to_uri,
            deliver_to_operation,
        )],
        granter: entity_capability::Granter::Single(identity.content_hash),
        grantee: remote_identity_hash,
        parent: None,
        created_at: now_ms,
        expires_at,
        not_before: None,
        delegation_caveats: Some(entity_capability::DelegationCaveats {
            max_delegation_depth: Some(0), // no delegation per INBOX §5.2
            max_delegation_ttl: None,
            no_delegation: Some(true),
            unknown_keys: Vec::new(),
        }),
        // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
        nonce: Some(entity_capability::Nonce::fresh()),
    };

    let token_entity = token
        .to_entity()
        .map_err(|e| PeerError::ConnectionError(format!("build deliver token: {}", e)))?;

    // Sign the token
    let sig_bytes = keypair.sign(&token_entity.content_hash.to_bytes());
    let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(sig_bytes),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(identity.content_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(token_entity.content_hash.to_bytes().to_vec()),
        ),
    ]));
    let sig_entity = Entity::new(entity_entity::TYPE_SIGNATURE, sig_data)
        .map_err(|e| PeerError::ConnectionError(format!("build token sig: {}", e)))?;

    Ok(DeliverToParams {
        deliver_to_uri: deliver_to_uri.to_string(),
        deliver_to_operation: deliver_to_operation.to_string(),
        deliver_token: token_entity,
        deliver_token_sig: sig_entity,
        local_identity: identity,
    })
}

/// Render a refused response as `"<status> <code>: <message>"` for the
/// dialer's error text, falling back to the bare status when the body is
/// not a `system/protocol/error`.
///
/// **Why this exists (the R-7 extractor audit, 2026-08-12).** The four
/// handshake refusal sites — hello and authenticate, over TCP/memory
/// here and over HTTP in `http_connection.rs` — used to format the
/// status and drop `resp.result` on the floor. The responder builds a
/// properly coded error there (`incompatible_hash_format`,
/// `unsupported_key_type`, `authentication_failed`,
/// `unresolvable_grantee`, …) and the dialer threw the code away, so a
/// whole class of handshake failure could only ever be asserted by its
/// status. That is the same defect go found one layer below their
/// checks in `regBind`, in our tree: not a check that forgot to assert
/// the code, but an extractor that made the code unassertable.
/// `entity_handler::decode_error_entity` already existed — the SDK's
/// error mapping uses it; these sites simply never called it.
pub(crate) fn refusal_detail(status: u32, result: &Entity) -> String {
    match entity_handler::decode_error_entity(result) {
        Some((code, message)) => match (code, message) {
            (Some(c), Some(m)) => format!("{} {}: {}", status, c, m),
            (Some(c), None) => format!("{} {}", status, c),
            (None, Some(m)) => format!("{} ({}): {}", status, result.entity_type, m),
            (None, None) => format!("{} ({}, undecodable body)", status, result.entity_type),
        },
        None => format!("{} ({})", status, result.entity_type),
    }
}

/// Check if a URI targets a remote peer (different from local_peer_id).
pub fn is_remote_uri(uri: &str, local_peer_id: &str) -> bool {
    // ⛔ **Only an absolute path names a peer by its first segment** (cut D
    // D-5, arch `ROUTING-2026-11-09-a` §2.7): `{X}/a` — and the authority-
    // stripped remainder of `entity://{local}/{X}/a` — is peer-relative, so
    // it is this peer's whatever `X` looks like.
    if let Some(path) = uri.strip_prefix('/') {
        if EntityUri::is_peer_id(path) {
            return false; // bare peer_id, not a path
        }
        // Check if the first segment is a peer_id and differs from ours
        if let Some(slash_pos) = path.find('/') {
            let first_segment = &path[..slash_pos];
            if EntityUri::is_peer_id(first_segment) && first_segment != local_peer_id {
                return true;
            }
        }
    }
    // Check entity:// URI format
    if uri.starts_with("entity://") {
        if let Ok(parsed) = entity_entity::EntityUri::parse(uri) {
            if !parsed.peer_id.is_empty() && parsed.peer_id != local_peer_id {
                return true;
            }
        }
    }
    false
}

/// Extract the peer_id from a URI that targets a remote peer.
pub fn extract_peer_id_from_uri(uri: &str) -> Option<String> {
    // Try entity:// format first.
    //
    // `is_peer_id` is applied here for the same reason the qualified-path
    // branch below applies it: this function names the peer a dispatch will be
    // ROUTED to, and every consumer downstream treats the result as a
    // canonical 46-char base58 peer-id. It previously returned
    // `parsed.peer_id` unchecked, so `entity://<anything>/path` yielded an
    // authority the path branch would have rejected — asymmetric validation
    // between two branches of one function.
    //
    // That gap had a real victim. An `entity://ecfv1-sha256:<hex>/...` URI —
    // addressing a peer by its identity-entity hash rather than its peer-id —
    // flowed unvalidated into `get_or_connect`, missed transport resolution
    // (nothing is keyed by that string), escalated to the §10.3 seam, and
    // reached `pair_key`/`glare_role` as one half of a MIXED-ENCODING pair.
    // Both of those hash their inputs byte-exact, so the two peers derived
    // different rendezvous buckets AND both resolved to `Impolite` — every
    // peer-id sorts below every `ecfv1-…` string — so both offered and
    // neither ever found the other. `included_count=0`, forever, with every
    // visible step reporting success. Found by `entity-browser-rust`'s
    // two-browser rig; pinned natively by
    // `entity_signaling::webrtc`'s mixed-encoding tests.
    if uri.starts_with("entity://") {
        if let Ok(parsed) = entity_entity::EntityUri::parse(uri) {
            if EntityUri::is_peer_id(&parsed.peer_id) {
                return Some(parsed.peer_id);
            }
        }
    }
    // Try an absolute path: /{peer_id}/rest/of/path. A path without a leading
    // `/` is peer-relative and names no peer (cut D D-5).
    let path = uri.strip_prefix('/')?;
    if let Some(slash_pos) = path.find('/') {
        let first_segment = &path[..slash_pos];
        if EntityUri::is_peer_id(first_segment) {
            return Some(first_segment.to_string());
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them
    #![allow(clippy::disallowed_methods)]

    /// Poll a future once: every store these rows build answers without waiting.
    fn now<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("a memory store's read pended"),
        }
    }

    /// The waiting resolution, polled once, under the name these rows call.
    fn resolve_transport_address(
        peer_id: &str,
        content_store: &dyn ContentStore,
        location_index: &dyn LocationIndex,
        local_peer_id: &str,
    ) -> Result<String, PeerError> {
        now(super::resolve_transport_address(
            peer_id,
            content_store,
            location_index,
            local_peer_id,
        ))
    }
    use super::*;

    /// §6.5 mutual minting: mint the reciprocal reentry capability and wrap it in a
    /// `reentry-grant` connect-EXECUTE for delivery over a just-completed dial.
    ///
    /// `granter = us` (the dialer's authored identity under the connection's active
    /// format), `grantee = grantee_hash` (the acceptor). `grants` is supplied by the
    /// caller and MUST be [`crate::connection::assemble_inbound_grants`]' answer for
    /// this counterpart — the grant we would issue it as an inbound dialer, per the
    /// §6.5 (b) *Contents* ruling. It is a parameter rather than assembled here so
    /// this builder stays a pure wire-shape function the acceptance-side tests can
    /// drive; the *decision* lives at the one call site that has the establishment
    /// in hand. The far side, when it later originates a dispatch carrying this
    /// cap, is verified by *us*: `verify_request` checks `grantee == author` (the
    /// acceptor) and the chain roots at `granter == our identity` — exactly what this
    /// token satisfies. The cap is both the connect-EXECUTE's `params` and its sole
    /// `included` capability-token, so the acceptor recovers it with a single scan.
    ///
    /// Unsigned like `hello`/`authenticate` (a connect-shaped EXECUTE): the enclosed
    /// cap's granter identity is the authorization, not a connection grant — the
    /// receiver self-verifies it against the peer it authenticated.
    // Rows build a reentry-grant frame with a fresh mint; the dial path mints
    // through the one slot (-P) and wraps with [`reentry_grant_envelope_for`].
    // ⚠ Here, in the test module, rather than `#[cfg(test)]` beside the production
    // code: the mint-site and issuance-record gates read a file up to its first
    // `#[cfg(test)]`, and one mid-file hid the deliver-token mint below it.
    pub(crate) fn build_reentry_grant_envelope(
        keypair: &IdentityKeypair,
        grantee_hash: Hash,
        active_format: u8,
        assembled: crate::connection::InboundGrant,
    ) -> Result<Envelope, PeerError> {
        let crate::connection::InboundGrant { grants, expires_at } = assembled;
        // `F`, through the declared seam, because that is the clock this token's
        // validity is judged on (S-8; go's trap T-1).
        let now_ms = entity_capability::wall_clock_ms();
        // §4.5a item 1a — floor, not `active_format`. `active_format` still governs
        // the cap-token entity built just below (item 1); only the identity is
        // excepted.
        let local_identity = keypair
            .peer_entity()
            .map_err(|e| PeerError::ConnectionError(format!("build identity: {}", e)))?;
        let cap_token = entity_capability::CapabilityToken {
            minted_under: None,
            grants,
            granter: entity_capability::Granter::Single(local_identity.content_hash),
            grantee: grantee_hash,
            parent: None,
            created_at: now_ms,
            // ⛔ **The §6.5 (b) reciprocal mint is a capability THE HANDSHAKE MINTS,
            // so the same lifetime rule reaches it `[MUST]`** (S-7 rev 9, scoped
            // rev 10). It is the same grant `assemble_inbound_grants` would issue
            // this counterpart on an inbound dial — *"posture, not direction"*
            // (K-18) — so a lifetime rule that reached only the responder's mint
            // would leave the dialer's half of the very same authority on a
            // different clock. ⚠ **This was a fixed 24 h for everyone**, which made
            // a named key's reciprocal token expire while its inbound token did
            // not: the same key, two lifetimes, depending on who dialled.
            expires_at,
            not_before: None,
            delegation_caveats: None,
            // -K §3.6: a runtime mint draws its own nonce (Amendments 2–4).
            nonce: Some(entity_capability::Nonce::fresh()),
        };
        let cap_entity = cap_token
            .to_entity_with_format(active_format)
            .map_err(|e| PeerError::ConnectionError(format!("build reciprocal cap: {}", e)))?;
        reentry_grant_envelope_for(keypair, cap_entity, active_format)
    }

    /// ⛔ Cut D D-5: only an absolute path names a peer by its first segment.
    /// `{X}/a` — and `entity://{local}/{X}/a` — is this peer's; both routed to
    /// X when X was peer-id-shaped.
    #[test]
    fn a_relative_path_names_no_peer_whatever_its_first_segment() {
        let local = Keypair::from_seed([42u8; 32]).peer_id();
        let x = Keypair::from_seed([43u8; 32]).peer_id();
        let rel = format!("{x}/data/a");
        assert!(!is_remote_uri(&rel, local.as_str()));
        assert_eq!(extract_peer_id_from_uri(&rel), None);
        let inside = format!("entity://{local}/{x}/data/a");
        assert!(!is_remote_uri(&inside, local.as_str()));
        // Controls: the absolute and the authority forms do name X.
        assert!(is_remote_uri(&format!("/{rel}"), local.as_str()));
        assert_eq!(
            extract_peer_id_from_uri(&format!("/{rel}")),
            Some(x.to_string())
        );
        assert!(is_remote_uri(&format!("entity://{rel}"), local.as_str()));
    }
    use crate::transport_profile::TcpProfileData;
    use entity_crypto::Keypair;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn test_peer_id() -> String {
        entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_id()
            .to_string()
    }

    /// v7.64 §1.4: convert a Base58 PeerID (identity-form) to its
    /// `{peer_id_hex}` form — the lowercase hex of the peer's `system/peer`
    /// entity content_hash. All test peers are identity-form by default.
    fn b58_to_hex(b58: &str) -> String {
        entity_crypto::PeerId::from(b58)
            .identity_hex_local()
            .expect("test peers are identity-form; derive_public_key must succeed")
    }

    fn write_tcp_profile_at(
        content_store: &MemoryContentStore,
        location_index: &MemoryLocationIndex,
        path: &str,
        profile: &TcpProfileData,
    ) {
        let entity = profile.to_entity();
        let hash = content_store.put(entity).expect("put profile entity");
        location_index.set(path, hash);
    }

    // ---------- refusal_detail (R-7 extractor audit) ----------

    /// The refusal's `code` reaches the dialer's error text. Before the
    /// audit these sites formatted `resp.status` alone, so every
    /// handshake failure a responder coded precisely arrived as a bare
    /// number — a whole class of failure that could only be asserted by
    /// status, which is the defect go found in `regBind` one layer below
    /// their checks.
    #[test]
    fn refusal_detail_carries_the_responders_code() {
        let err = entity_handler::error_entity("incompatible_hash_format", "no common format");
        let detail = refusal_detail(400, &err);
        assert!(
            detail.contains("incompatible_hash_format"),
            "code dropped: {detail}"
        );
        assert!(detail.contains("400"), "status dropped: {detail}");
        assert!(
            detail.contains("no common format"),
            "message dropped: {detail}"
        );
    }

    /// A non-error result body is not forced into the error shape: the
    /// type is reported instead, so "refused with a body we did not
    /// expect" stays distinguishable from "refused with a coded error".
    #[test]
    fn refusal_detail_falls_back_to_the_result_type() {
        let odd = Entity::new("system/protocol/status", vec![0xa0]).unwrap();
        let detail = refusal_detail(503, &odd);
        assert_eq!(detail, "503 (system/protocol/status)");
    }

    // ---------- resolve_transport_address (Chunk C — §6.5 shape) ----------

    /// ⛔ K-41: **a profile that is held and unreadable is
    /// `PeerError::Storage`**, never skipped — skipped, the `primary` profile
    /// fell out of the order and the dial went to the next endpoint.
    #[test]
    fn an_unreadable_profile_is_a_storage_error_not_the_next_endpoint() {
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([97u8; 32])
            .peer_id()
            .to_string();
        let store = entity_store::testing::ColdBodiesStore::new();
        let index = MemoryLocationIndex::default();
        let hex = b58_to_hex(&remote);
        let mut primary_hash = None;
        for (id, url) in [
            ("primary", "tcp://127.0.0.1:4040"),
            ("backup", "tcp://127.0.0.1:5050"),
        ] {
            let entity = TcpProfileData::for_local_listener(&remote, url, 1_000).to_entity();
            let h = store.put(entity).unwrap();
            index.set(&format!("/{local}/system/peer/transport/{hex}/{id}"), h);
            if id == "primary" {
                primary_hash = Some(h);
            }
        }
        assert_eq!(
            resolve_transport_address(&remote, &store, &index, &local).unwrap(),
            "tcp://127.0.0.1:4040",
            "control: `primary` is dialed first"
        );
        store.make_unreadable(primary_hash.unwrap());
        match resolve_transport_address(&remote, &store, &index, &local) {
            Err(PeerError::Storage(_)) => {}
            other => panic!("an unreadable `primary` profile resolved {other:?}"),
        }
    }

    #[test]
    fn resolve_returns_endpoint_url_from_tcp_profile() {
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([99u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let profile = TcpProfileData::for_local_listener(&remote, "tcp://127.0.0.1:4040", 1_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            &profile,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(addr, "tcp://127.0.0.1:4040");
    }

    /// ⛔ **S-26 — A PUBLISHED PROFILE'S `channel` IS THE BINDING THE DIAL
    /// SPEAKS `[MUST]`** (§4.0a *"A dialer speaks only the binding an address
    /// names"*; §3.13 `system/transport.channel`; go's row
    /// `liveness.liveness_plain_dial_carries_expires_at`).
    ///
    /// ⛔ **WHAT THIS MEASURED WHEN IT WAS WRITTEN: `tcp://127.0.0.1:4040` for
    /// a profile naming `plain`.** `TcpProfile::from_entity` never read the
    /// field, so **every profile a counterpart published naming a non-floor
    /// binding was dialed over `ecs`** — and go measured it at both reference
    /// seats at once (*"the target dialed a profile naming plain and opened
    /// with `\"ECS\"`, not `\"ECP\"`"*), the only failing row at either.
    ///
    /// ⭐ **The address carries the name, which is why this row is at the
    /// RESOLVER and not at the connect.** `split_dial_address` was already
    /// right — go confirmed it — and the one string this function returns is
    /// what every dial path hands it. The defect was that the profile's name
    /// never reached it.
    ///
    /// ⚠ **Invisible to every same-side row we had.** A peer resolving its own
    /// published profiles never meets a non-floor `channel`: the only
    /// instrument is a counterpart that publishes one, which is a cross-impl
    /// row by construction.
    /// ⛔ **THE SECOND HALF OF S-26: THE BINDING SCHEME REACHES THE SESSION AND
    /// THE STRIPPED ADDRESS REACHES THE CONNECTOR `[MUST]`** (§4.0a;
    /// `split_dial_address`).
    ///
    /// ⛔ **THIS IS THE DEFECT THE ROW ABOVE COULD NOT SEE, AND IT WAS LIVE
    /// FOR THE LENGTH OF ONE MEASUREMENT.** Teaching `resolve_transport_
    /// address` to emit `plain://host:port` is half a fix: `get_or_connect`
    /// handed that whole string to the connector, whose
    /// `strip_prefix("tcp://").unwrap_or(addr)` left the scheme on, so the TCP
    /// connector tried to resolve `plain://127.0.0.1:34481` as a host and
    /// port. `connect_and_pool` split it; this path did not.
    ///
    /// ⭐ **Why the resolver row is blind to it: it asserts a RETURN VALUE.**
    /// One address string, two dial sites, and a row at the producer cannot
    /// see which consumers honour it. go's row said so in the only way
    /// available — the message changed from *"opened with ECS"* to *"never
    /// dialed"* — and that change is what located this.
    ///
    /// ⚠ **Asserts the PAIR of values the one string carries**: `plain` to the
    /// session layer, `tcp://host:port` to the connector. Either alone is
    /// satisfiable by a wrong implementation — stripping for both loses the
    /// binding (we dial `ecs` and lie about it in the proof), stripping for
    /// neither is the defect above.
    #[test]
    fn s26_the_scheme_reaches_the_session_and_the_stripped_address_reaches_the_connector() {
        let named = "plain://127.0.0.1:34481";

        let (binding, transport_addr) = crate::session_link::split_dial_address(named);
        assert_eq!(
            binding,
            entity_protocol::channel::CHANNEL_PLAIN,
            "the session layer gets the BINDING the address names — this is what K-1 \
             makes the proof sign, and `adopt_transport_connection` reads it off the same \
             string"
        );
        assert_eq!(
            transport_addr, "tcp://127.0.0.1:34481",
            "⛔ and the CONNECTOR gets the transport address beneath it. A connector \
             handed `plain://…` resolves nothing: `TcpConnector` strips `tcp://` and \
             takes the rest as host:port, so the scheme becomes part of the hostname and \
             the dial fails with no sign that the binding was the cause"
        );

        // The floor's address is unchanged by the split, which is what makes
        // applying it on every path safe rather than a special case.
        let (binding, transport_addr) =
            crate::session_link::split_dial_address("tcp://10.0.0.7:4040");
        assert_eq!(binding, entity_protocol::channel::CHANNEL_ECS);
        assert_eq!(
            transport_addr, "tcp://10.0.0.7:4040",
            "an address naming no binding is returned verbatim — so the split is the \
             identity on every address this peer dialed before S-26, and the fix adds no \
             behaviour to the floor path"
        );
    }

    #[test]
    fn s26_a_profile_naming_a_binding_is_dialed_over_that_binding() {
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([98u8; 32])
            .peer_id()
            .to_string();
        let path = format!(
            "/{}/system/peer/transport/{}/primary",
            local,
            b58_to_hex(&remote)
        );

        let resolve_with = |channel: Option<&str>, endpoint: &str| -> Result<String, PeerError> {
            let store = MemoryContentStore::default();
            let index = MemoryLocationIndex::default();
            let mut profile = TcpProfileData::for_local_listener(&remote, endpoint, 1_000);
            profile.channel = channel.map(str::to_string);
            write_tcp_profile_at(&store, &index, &path, &profile);
            resolve_transport_address(&remote, &store, &index, &local)
        };

        // ── The controls: absence and the floor written out are the same
        // address, and both are the floor. Without them a fix that prefixed
        // every address would pass. ──
        assert_eq!(
            resolve_with(None, "tcp://127.0.0.1:4040").unwrap(),
            "tcp://127.0.0.1:4040",
            "§4.0a: absent means `ecs`, so the address carries no binding scheme — an \
             address published without the field keeps its meaning"
        );
        assert_eq!(
            resolve_with(Some("ecs"), "tcp://127.0.0.1:4040").unwrap(),
            "tcp://127.0.0.1:4040",
            "and `channel: \"ecs\"` is the same address: ONE VALUE, ONE ENCODING"
        );

        // ── The rows: a named binding reaches the address. ──
        assert_eq!(
            resolve_with(Some("plain"), "tcp://127.0.0.1:4040").unwrap(),
            "plain://127.0.0.1:4040",
            "⛔ S-26: a profile naming `plain` is dialed over `plain`. Giving up \
             confidentiality is a choice made by writing the name (§4.0a), and honouring \
             it is not optional — `split_dial_address` turns this into the `plain` \
             handshake and nothing else"
        );
        assert_eq!(
            resolve_with(Some("tls13"), "tcp://127.0.0.1:4040").unwrap(),
            "tls13://127.0.0.1:4040",
            "and the same for `tls13` — the rule is about the NAME, not about which \
             binding is weaker"
        );

        // ── Fail-closed on a name we cannot honour, rather than falling back
        // to the floor. ──
        let err = resolve_with(Some("quic-someday"), "tcp://127.0.0.1:4040")
            .expect_err("an unregistered binding name is refused, never defaulted");
        assert!(
            format!("{err}").contains("quic-someday"),
            "the diagnostic names the binding it could not honour: {err}"
        );
        let err = resolve_with(Some("plain"), "ws://127.0.0.1:4041/ws").expect_err(
            "§4.0a's bindings compose with `tcp://` only (`split_dial_address`'s note), \
             so a non-tcp address naming one is not dialable as published",
        );
        assert!(
            format!("{err}").contains("A-R16-1"),
            "and the residue is FILED rather than dialed over the floor — which would be \
             the fail-open direction, speaking `ecs` where an operator wrote `plain`: \
             {err}"
        );
    }

    /// v7.67 Phase 2 outbound gap: an Ed448 remote's canonical PeerID is
    /// SHA-256-form, so `identity_hex_local()` returns None and the
    /// `{peer_id_hex}` can't be derived from the PID alone. The hex must
    /// be recovered from the cached `system/peer/session/{hex}` entity
    /// written at handshake (maps Base58 peer_id → identity hash). Before
    /// the fix, `resolve_transport_address` errored out here and the
    /// outbound EXECUTE never left — the real root cause of the rs-48
    /// cross-peer matrix failures (verify_request was never reached).
    #[test]
    fn resolve_sha256_form_ed448_peer_via_session_cache() {
        let local = test_peer_id();
        let ed448 = entity_crypto::Ed448Keypair::from_seed(&[55u8; 57]).unwrap();
        let remote_b58 = ed448.peer_id().to_string();
        let remote_hash = ed448.peer_identity_hash();
        let remote_hex = remote_hash.to_hex();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        // SHA-256-form: cannot derive {peer_id_hex} from the PID alone.
        assert!(
            entity_crypto::PeerId::from(remote_b58.as_str())
                .identity_hex_local()
                .is_none(),
            "Ed448 canonical PID is SHA-256-form"
        );

        // Session entity cached at handshake: Base58 peer_id → identity hash.
        let session = crate::session_entity::PeerSession::new_minted(
            remote_b58.clone(),
            remote_hash,
            Some(ed448.public_key_bytes().to_vec()),
            crate::session_entity::CapabilityRef {
                hash: remote_hash,
                chain: vec![remote_hash],
            },
            0,
            None,
        );
        let session_path = format!("/{}/{}", local, session.path_for());
        let sh = store.put(session.to_entity()).unwrap();
        index.set(&session_path, sh);

        // Transport profile stored under the canonical identity hex.
        let profile =
            TcpProfileData::for_local_listener(&remote_b58, "tcp://127.0.0.1:9999", 1_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!("/{}/system/peer/transport/{}/primary", local, remote_hex),
            &profile,
        );

        let addr = resolve_transport_address(&remote_b58, &store, &index, &local)
            .expect("resolve must succeed for SHA-256-form Ed448 peer via session cache");
        assert_eq!(addr, "tcp://127.0.0.1:9999");
    }

    /// The first-dispatch case: a continuation rexec/forward dials a
    /// SHA-256-form (Ed448) peer the dispatcher has NEVER handshaked, so
    /// there is no session entity — only the published transport profile.
    /// The profile self-describes (`peer_id` field + `{hex}` path segment),
    /// which is what makes the outbound dial resolvable. This is the exact
    /// shape that fails the cross-peer convergence `rexec_delivered` gate.
    #[test]
    fn resolve_sha256_form_ed448_peer_via_profile_only_no_session() {
        let local = test_peer_id();
        let ed448 = entity_crypto::Ed448Keypair::from_seed(&[66u8; 57]).unwrap();
        let remote_b58 = ed448.peer_id().to_string();
        let remote_hex = ed448.peer_identity_hash().to_hex();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        assert!(entity_crypto::PeerId::from(remote_b58.as_str())
            .identity_hex_local()
            .is_none());

        // ONLY a transport profile — no session entity at all.
        let profile =
            TcpProfileData::for_local_listener(&remote_b58, "tcp://127.0.0.1:8888", 1_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!("/{}/system/peer/transport/{}/primary", local, remote_hex),
            &profile,
        );

        let addr = resolve_transport_address(&remote_b58, &store, &index, &local)
            .expect("resolve must succeed via self-describing transport profile");
        assert_eq!(addr, "tcp://127.0.0.1:8888");
    }

    #[test]
    fn resolve_walks_multiple_profile_ids_until_usable() {
        // Multiple profile-ids under the same peer-id slot. v1 picks
        // the first usable tcp profile encountered. Confirms the walk
        // tolerates non-tcp / malformed siblings without aborting.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([77u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        // Sibling slot 1: malformed (missing endpoint field). Should be
        // skipped, NOT abort the walk.
        let bad_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("peer_id"),
            entity_ecf::text(&remote),
        )]));
        let bad_entity =
            Entity::new(crate::transport_profile::TYPE_PEER_TRANSPORT_TCP, bad_data).unwrap();
        let bad_hash = store.put(bad_entity).unwrap();
        index.set(
            &format!(
                "/{}/system/peer/transport/{}/broken",
                local,
                b58_to_hex(&remote)
            ),
            bad_hash,
        );

        // Sibling slot 2: a real, usable profile.
        let profile = TcpProfileData::for_local_listener(&remote, "tcp://10.0.0.5:9000", 5_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/secondary",
                local,
                b58_to_hex(&remote)
            ),
            &profile,
        );

        let addr = resolve_transport_address(&remote, &store, &index, &local)
            .expect("resolve picks the usable profile");
        assert_eq!(addr, "tcp://10.0.0.5:9000");
    }

    #[test]
    fn resolve_errors_when_no_profile_published() {
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([55u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let err = resolve_transport_address(&remote, &store, &index, &local)
            .expect_err("empty prefix → error");
        let msg = format!("{}", err);
        assert!(
            msg.contains("no transport profile"),
            "msg should explain empty prefix; got: {}",
            msg
        );
        assert!(msg.contains(&remote));
    }

    #[test]
    fn resolve_rejects_legacy_flat_shape() {
        // Chunk C is BREAKING: a legacy flat-shape entity bound at the
        // old path `system/peer/transport/{peer_id}` (NOT the new
        // per-peer subpath) must NOT be picked up by the new resolver.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([33u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let flat_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("address"),
            entity_ecf::text("127.0.0.1:4040"),
        )]));
        let flat_entity =
            Entity::new(crate::transport_profile::TYPE_PEER_TRANSPORT_TCP, flat_data).unwrap();
        let flat_hash = store.put(flat_entity).unwrap();
        // Legacy path was `/{local}/system/peer/transport/{remote}`
        // (no trailing /<profile-id>). New prefix `…/{remote}/` MUST
        // miss this entirely — no migration cruft.
        index.set(
            &format!("/{}/system/peer/transport/{}", local, b58_to_hex(&remote)),
            flat_hash,
        );

        let err = resolve_transport_address(&remote, &store, &index, &local)
            .expect_err("legacy flat path must not resolve");
        assert!(format!("{}", err).contains("no transport profile"));
    }

    // ---------- Chunk D: http profile resolution ----------

    #[test]
    fn resolve_returns_endpoint_url_from_http_profile() {
        // Chunk D: resolve also accepts system/peer/transport/http
        // profiles; returns the https:// URL with scheme prefix.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([110u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let profile = crate::transport_profile::HttpProfileData::for_local_listener(
            &remote,
            "https://my-peer.example/entity",
            1_000,
        );
        let entity = profile.to_entity();
        let hash = store.put(entity).expect("put http profile");
        index.set(
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            hash,
        );

        let addr = resolve_transport_address(&remote, &store, &index, &local)
            .expect("http profile resolves");
        assert_eq!(addr, "https://my-peer.example/entity");
    }

    #[test]
    fn resolve_picks_primary_across_tcp_and_http() {
        // Mixed profile types under the same peer: `primary` MUST win
        // regardless of transport type. Confirms D1 selection rule
        // composes correctly across the heterogeneous candidate set.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([111u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        // tcp at "alpha" (sorts before "primary" lex)
        let tcp = TcpProfileData::for_local_listener(&remote, "tcp://alpha:1111", 1_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/alpha",
                local,
                b58_to_hex(&remote)
            ),
            &tcp,
        );

        // http at "primary" — should be picked first per D1.
        let http = crate::transport_profile::HttpProfileData::for_local_listener(
            &remote,
            "https://example.com/entity",
            2_000,
        );
        let hash = store.put(http.to_entity()).unwrap();
        index.set(
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            hash,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(addr, "https://example.com/entity");
    }

    // ---------- D1 selection-rule tests (primary first, then lex) ----------

    #[test]
    fn resolve_picks_primary_profile_first() {
        // D1: when a `primary` profile is present alongside other
        // siblings, it MUST be tried first. Sibling profile-ids that
        // would sort before `primary` lexicographically MUST NOT win.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([100u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        // "alpha" sorts before "primary" lexicographically — proves
        // the rule isn't just "first lexicographically."
        let alpha = TcpProfileData::for_local_listener(&remote, "tcp://alpha:1111", 1_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/alpha",
                local,
                b58_to_hex(&remote)
            ),
            &alpha,
        );

        let primary = TcpProfileData::for_local_listener(&remote, "tcp://primary:4040", 2_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            &primary,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(addr, "tcp://primary:4040", "primary MUST win over alpha");
    }

    #[test]
    fn resolve_lex_orders_when_no_primary() {
        // D1: with no `primary` profile, fall back to lexicographic
        // by profile-id. "alpha" beats "beta" beats "gamma".
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([101u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        // Insert in non-lex order to confirm sorting is happening.
        let gamma = TcpProfileData::for_local_listener(&remote, "tcp://gamma:3333", 3_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/gamma",
                local,
                b58_to_hex(&remote)
            ),
            &gamma,
        );
        let alpha = TcpProfileData::for_local_listener(&remote, "tcp://alpha:1111", 1_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/alpha",
                local,
                b58_to_hex(&remote)
            ),
            &alpha,
        );
        let beta = TcpProfileData::for_local_listener(&remote, "tcp://beta:2222", 2_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/beta",
                local,
                b58_to_hex(&remote)
            ),
            &beta,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(addr, "tcp://alpha:1111", "alpha should beat beta+gamma");
    }

    #[test]
    fn resolve_falls_through_failed_primary_to_lex_order() {
        // D1: if `primary` is unusable (malformed), the walk falls
        // through to the next in lex order. Confirms ordering is a
        // CANDIDATE LIST, not single-pick.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([102u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        // Primary is malformed (missing endpoint field) — won't decode.
        let bad_primary_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("peer_id"),
            entity_ecf::text(&remote),
        )]));
        let bad_primary = Entity::new(
            crate::transport_profile::TYPE_PEER_TRANSPORT_TCP,
            bad_primary_data,
        )
        .unwrap();
        let bad_hash = store.put(bad_primary).unwrap();
        index.set(
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            bad_hash,
        );

        // Secondary is usable.
        let secondary = TcpProfileData::for_local_listener(&remote, "tcp://backup:9999", 5_000);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/zzz-backup",
                local,
                b58_to_hex(&remote)
            ),
            &secondary,
        );

        let addr = resolve_transport_address(&remote, &store, &index, &local)
            .expect("falls through primary to backup");
        assert_eq!(addr, "tcp://backup:9999");
    }

    // ---------- Q1 — explicit `priority` field (§8.9) ----------
    //
    // Selection rule: sort candidates by `(effective_priority asc,
    // profile_id lex)`. Effective priority:
    //   - explicit priority on profile entity wins,
    //   - profile-id "primary" with no explicit priority → 0,
    //   - any other profile-id with no explicit priority → 100.
    // Back-compat: existing single-`primary`-or-lex deployments behave
    // byte-for-byte identically (covered by earlier resolve_* tests).
    // What's new is gated below.

    /// Helper: build a TCP profile with an explicit priority value.
    fn tcp_profile_with_priority(remote: &str, url: &str, priority: Option<u32>) -> TcpProfileData {
        let mut p = TcpProfileData::for_local_listener(remote, url, 1_000);
        p.priority = priority;
        p
    }

    #[test]
    fn q1_explicit_priority_overrides_lex_order() {
        // Two profiles `alpha` and `beta`. With no priority, lex says
        // alpha wins. Set beta.priority = 50 (lower = preferred) and
        // beta MUST win — explicit priority is authoritative over the
        // profile-id lex fallback.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([200u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let alpha = tcp_profile_with_priority(&remote, "tcp://alpha:1111", None);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/alpha",
                local,
                b58_to_hex(&remote)
            ),
            &alpha,
        );
        let beta = tcp_profile_with_priority(&remote, "tcp://beta:2222", Some(50));
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/beta",
                local,
                b58_to_hex(&remote)
            ),
            &beta,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(
            addr, "tcp://beta:2222",
            "Q1: explicit priority=50 MUST beat default-100 lex winner"
        );
    }

    #[test]
    fn q1_priority_ties_break_by_profile_id_lex() {
        // Two profiles both at priority=10. Lex tie-break: `aaa` <
        // `zzz`, so `aaa` wins.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([201u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let aaa = tcp_profile_with_priority(&remote, "tcp://aaa:1111", Some(10));
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/aaa",
                local,
                b58_to_hex(&remote)
            ),
            &aaa,
        );
        let zzz = tcp_profile_with_priority(&remote, "tcp://zzz:2222", Some(10));
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/zzz",
                local,
                b58_to_hex(&remote)
            ),
            &zzz,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(
            addr, "tcp://aaa:1111",
            "Q1: equal priorities MUST tie-break by profile-id lex"
        );
    }

    #[test]
    fn q1_primary_unset_priority_defaults_to_zero() {
        // The pre-Q1 "primary-first" convention is preserved by
        // defaulting unset-`primary` to priority=0. A non-primary
        // profile with no priority gets default=100 → primary wins.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([202u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let primary = tcp_profile_with_priority(&remote, "tcp://primary:4040", None);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            &primary,
        );
        let zeta = tcp_profile_with_priority(&remote, "tcp://zeta:9999", None);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/zeta",
                local,
                b58_to_hex(&remote)
            ),
            &zeta,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(
            addr, "tcp://primary:4040",
            "Q1: unset `primary` defaults to priority 0, beats unset non-primary (100)"
        );
    }

    #[test]
    fn q1_explicit_priority_on_non_primary_beats_primary() {
        // A non-`primary` profile-id with an EXPLICIT lower priority
        // (e.g., 0 or any value < 0... well, 0 is the floor) beats
        // an unset `primary` (which defaults to 0 — so we need to
        // outrank it via a tie-break or explicitly outrank). Test the
        // case where unset-primary (0) ties with explicit 0 — then
        // lex tie-break decides. profile-id "aaaa" < "primary" lex,
        // so aaaa wins.
        let local = test_peer_id();
        let remote = entity_crypto::Keypair::from_seed([203u8; 32])
            .peer_id()
            .to_string();
        let store = MemoryContentStore::default();
        let index = MemoryLocationIndex::default();

        let primary = tcp_profile_with_priority(&remote, "tcp://primary:4040", None);
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/primary",
                local,
                b58_to_hex(&remote)
            ),
            &primary,
        );
        let aaaa = tcp_profile_with_priority(&remote, "tcp://aaaa:1111", Some(0));
        write_tcp_profile_at(
            &store,
            &index,
            &format!(
                "/{}/system/peer/transport/{}/aaaa",
                local,
                b58_to_hex(&remote)
            ),
            &aaaa,
        );

        let addr =
            resolve_transport_address(&remote, &store, &index, &local).expect("resolve succeeds");
        assert_eq!(
            addr, "tcp://aaaa:1111",
            "Q1: explicit priority=0 + lex-before-primary wins the tie-break"
        );
    }

    /// Read the `capability` hash off the built EXECUTE envelope root.
    fn execute_capability_hash(env: &Envelope) -> Hash {
        let v: ciborium::Value = ciborium::from_reader(env.root.data.as_slice()).unwrap();
        for (k, val) in v.as_map().unwrap() {
            if k.as_text() == Some("capability") {
                return Hash::from_bytes(val.as_bytes().unwrap()).unwrap();
            }
        }
        panic!("EXECUTE has no capability field");
    }

    /// PROPOSAL-CONTINUATION-BOUNDS-PROPAGATION Delta 1 (§3.11): bounds MUST
    /// ride the cross-peer EXECUTE. The remote branch previously dropped them —
    /// `chain_depth`/`chain_id`/`ttl` were lost at every peer hop, so a
    /// cross-peer continuation chain had nothing accumulating. This pins the
    /// encode→decode round-trip through the SAME `extract_bounds` a receiving
    /// peer runs, so the inherited depth survives the wire (the inheritance §4
    /// depends on). `system/bounds` is encoded as a bare CBOR map (typed-struct
    /// field), and an all-absent bounds stays off the wire entirely.
    #[test]
    fn test_bounds_ride_cross_peer_execute() {
        let kp = IdentityKeypair::Ed25519(Keypair::generate());
        let cap = Entity::new("system/capability", vec![0xC0]).unwrap();
        let params = Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let empty: HashMap<Hash, Entity> = HashMap::new();

        let bounds = entity_handler::Bounds {
            ttl: Some(9),
            budget: Some(3),
            cascade_depth: Some(2),
            chain_depth: Some(17),
            chain_id: Some("network-maintain-42".to_string()),
            parent_chain_id: None,
            visited: vec![],
        };
        let env = build_authenticated_execute(
            &kp,
            &cap,
            &empty,
            &empty,
            "req-b",
            "entity://peerB/system/continuation",
            "peerB",
            "advance",
            &params,
            None,
            None,
            Some(&bounds),
            entity_hash::default_hash_format(),
        )
        .unwrap();

        let decoded = crate::connection::extract_bounds(&env.root)
            .expect("bounds MUST be present on the wire EXECUTE");
        assert_eq!(
            decoded.chain_depth,
            Some(17),
            "chain_depth survives the wire (§4 inheritance)"
        );
        assert_eq!(decoded.chain_id.as_deref(), Some("network-maintain-42"));
        assert_eq!(decoded.ttl, Some(9));
        assert_eq!(decoded.budget, Some(3));
        assert_eq!(decoded.cascade_depth, Some(2));

        // No bounds → no `bounds` field on the wire (SHOULD-absent).
        let env_none = build_authenticated_execute(
            &kp,
            &cap,
            &empty,
            &empty,
            "req-n",
            "entity://peerB/system/tree",
            "peerB",
            "get",
            &params,
            None,
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        assert!(
            crate::connection::extract_bounds(&env_none.root).is_none(),
            "an EXECUTE with no bounds carries no `bounds` field"
        );
    }

    /// G2 (EXTENSION-CONTINUATION §3.6 step 5 / §4.2 case 3 / §4.3): when a
    /// scoped dispatch_capability is passed, the dispatched EXECUTE's
    /// `capability` MUST be that cap (never a silent fallback to the
    /// connection grant — V7 §6.8) and its full authority chain MUST travel
    /// in the envelope `included`. With the connection grant + empty bundle
    /// the wire shape is byte-for-byte the pre-G2 behavior.
    #[test]
    fn test_scoped_dispatch_cap_and_chain_transport() {
        let kp = IdentityKeypair::Ed25519(Keypair::generate());
        let conn_cap = Entity::new("system/capability", vec![0xC0]).unwrap();
        let dispatch_cap = Entity::new("system/capability", vec![0xD1]).unwrap();
        let parent_cap = Entity::new("system/capability", vec![0xD2]).unwrap();
        let granter_id = Entity::new(entity_crypto::TYPE_PEER, vec![0xAA]).unwrap();
        let cap_sig = Entity::new(entity_entity::TYPE_SIGNATURE, vec![0xBB]).unwrap();
        let params = Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let auth: HashMap<Hash, Entity> = HashMap::new();

        // The bundle collect_chain_bundle would produce for the scoped cap.
        let chain: [&Entity; 4] = [&dispatch_cap, &parent_cap, &granter_id, &cap_sig];
        let mut bundle: HashMap<Hash, Entity> = HashMap::new();
        for e in chain {
            bundle.insert(e.content_hash, e.clone());
        }

        // (1) scoped cap + chain bundle.
        let env = build_authenticated_execute(
            &kp,
            &dispatch_cap,
            &auth,
            &bundle,
            "req-1",
            "entity://peerB/system/inbox",
            "peerB",
            "receive",
            &params,
            None,
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        assert_eq!(
            execute_capability_hash(&env),
            dispatch_cap.content_hash,
            "EXECUTE capability MUST be the scoped dispatch_capability, \
             not the connection grant (§3.6 step 5, V7 §6.8)"
        );
        for e in chain {
            assert!(
                env.find_included(&e.content_hash).is_some(),
                "full authority chain MUST travel in envelope included (§4.3)"
            );
        }

        // (2) connection grant + empty bundle → unchanged.
        let empty: HashMap<Hash, Entity> = HashMap::new();
        let env2 = build_authenticated_execute(
            &kp,
            &conn_cap,
            &auth,
            &empty,
            "req-2",
            "entity://peerB/system/tree",
            "peerB",
            "get",
            &params,
            None,
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        assert_eq!(execute_capability_hash(&env2), conn_cap.content_hash);
        assert!(env2.find_included(&parent_cap.content_hash).is_none());
        assert!(env2.find_included(&dispatch_cap.content_hash).is_none());
    }

    /// V7 §3.3 v7.51 — request-side envelope-`included` preservation.
    /// `build_authenticated_execute`'s `extra_included` parameter is the
    /// wire-shape carrier for forwarding a parent envelope's `included` map
    /// across a remote dispatch surface (the dispatch-side fix at
    /// `connection.rs` sub-dispatch-remote branch merges parent included
    /// entries into the bundle passed here). This test locks in the contract
    /// that arbitrary entries in `extra_included` arrive in `envelope.included`
    /// so the receiver-side handler / continuation can resolve them.
    #[test]
    fn test_build_authenticated_execute_forwards_parent_included() {
        let kp = IdentityKeypair::Ed25519(Keypair::generate());
        let conn_cap = Entity::new("system/capability", vec![0xC0]).unwrap();
        let params = Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let auth: HashMap<Hash, Entity> = HashMap::new();

        // Simulate a parent envelope's `included`: one bundled application
        // entity (e.g. an `include_payload`-delivered changed entity) plus a
        // signature. Neither is a capability-chain entry — what we're locking
        // in is that arbitrary parent-included content survives the wire.
        let bundled_entity =
            Entity::new("app/mirror/payload", b"v7.51 round-trip carrier".to_vec()).unwrap();
        let bundled_sig = Entity::new(entity_entity::TYPE_SIGNATURE, vec![0x51, 0x51]).unwrap();
        let mut parent_included: HashMap<Hash, Entity> = HashMap::new();
        parent_included.insert(bundled_entity.content_hash, bundled_entity.clone());
        parent_included.insert(bundled_sig.content_hash, bundled_sig.clone());

        let env = build_authenticated_execute(
            &kp,
            &conn_cap,
            &auth,
            &parent_included,
            "req-included-fwd",
            "entity://peerB/system/tree",
            "peerB",
            "put",
            &params,
            None,
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();

        assert!(
            env.find_included(&bundled_entity.content_hash).is_some(),
            "parent envelope's bundled application entity MUST survive forwarding (V7 §3.3 v7.51)"
        );
        assert!(
            env.find_included(&bundled_sig.content_hash).is_some(),
            "parent envelope's bundled signature MUST survive forwarding (V7 §3.3 v7.51)"
        );
    }

    fn other_peer_id() -> String {
        entity_crypto::Keypair::from_seed([99u8; 32])
            .peer_id()
            .to_string()
    }

    #[test]
    fn test_is_remote_uri_absolute_local() {
        let local = test_peer_id();
        let path = format!("/{}/system/tree", local);
        assert!(!is_remote_uri(&path, &local));
    }

    #[test]
    fn test_is_remote_uri_absolute_remote() {
        let local = test_peer_id();
        let remote = other_peer_id();
        let path = format!("/{}/system/tree", remote);
        assert!(is_remote_uri(&path, &local));
    }

    #[test]
    fn test_is_remote_uri_entity_scheme() {
        let local = test_peer_id();
        let remote = other_peer_id();
        let uri = format!("entity://{}/system/tree", remote);
        assert!(is_remote_uri(&uri, &local));
    }

    #[test]
    fn test_is_remote_uri_bare_path() {
        let local = test_peer_id();
        // Bare path (no peer prefix) is local
        assert!(!is_remote_uri("system/tree", &local));
    }

    #[test]
    fn test_extract_peer_id_absolute() {
        let remote = other_peer_id();
        let path = format!("/{}/system/tree", remote);
        assert_eq!(extract_peer_id_from_uri(&path), Some(remote));
    }

    #[test]
    fn test_extract_peer_id_entity_scheme() {
        let remote = other_peer_id();
        let uri = format!("entity://{}/system/tree", remote);
        assert_eq!(extract_peer_id_from_uri(&uri), Some(remote));
    }

    #[test]
    fn test_extract_peer_id_bare_path() {
        assert_eq!(extract_peer_id_from_uri("system/tree"), None);
    }

    // ---------------------------------------------------------------------
    // F-WB28 / Class G pin tests (Stage 4 round 2)
    //
    // These exercise the multiplexed-transport contract laid out in the
    // PROPOSAL-STAGE-4-TRANSPORT-AND-OBSERVABILITY proposal §1.1:
    //
    //   - multiple in-flight EXECUTEs per pooled connection MUST proceed
    //     concurrently (point a)
    //   - response routing MUST tolerate out-of-order replies, demuxing
    //     by `request_id` (point b)
    //
    // Pre-fix shape (single-pending-per-pooled-connection + per-conn lock
    // held across send+recv) would either deadlock or serialize. Post-fix
    // (Option A: reader task + per-request oneshot demux) handles both
    // structurally.
    // ---------------------------------------------------------------------

    /// Build a `RemoteConnection` directly from a pair of duplex IO halves,
    /// bypassing the handshake. Pin-test-only — production code path is
    /// `perform_connect`.
    /// ⛔ **The fixture responder's key, shared by the connection and the fake
    /// server** (`0.8.3.29` §1.1). Before the switch these fixtures wrote
    /// unsigned, unnamed responses and the reader heard them, because
    /// `require_signed` was `false` here. There is no such arm now, so a fixture
    /// that does not sign is not a fixture of a conformant peer — it is a
    /// fixture of a peer whose every response this caller correctly discards.
    ///
    /// ⚠ **These two rows are about MULTIPLEXING, and that is why they are
    /// repaired rather than relaxed.** They assert the demux routes N
    /// out-of-order responses to N waiting callers. Reaching the demux at all
    /// now requires passing the caller's test first, so the fixture's server
    /// gained a signature and a `request` — the properties a real responder has
    /// — and the rows still measure what they were written to measure.
    fn fixture_responder() -> IdentityKeypair {
        IdentityKeypair::Ed25519(Keypair::from_seed([0x5a; 32]))
    }

    fn make_test_remote_connection(
        client_read: Box<dyn AsyncRead + Unpin + Send>,
        client_write: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> RemoteConnection {
        // Use valid ECF (CBOR null) — single-byte invalid CBOR like vec![0xC0]
        // confuses the cbor_item_end recursion through the wire codec.
        let cap = Entity::new(
            "system/capability",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let reader_ended = Arc::new(AtomicBool::new(false));
        let writer: Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Unpin + Send>>> =
            Arc::new(tokio::sync::Mutex::new(client_write));
        let reader_task = spawn_reader_loop(
            client_read,
            pending.clone(),
            reader_ended.clone(),
            "memory:test".to_string(),
            writer.clone(),
            None,
            // An in-memory fixture with no handshake behind it: there is no
            // authenticated session, and `renew` is not answerable on one.
            None,
            // §3a: the identity the fixture's server signs with
            // (`fixture_responder`). A handshake did not establish it — the
            // fixture bypasses `perform_connect` — but the caller's test is
            // the same test, so the caller needs the same input.
            fixture_responder().peer_entity().unwrap(),
            Arc::new(AtomicU64::new(0)),
        );
        RemoteConnection {
            writer,
            pending,
            capability: cap,
            renewed: Mutex::new(None),
            auth_included: HashMap::new(),
            remote_peer_id: "memory:test".to_string(),
            remote_identity_hash: Hash::zero(),
            discarded_responses: Arc::new(AtomicU64::new(0)),
            channel: entity_protocol::channel::CHANNEL_ECS.to_string(),
            active_hash_format: entity_hash::default_hash_format(),
            // The fixture has no §4.0 session beneath it, so no `CLOSE` can
            // arrive: §4.0 step 3's answer for it is *truncated, outcome
            // unknown*, which is what `false` resolves to.
            close_received: Arc::new(AtomicBool::new(false)),
            reader_task,
            reader_ended,
            last_activity_ms: AtomicU64::new(0),
            // No handshake ran on this pipe, so nothing was minted.
            reciprocal_grant_sent: false,
        }
    }

    /// Run a fake server on the server end of the duplex pipe. Reads N
    /// inbound EXECUTE frames, then writes N EXECUTE_RESPONSE frames in
    /// **reverse order** of arrival — exercising the demux-by-request_id
    /// path (FIFO routing would lose this assertion).
    async fn fake_server_reverse_order(
        mut reader: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        mut writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        n: usize,
    ) {
        // ⛔ **The ENVELOPE's NAME is kept beside the `request_id`** (§3.3 as
        // folded; DRAFT 6). A response names `envelope_name` — SHA-256 over the
        // root's `content_hash` and the `included` keys — and the `request_id`
        // only routes it.
        //
        // ⚠ **Writing `env.root.content_hash` here is a WRONG fixture that
        // reads like a broken caller**, and it was the first thing written:
        // every response came back `WrongRequest`, the reader discarded all
        // eight and the rows failed as *"reader task terminated"*. The two
        // values differ for every envelope carrying anything in `included`,
        // which an authored EXECUTE always does.
        let mut requests: Vec<(String, Hash)> = Vec::with_capacity(n);
        for _ in 0..n {
            let frame = read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE)
                .await
                .unwrap();
            let env = decode_envelope(&frame).unwrap();
            // Extract request_id from the EXECUTE root entity's data.
            let v: ciborium::Value = ciborium::from_reader(env.root.data.as_slice()).unwrap();
            let map = v.as_map().unwrap();
            let request_id = map
                .iter()
                .find(|(k, _)| k.as_text() == Some("request_id"))
                .and_then(|(_, val)| val.as_text())
                .unwrap()
                .to_string();
            requests.push((request_id, entity_wire::envelope_name(&env)));
        }
        // Respond in reverse order — the demux must still route each
        // response to the correct caller.
        let kp = fixture_responder();
        let identity = kp.peer_entity().unwrap();
        for (request_id, request) in requests.into_iter().rev() {
            let result = Entity::new(
                "primitive/any",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("echo"),
                    entity_ecf::text(&request_id),
                )])),
            )
            .unwrap();
            let plain = entity_protocol::build_execute_response(&request_id, 200, result).unwrap();
            let env = entity_protocol::sign_response(
                &kp,
                identity.content_hash,
                plain,
                Some(request),
                entity_hash::default_hash_format(),
            )
            .unwrap();
            let frame = encode_envelope(&env);
            write_frame(&mut writer, &frame).await.unwrap();
        }
    }

    /// F-WB28 Class G pin test (point a + point b).
    ///
    /// Eight concurrent `send_execute` calls on the same `RemoteConnection`
    /// complete within a budget that's much smaller than the serialized
    /// cost would be. The fake server responds in **reverse order** of
    /// arrival, so a FIFO-routing transport would deliver every response
    /// to the wrong caller (or the first send_execute would hang).
    #[tokio::test]
    async fn test_concurrent_executes_are_multiplexed() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let conn = Arc::new(make_test_remote_connection(
            Box::new(client_read),
            Box::new(client_write),
        ));

        const N: usize = 8;
        let server = tokio::spawn(fake_server_reverse_order(server_read, server_write, N));

        let kp = Arc::new(IdentityKeypair::Ed25519(Keypair::generate()));
        let params = Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let no_chain: HashMap<Hash, Entity> = HashMap::new();

        // Spawn N concurrent send_execute calls.
        let mut handles = Vec::with_capacity(N);
        for _i in 0..N {
            let conn = conn.clone();
            let kp = kp.clone();
            let params = params.clone();
            let no_chain = no_chain.clone();
            handles.push(tokio::spawn(async move {
                send_execute(
                    conn.as_ref() as &dyn RemoteEndpoint,
                    &kp,
                    "entity://peerB/test/handler",
                    "noop",
                    &params,
                    None,
                    None,
                    None,
                    &no_chain,
                    None,
                )
                .await
            }));
        }

        // Total wall-clock budget — well under the per-request 30s
        // default and well under N × any serialized cost.
        let budget = Duration::from_secs(5);
        let started = std::time::Instant::now();
        for h in handles {
            let res = tokio::time::timeout(budget, h).await.expect(
                "F-WB28: \
                concurrent send_execute exceeded budget — multiplexing \
                is not in place (would be the deadlock symptom)",
            );
            let send_res = res.expect("task panicked").expect("send_execute failed");
            assert_eq!(send_res.status, 200, "F-WB28: response status mismatch");
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < budget,
            "F-WB28: total elapsed {:?} exceeded budget {:?}",
            elapsed,
            budget
        );

        server.await.unwrap();
    }

    /// Lighter sibling — N=2 in the exact bidirectional-symmetric shape
    /// workbench-go's WB-28 reproducer exercises (the canonical F-WB28
    /// deadlock window). Two concurrent dispatches on the same connection
    /// must both complete. Pre-fix this would deadlock; post-fix it
    /// completes well within budget.
    #[tokio::test]
    async fn test_reentrant_dispatch_does_not_deadlock() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (client_read, client_write) = tokio::io::split(client_stream);
        let (server_read, server_write) = tokio::io::split(server_stream);

        let conn = Arc::new(make_test_remote_connection(
            Box::new(client_read),
            Box::new(client_write),
        ));
        let server = tokio::spawn(fake_server_reverse_order(server_read, server_write, 2));

        let kp = Arc::new(IdentityKeypair::Ed25519(Keypair::generate()));
        let params = Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let no_chain: HashMap<Hash, Entity> = HashMap::new();

        let h1 = {
            let conn = conn.clone();
            let kp = kp.clone();
            let params = params.clone();
            let no_chain = no_chain.clone();
            tokio::spawn(async move {
                send_execute(
                    conn.as_ref() as &dyn RemoteEndpoint,
                    &kp,
                    "entity://peerB/h1",
                    "op",
                    &params,
                    None,
                    None,
                    None,
                    &no_chain,
                    None,
                )
                .await
            })
        };
        let h2 = {
            let conn = conn.clone();
            let kp = kp.clone();
            let params = params.clone();
            let no_chain = no_chain.clone();
            tokio::spawn(async move {
                send_execute(
                    conn.as_ref() as &dyn RemoteEndpoint,
                    &kp,
                    "entity://peerB/h2",
                    "op",
                    &params,
                    None,
                    None,
                    None,
                    &no_chain,
                    None,
                )
                .await
            })
        };

        let budget = Duration::from_secs(3);
        let r1 = tokio::time::timeout(budget, h1)
            .await
            .expect("F-WB28: send 1 exceeded budget — deadlock");
        let r2 = tokio::time::timeout(budget, h2)
            .await
            .expect("F-WB28: send 2 exceeded budget — deadlock");
        assert_eq!(r1.unwrap().unwrap().status, 200);
        assert_eq!(r2.unwrap().unwrap().status, 200);

        server.await.unwrap();
    }

    // -----------------------------------------------------------------
    // A vanished peer — the reader ends, and dispatch must find out NOW
    //
    // The counterpart closes its tab. Bytes cross a `MessagePort` (or a
    // half-closed socket), so the WRITE half keeps accepting everything we
    // hand it; the only signal is that the READ half is finished. Both
    // fixtures below therefore pair a duplex read half with `io::sink()` as
    // the write half — a duplex's own write half errors once the far end
    // drops, which would fail the dispatch for a reason the real transport
    // never supplies and hide the thing being measured.
    // -----------------------------------------------------------------

    /// Wait for the reader task to observe EOF. Polled, not slept: the reader
    /// is a spawned task, so "the far side dropped" and "the reader processed
    /// that" are different instants and a fixed sleep is a race either way.
    async fn await_reader_end(conn: &RemoteConnection) {
        for _ in 0..200 {
            if conn.reader_ended.load(Ordering::Acquire) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the reader task did not end within 2s of the far side vanishing");
    }

    /// A dispatch issued AFTER the reader ended must fail at once.
    ///
    /// The reader clearing `pending` already fails whatever was in flight at
    /// the moment the connection died; every request issued after it used to
    /// register a demux entry nobody would ever route to, write into a void,
    /// and block the full [`DEFAULT_REQUEST_TIMEOUT`]. That is the ~30s a
    /// vanished peer took to be noticed, and only when something happened to
    /// dispatch — and it is why the app-visible symptom was a counterpart that
    /// kept rendering "Connected".
    ///
    /// The 2s budget is not a tuned threshold: it is far below the 30s
    /// deadline and far above any honest cost of this path, so the assertion
    /// is "now" vs "the deadline", not a stopwatch.
    #[tokio::test]
    async fn a_dispatch_after_the_reader_ends_fails_now_not_at_the_request_deadline() {
        let (client_stream, server_stream) = tokio::io::duplex(1024);
        let conn =
            make_test_remote_connection(Box::new(client_stream), Box::new(tokio::io::sink()));

        drop(server_stream); // the other person closed the tab
        await_reader_end(&conn).await;

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            conn.dispatch_raw("req-after-the-end".to_string(), vec![0xa0]),
        )
        .await
        .expect(
            "a dispatch over a finished connection blocked past 2s — it is waiting out \
             DEFAULT_REQUEST_TIMEOUT, which is the vanished-peer defect",
        )
        .err()
        .expect("a finished connection answered a request");

        assert!(
            err.to_string().contains(READER_ENDED_ERROR),
            "the failure must NAME the ended reader — a caller that cannot tell this from a \
             deadline cannot report it either. got: {err}"
        );
    }

    /// The ACCEPTOR's twin: a reentry dispatch after the accept loop ends must
    /// fail at once too.
    ///
    /// **The held receiver is the entire fixture**, in the same way `io::sink()`
    /// is above. Drop it and `send` fails on its own, which is exactly what a
    /// socket transport does and exactly why no native rig had ever exhibited
    /// this: over a `MessagePort` the writer task never errors, so it never
    /// breaks and never drops the receiver, and every send "succeeds" into a
    /// channel nobody reads. Holding it open reproduces that, and it is what
    /// makes the neuter of `connection_over` red instead of green.
    #[tokio::test]
    async fn a_reentry_dispatch_after_the_accept_loop_ends_fails_now_not_at_the_request_deadline() {
        let (writer_tx, _writer_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let endpoint = InboundReentryEndpoint::new(
            "memory:test".to_string(),
            Hash::zero(),
            Entity::new("test/cap", b"\xa0".to_vec()).unwrap(),
            writer_tx,
            new_pending(),
            entity_hash::default_hash_format(),
        );

        // The accept loop exits — its teardown guard says so.
        endpoint.connection_over();

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            endpoint.dispatch_raw("reentry-after-the-end".to_string(), vec![0xa0]),
        )
        .await
        .expect(
            "a reentry dispatch over a finished accepted connection blocked past 2s — it is \
             waiting out DEFAULT_REQUEST_TIMEOUT, which is the acceptor half of the \
             vanished-peer defect",
        )
        .err()
        .expect("a finished accepted connection answered a request");

        assert!(
            err.to_string().contains(READER_ENDED_ERROR),
            "both roles must report the SAME transport error, or the two halves of one \
             §6.5 link drift apart. got: {err}"
        );
    }

    /// …and the pooled binding is left ALONE, so the §A1 seam can still act.
    ///
    /// The tempting fix is to have the reader evict its own binding. It is
    /// worse than doing nothing: `demote_peer_on_transport_error` fires only
    /// while the failed endpoint is *still* bound (the no-clobber guard), so
    /// an eviction from inside the reader disarms the demotion the failure is
    /// about to trigger — and `escalate_unbound_suspect` escalates only from
    /// `suspect`, so the keepalive loop finds nothing owed and exits. The
    /// status entity would then read `connected` forever, which is the
    /// production symptom with no remaining mechanism to clear it.
    ///
    /// So this pins the whole chain in one place: reader ends → the binding
    /// survives → the dispatch fails fast → the seam evicts and writes
    /// `suspect`.
    #[tokio::test]
    async fn the_reader_ending_leaves_the_binding_for_the_a1_seam_to_evict() {
        use crate::peer_status::{PeerStatusData, PEER_STATUS_CONNECTED, PEER_STATUS_SUSPECT};

        let (client_stream, server_stream) = tokio::io::duplex(1024);
        let conn = Arc::new(make_test_remote_connection(
            Box::new(client_stream),
            Box::new(tokio::io::sink()),
        ));
        let endpoint: Arc<dyn RemoteEndpoint> = conn.clone();

        let peer = crate::PeerBuilder::new()
            .keypair(Keypair::from_seed([0x71; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let remote_pid = endpoint.remote_peer_id().to_string();
        let remote_hash = endpoint.remote_identity_hash();
        shared.remote.insert_endpoint(&remote_pid, endpoint.clone());
        crate::liveness::write_peer_status(
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            shared.peer_id.as_str(),
            &remote_hash,
            &PeerStatusData::bare(&remote_pid, PEER_STATUS_CONNECTED),
        )
        .await;

        drop(server_stream);
        await_reader_end(&conn).await;

        let bound = shared.remote.get(&remote_pid).expect(
            "the reader's death evicted the pooled binding — the §A1 demotion below can no \
             longer fire, and nothing else will ever move this peer off `connected`",
        );
        assert!(Arc::ptr_eq(&bound, &endpoint));

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            endpoint.dispatch_raw("req-after-the-end".to_string(), vec![0xa0]),
        )
        .await
        .expect("the dispatch blocked past 2s")
        .err()
        .expect("a finished connection answered a request");

        // What the §10-step-1 send site does with that error.
        crate::liveness::demote_peer_on_transport_error(
            &shared,
            &remote_pid,
            &endpoint,
            &err.to_string(),
        )
        .await;

        let status = crate::liveness::read_peer_status(
            shared.content_store.as_ref(),
            shared.location_index.as_ref(),
            shared.peer_id.as_str(),
            &remote_hash,
        )
        .await
        .unwrap()
        .expect("status entity vanished");
        assert_eq!(
            status.status, PEER_STATUS_SUSPECT,
            "a peer whose connection is over is still being rendered as connected"
        );
        assert!(
            shared.remote.get(&remote_pid).is_none(),
            "the seam must evict the dead binding so the next dispatch re-establishes"
        );
    }

    // =======================================================================
    // §4.2a — what an author owes a request it sends over a binding that is
    // not secure
    // =======================================================================

    /// An endpoint that records the frame it was handed and answers nothing
    /// useful. The `channel` is the whole point.
    struct CapturingEndpoint {
        channel: &'static str,
        cap: Entity,
        included: HashMap<Hash, Entity>,
        last: std::sync::Mutex<Option<Vec<u8>>>,
    }

    impl CapturingEndpoint {
        fn new(channel: &'static str) -> Self {
            Self {
                channel,
                cap: fixture_capability(),
                included: HashMap::new(),
                last: std::sync::Mutex::new(None),
            }
        }
    }

    impl RemoteEndpoint for CapturingEndpoint {
        fn active_hash_format(&self) -> u8 {
            entity_hash::default_hash_format()
        }
        fn channel(&self) -> &str {
            self.channel
        }
        fn remote_peer_id(&self) -> &str {
            "2KFixtureAudiencePeerIdXXXXXXXXXXXXXXXXXXXXXXX"
        }
        fn remote_identity_hash(&self) -> Hash {
            Hash::zero()
        }
        fn capability(&self) -> &Entity {
            &self.cap
        }
        fn auth_included(&self) -> &HashMap<Hash, Entity> {
            &self.included
        }
        fn next_request_id(&self) -> String {
            "fixture-req".to_string()
        }
        fn transport_type(&self) -> &'static str {
            "memory"
        }
        fn dispatch_raw<'a>(&'a self, _request_id: String, frame: Vec<u8>) -> DispatchFuture<'a> {
            *self.last.lock().unwrap() = Some(frame);
            Box::pin(async move {
                Err(PeerError::ConnectionError(
                    "fixture: the frame is the measurement; no answer is needed".into(),
                ))
            })
        }
    }

    fn fixture_capability() -> Entity {
        // A grant covering the one dispatch below. Not verified by anything on
        // this path — `send_execute` authors, it does not authorize.
        entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: entity_capability::Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .expect("fixture cap entity")
    }

    /// The `expires_at` member of an authored EXECUTE, or `None`.
    fn authored_expires_at(frame: &[u8]) -> Option<u64> {
        let env = entity_wire::decode_envelope(frame).expect("the authored frame decodes");
        let v: ciborium::Value =
            ciborium::from_reader(env.root.data.as_slice()).expect("execute data decodes");
        v.as_map()?.iter().find_map(|(k, val)| {
            if k.as_text() == Some("expires_at") {
                val.as_integer().and_then(|i| u64::try_from(i).ok())
            } else {
                None
            }
        })
    }

    /// ⛔ **EVERY REQUEST THIS PEER AUTHORS OVER A BINDING THAT IS NOT SECURE
    /// CARRIES `expires_at`, AND ONE OVER A SECURE BINDING CARRIES NONE
    /// `[MUST]`** (§4.2a; §4.0a *"What a binding that is not secure costs"*;
    /// go's row `liveness.liveness_plain_dial_carries_expires_at`, second
    /// half).
    ///
    /// > *"Over `plain` … a request can be presented again within its signed
    /// > lifetime (§4.2a)."*
    ///
    /// ⛔ **WHAT THIS MEASURED WHEN IT WAS WRITTEN: `None`, on every binding.**
    /// `AuthoredTerms` existed with **no caller at all**, under a doc comment
    /// saying *"`ecs` is the only binding we serve … the door exists because
    /// the day either changes — `plain` …"*. That day was `33d6e88`, the day
    /// before: we began serving all three bindings, and S-26 made us dial one.
    /// **A comment explaining why a surface is unexercised never expires on
    /// its own** (`TESTING-AND-EVIDENCE.md`), and this one had been false for
    /// a day while reading as a reason not to look.
    ///
    /// ⚠ **Both arms, because the obligation is DIRECTIONAL.** A fix that
    /// authored a deadline on every binding would pass a `plain`-only row and
    /// be wrong: §4.2a asks for one where the session cannot protect the
    /// request, and ONE VALUE ONE ENCODING says *no deadline* is spelled by
    /// absence, not by a far-future number.
    ///
    /// ⚠ **Reads the member off the AUTHORED BYTES**, not off the terms struct
    /// — the claim is about what crosses the wire, and a row that asserted the
    /// struct would pass with the member dropped at encode.
    #[tokio::test]
    async fn a_request_authored_over_a_binding_that_is_not_secure_carries_expires_at() {
        use entity_protocol::channel::{CHANNEL_ECS, CHANNEL_PLAIN, CHANNEL_TLS13};

        let kp =
            entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0xd1; 32]));
        let params = Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();

        async fn author_over(
            channel: &'static str,
            kp: &entity_crypto::IdentityKeypair,
            params: &Entity,
        ) -> Vec<u8> {
            let ep = CapturingEndpoint::new(channel);
            // The dispatch errors by construction (see the fixture); the frame
            // it captured on the way out is the measurement.
            let _ = send_execute(
                &ep,
                kp,
                "/2KFixtureAudiencePeerIdXXXXXXXXXXXXXXXXXXXXXXX/system/tree",
                "get",
                params,
                None,
                None,
                None,
                &HashMap::new(),
                None,
            )
            .await;
            let got = ep.last.lock().unwrap().clone();
            got.expect("fixture: a frame was authored and handed to the endpoint")
        }

        // ── The controls: a secure binding carries NO deadline. ──
        for secure in [CHANNEL_ECS, CHANNEL_TLS13] {
            let frame = author_over(secure, &kp, &params).await;
            assert_eq!(
                authored_expires_at(&frame),
                None,
                "§4.2a: a request on its author's own session over {secure} — a SECURE \
                 binding — needs no `expires_at`, and absent is how *no deadline* is \
                 spelled. A fix that authored one unconditionally would pass the `plain` \
                 row below and be wrong here"
            );
        }

        // ── The row: `plain` carries one. ──
        let frame = author_over(CHANNEL_PLAIN, &kp, &params).await;
        let deadline = authored_expires_at(&frame).expect(
            "⛔ §4.2a: a request authored over `plain` carries `expires_at`. Without it the \
             request can be presented again within its signed lifetime — which over a \
             binding that is not secure is anyone on the path",
        );
        assert!(
            deadline > crate::liveness::now_ms(),
            "and the deadline is in the future — a value already past is a request nobody \
             may admit, which is the same hole wearing a number: {deadline}"
        );
    }
}

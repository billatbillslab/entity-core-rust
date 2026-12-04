//! HTTP outbound endpoint (`system/peer/transport/http` profile —
//! EXTENSION-NETWORK §6.5.2c).
//!
//! Sibling of [`crate::remote::RemoteConnection`] (stream-multiplexed
//! TCP / WS / Memory) at the [`RemoteEndpoint`] layer. HTTP is
//! request/response per POST (half-duplex per connection per §6.5.2c
//! Amendment 3/7) — no long-lived byte pipe and no reader-demux task.
//! Each `dispatch_envelope` call does its own POST round-trip.
//!
//! **Session correlation** matches the server's `X-Entity-Session`
//! contract (see `http_live::SESSION_HEADER`): on HELLO POST the
//! server allocates and returns a session id; we capture it and echo
//! it on the AUTHENTICATE POST so the server's `Connection` state
//! machine routes our follow-up envelope to the same allocated state.
//! Post-AUTHENTICATE the server's session is `Established`; further
//! EXECUTEs continue to echo the same id so the server's
//! `dispatch_session_envelope` routes us through the post-handshake
//! `dispatch_request` path (rather than starting a fresh handshake).
//!
//! **Concurrency.** After `connect()` returns, all the fields
//! (`session_id`, `capability`, `auth_included`, etc.) are immutable
//! for the lifetime of the endpoint. `dispatch_envelope` is naturally
//! reentrant — each POST is its own `reqwest` Future, no per-endpoint
//! locking required. This is the structural reason the V7 §6.11 /
//! F-WB28 Class-G deadlock that motivated [`RemoteConnection`]'s
//! multiplexed reader CANNOT recur on HTTP: there is no shared
//! in-flight state between concurrent EXECUTEs on the same endpoint.
//!
//! **Native-only.** WASM does its HTTP outbound through the browser's
//! `fetch()` from `bindings/wasm-worker-host`. Gated `http-live`
//! alongside the server.

#![cfg(all(feature = "http-live", not(target_arch = "wasm32")))]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use entity_crypto::IdentityKeypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_wire::decode_envelope;

use crate::remote::{DispatchFuture, RemoteEndpoint};
use crate::PeerError;

// ⛔ **`DEFAULT_HTTP_REQUEST_TIMEOUT` went with `connect`'s body** — it
// configured the client this transport built during its handshake, and the
// handshake is fenced (see `connect`). `dispatch_raw` reuses the client on the
// struct. It comes back with the flights, under `A-R14-2`.

/// HTTP outbound endpoint to a remote peer. One per pooled peer.
///
/// Holds the post-handshake state captured during [`connect`]:
/// capability token granted by the remote, the `auth_included` map
/// for chain verification, the remote peer's identity, plus the
/// `X-Entity-Session` cookie the remote allocated for our session.
pub struct HttpConnection {
    /// Endpoint URL (`http://host:port/path` per §6.5.2c D4).
    endpoint_url: String,
    /// `reqwest::Client` reused across POSTs (connection pooling +
    /// rustls handshake cache).
    client: reqwest::Client,
    /// Server-allocated session id (X-Entity-Session). Echoed on every
    /// POST after the initial HELLO response.
    session_id: String,
    /// Capability token received during handshake.
    capability: Entity,
    /// All entities from the authenticate-response included map.
    auth_included: HashMap<Hash, Entity>,
    /// Remote peer ID (verified during handshake).
    remote_peer_id: String,
    /// Remote peer's identity entity hash.
    remote_identity_hash: Hash,
    /// Monotonic request counter — atomic so concurrent
    /// `dispatch_envelope` calls get distinct request ids.
    request_seq: AtomicU64,
    /// Wall-clock ms of the last successful response (see
    /// `RemoteEndpoint::last_activity_ms`). 0 = none yet.
    last_activity_ms: AtomicU64,
    /// Closed flag — set when a POST returns a hard error that
    /// invalidates the session (e.g., server-side session eviction).
    /// Polled by [`is_closed`] (currently advisory only; pool prune
    /// would consult).
    closed: Mutex<bool>,
}

impl HttpConnection {
    /// Open an HTTP-live outbound endpoint at `endpoint_url` and run
    /// HELLO + AUTHENTICATE handshakes over two separate POSTs. The
    /// `X-Entity-Session` returned by the server on the HELLO response
    /// is captured and echoed on AUTHENTICATE so the server's
    /// `Connection` state machine advances against the same session.
    pub async fn connect(
        endpoint_url: &str,
        keypair: &IdentityKeypair,
        home_format: u8,
    ) -> Result<Self, PeerError> {
        // ⛔ **FENCED: this binding cannot run §4.0's key exchange `[MUST]`
        // (§4.0, 0.8.3.26).** *"Every connection begins with a key exchange, and
        // nothing crosses it in the clear"*, over *"an ordered, reliable byte
        // stream"* — and this transport is request/response per POST
        // (EXTENSION-NETWORK §6.5.2c, half-duplex per connection). There is no
        // stream to carry `offer ‖ len16(M1) ‖ M1` and `0x00 ‖ len16(M2) ‖ M2`,
        // so there is no `h`, so §4.6's proof can be neither authored nor
        // verified; §4.1's *"immediately after `M2` the responder sends its
        // first frame"* has no position to happen in.
        //
        // ⚠ **The body this replaced WORKED, and that is why it is deleted
        // rather than kept behind a flag.** It ran the pre-`.26` plaintext
        // `hello`/`authenticate` exchange over two POSTs and completed a
        // handshake. Keeping it — even unreachable — would leave in the tree the
        // exact thing §4.0 deletes: *"a protection that can be negotiated off is
        // removed by whoever is on the path."* Reachable by **choosing a
        // transport** is worse than reachable by a flag, because nothing names
        // it; and a dead copy of a retired flow is this round's other lesson
        // inverted — *a stale deliberate value reads exactly like a current
        // decision.* `git` is the archive.
        //
        // ⛔ **Not fixed here, because fixing it is protocol design.**
        // `AGENTS.md`: *"No protocol design … Log ambiguities to
        // `docs/SPEC-AMBIGUITIES.md` and route upstream — don't invent a
        // mechanism."* Carrying flight 1 in the first POST body is the obvious
        // shape and would be **our** invention on a cross-impl surface;
        // EXTENSION-NETWORK owns the `http` binding and §6.5.2 is silent on it.
        // `A-R14-2` is the ask and it is small: one paragraph saying where the
        // flights go, or one sentence saying `http` is not session-bearing
        // under `.26`.
        //
        // ⚠ **EXTENSION-NETWORK is itself pre-`.26` here**: §6.5.2's profile
        // declares `nonce_required: bool` and glosses it *"true for a live
        // session (ENTITY-CORE-PROTOCOL.md §4.0)"* — the companion names a
        // mechanism §4.7 retired. Same ask, not a second one.
        let _ = (endpoint_url, keypair, home_format);
        Err(PeerError::ConnectionError(
            "the `http` transport cannot establish a session: §4.0 requires an ordered \
             reliable byte stream and EXTENSION-NETWORK §6.5.2 does not define how the \
             key-exchange flights cross stateless POSTs (A-R14-2). Dial over tcp, \
             websocket, or a reliable ordered data channel."
                .into(),
        ))
    }
}

impl RemoteEndpoint for HttpConnection {
    /// ⚠ **The home: `http` negotiates nothing.** It establishes no session
    /// (§4.0), so there is no active format to follow and §4.5a item 1's
    /// per-connection rule has no connection to read. Unchanged from before the
    /// rule was threaded through this trait.
    fn active_hash_format(&self) -> u8 {
        entity_hash::default_hash_format()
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
    fn auth_included(&self) -> &HashMap<Hash, Entity> {
        &self.auth_included
    }
    fn next_request_id(&self) -> String {
        let seq = self
            .request_seq
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        format!("http-req-{}", seq)
    }
    fn transport_type(&self) -> &'static str {
        "http"
    }
    fn dispatch_raw<'a>(&'a self, _request_id: String, frame: Vec<u8>) -> DispatchFuture<'a> {
        Box::pin(async move {
            // ⛔ A frame is output: the write scope it leaves from is kept
            // first, so nothing it depends on can be lost after a peer heard it
            // (`PLAN-2026-11-17-b` §1; -K's *recorded before it leaves*).
            entity_store::scope::commit_now().await?;
            let body = frame;
            let resp = self
                .client
                .post(&self.endpoint_url)
                .header(reqwest::header::CONTENT_TYPE, "application/cbor")
                .header(crate::http_live::SESSION_HEADER, &self.session_id)
                .body(body)
                .send()
                .await
                .map_err(|e| {
                    *self.closed.lock().unwrap() = true;
                    PeerError::ConnectionError(format!("http EXECUTE POST: {}", e))
                })?;

            let status = resp.status();
            let resp_bytes = resp.bytes().await.map_err(|e| {
                PeerError::ConnectionError(format!("http EXECUTE body read: {}", e))
            })?;
            if !status.is_success() {
                return Err(PeerError::ConnectionError(format!(
                    "http EXECUTE returned HTTP {}: {}",
                    status,
                    String::from_utf8_lossy(&resp_bytes)
                )));
            }

            let resp_envelope = decode_envelope(&resp_bytes).map_err(|e| {
                PeerError::ConnectionError(format!("decode EXECUTE response: {}", e))
            })?;
            let parsed = entity_protocol::parse_execute_response(&resp_envelope).map_err(|e| {
                PeerError::ConnectionError(format!("parse EXECUTE response: {}", e))
            })?;
            self.last_activity_ms
                .store(crate::liveness::now_ms(), Ordering::Relaxed);
            Ok(parsed)
        })
    }

    fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms.load(Ordering::Relaxed)
    }
}

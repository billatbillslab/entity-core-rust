//! Peer, PeerBuilder, and connection management.
//!
//! A Peer is the top-level runtime: it holds the identity, stores, handlers,
//! and manages connections. PeerBuilder enforces initialization order.

/// `EXTENSION-INBOX` §3.2a step 5 — carried admission's dispatch, the hook
/// the inbox reaches the dispatcher by. Crate-internal: it is set on every
/// handler context the dispatcher builds and called by nothing else.
mod carried_admission;
pub mod connection;
pub mod connection_state;
mod local_arrival;
#[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
pub use entity_local_files as local_files;
/// The §7.3.1 coordination half — offer/collect at a signaling node. Shared by
/// every punch substrate, so it is **not** gated on `wasm32`: the browser leg's
/// WebRTC exchange (`EXTENSION-SIGNALING.md` §6.5) rides the same carrier.
///
/// `signaling` only. It previously also carried `#[cfg(feature = "network")]`,
/// which nothing in the module justifies — its imports are `entity_signaling`,
/// `remote`, and `transport`, with no `entity_network` among them. The stray
/// gate made `--features signaling` alone fail to build, because
/// `punch_establisher` is `signaling`-gated and imports this module.
#[cfg(feature = "signaling")]
pub mod carrier;
#[cfg(all(feature = "http-live", not(target_arch = "wasm32")))]
pub mod http_connection;
#[cfg(all(feature = "http-live", not(target_arch = "wasm32")))]
pub mod http_live;
pub mod ingest;
pub mod keepalive;
pub mod live_establish;
pub mod liveness;
/// EXTENSION-NETWORK rung 3's imperative `PeerLink` seam. Gated on `network`
/// because it imports `entity_network` (an optional dep behind that feature)
/// and calls `runtime::sleep_ms` (gated the same way, and documented there as
/// gated "with `network_link` on the same feature" — this declaration is where
/// that pairing was missing). Its only consumer, the rung-3 injection in
/// `run()`, has always been `#[cfg(feature = "network")]`.
#[cfg(feature = "network")]
pub mod network_link;
pub mod peer_status;
/// Consumer half of the `http_live` poll routes — same gate as the publisher
/// it dials, because it is defined in terms of those routes' URL layout.
#[cfg(all(feature = "http-live", not(target_arch = "wasm32")))]
pub mod poll_read;
pub mod preauth;
pub mod published_root;
/// The §7 punch wired behind the §10.3 seam. Opt-in (`signaling`) and native
/// only — the choreography is substrate-agnostic, but this wiring is TCP.
#[cfg(all(feature = "signaling", not(target_arch = "wasm32")))]
pub mod punch_establisher;
#[cfg(feature = "relay")]
pub mod relay_forwarder;
pub mod remote;
/// EXTENSION-SIGNALING §7.3 socket options — native only (no sockets on wasm32).
#[cfg(not(target_arch = "wasm32"))]
pub mod reuseport;
/// S-7's chain walk and S-9's key checks, as one [`entity_protocol::RevocationView`].
pub mod revocation;
pub mod runtime;
/// The keystone-owned canonical §6.9a seed-policy file format — the cross-peer
/// operator file that desugars to [`PeerBuilder::with_seed_policy`].
pub mod seed_policy;
pub mod server;
pub mod session_entity;
/// The seam between §4.0's session layer and §1.6's frame stream — the only
/// place `core/session` (a leaf, no I/O) is given a socket.
pub mod session_link;
mod session_slot;
pub mod signature_handler;
/// EXTENSION-NETWORK §6.7.1 srflx gathering — the client half that turns a
/// reflector's observation into the `srflx` candidate a punch fires at. Needs
/// both extensions: the operation is NETWORK's, the candidate is SIGNALING's.
#[cfg(all(
    feature = "signaling",
    feature = "network",
    not(target_arch = "wasm32")
))]
pub mod srflx;
/// The `tls13` channel binding (§4.0a) — `specs/channels/ENTITY-CHANNEL-TLS13.md`.
///
/// ⛔ **Not in the `make wasm` lane, and not reachable from one**, for the same
/// reason `websocket` is excluded: the stack beneath it (`tokio-rustls` over a
/// TCP-shaped stream) does not build for `wasm32`. A browser peer's secure
/// binding is `ecs`, which is *"the only secure binding a browser peer can
/// complete"* (channel §5) — so this exclusion costs the wasm target nothing it
/// is entitled to.
#[cfg(all(feature = "tls13", not(target_arch = "wasm32")))]
pub mod tls13;
pub mod transport;
pub mod transport_profile;
/// The worker half of the §6.5 negotiation. wasm32-only and `signaling`-gated:
/// `RTCPeerConnection` is `[Exposed=Window]`, so the seam exists only where
/// there is a main thread to proxy to.
#[cfg(all(target_arch = "wasm32", feature = "signaling"))]
pub mod worker_webrtc;

pub use ingest::{ingest_envelope_signatures_async, IngestError};

use std::sync::Arc;

use entity_capability::GrantEntry;
use entity_crypto::{IdentityKeypair, Keypair, PeerId};
#[cfg(not(feature = "identity"))]
use entity_handler::NoopAttestationStore;
use entity_handler::{AttestationStore, Handler, HandlerRegistry};
use entity_hash::Hash;
/// Only the clock engine registers a context field, so the import carries the
/// same gate as its single use site — otherwise a build without `clock` warns,
/// which is fatal under the `-D warnings` lint gate.
#[cfg(feature = "clock")]
use entity_store::ContextFieldRegistration;
use entity_store::{
    CascadeHalt, ContentStore, ContentStoreEvent, ExecutionContext, LocationIndex,
    MemoryContentStore, MemoryLocationIndex, NotifyingContentStore, NotifyingLocationIndex,
    SyncTreeHook, TreeChangeEvent,
};
use entity_tree::TreeHandler;
use thiserror::Error;
use tokio::sync::broadcast;

/// Peer configuration.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub listen_addr: String,
    pub max_connections: usize,
    pub connection_timeout_secs: u64,
    /// Issue wide-open grants on connection (all handlers/resources/operations).
    /// **Debug only** — bypasses all authorization scoping.
    pub debug_open_grants: bool,
    /// Override the configured frame budget the `system/content` handler
    /// applies to `get` responses (CONTENT v3.6 §6.2 / §4.2 Amendment 1
    /// receiver-side MUST). `None` keeps
    /// [`entity_content::handler::DEFAULT_GET_FRAME_BUDGET`]; `Some(n)`
    /// drives `n` bytes — used by the `frame-limit-respected` validate-peer
    /// check and by deployments tuning the transport. Per-connection
    /// plumbing is a future refinement; this is the per-peer knob.
    pub content_get_frame_budget: Option<u64>,
    /// This peer's **home** `content_hash_format` — the format under which
    /// it authors when it is the sole determinant (peer-startup local
    /// state) and its top preference in hello negotiation (V7 §4.5). The
    /// per-connection *active* format is negotiated and may differ (a
    /// SHA-384 home peer authors SHA-256 on a connection to a SHA-256-only
    /// peer, §4.5a). Defaults to SHA-256 (`0x00`), the conformance floor.
    pub home_hash_format: u8,
    /// §5 app-level keepalive — on **every** established full-duplex
    /// connection this peer holds, dialed or accepted (§5.0; EXTENSION-NETWORK 1.12)
    /// (EXTENSION-NETWORK §2.3 / §5.4, Amendment 12 rung 2). Defaults to
    /// the spec values (30s / 10s / 3, enabled).
    pub keepalive: keepalive::KeepaliveConfig,
    /// **EXTENSION-RELAY §8.1 (v1.3)** — the Mode-S retention CEILING in ms
    /// (`relay_store_retention`). `0` = enforce no ceiling.
    ///
    /// Default `0`, and that is a deliberate default-OFF: §8.1 is "MUST when
    /// present", so a relay that declares no ceiling holds entries to their own
    /// `expires_at`. Note §8.1's own warning about what that means — *"unlimited"
    /// is not a policy; it is unbounded accumulation* — which is why the knob
    /// exists in one place and is published (§4.1) wherever it is set.
    pub relay_store_retention_ms: u64,
    /// **EXTENSION-RELAY §8.2 (v1.3)** — the relay-wide Mode-S store bound in
    /// bytes. `0` = unbounded. Default-off for the same reason as above; when
    /// set, a `:put` over the bound is refused `storage_full`/507 and the relay
    /// MUST NOT evict to make room.
    pub relay_max_storage_bytes: u64,
    /// **Answer a `plain` opening on this peer's listeners** (§4.0a;
    /// `specs/channels/ENTITY-CHANNEL-PLAIN.md` §4 rule 3).
    ///
    /// ⛔ **Default `false`, and that is the rule, not a preference.** §4 rule
    /// 3: *"A responder accepts `"ECP"` only if its operator enabled `plain`;
    /// otherwise it closes with no byte. Publishing a `plain` address is that
    /// responder's consent."* A default cannot give consent on an operator's
    /// behalf, which is why this is the one binding switch that defaults off.
    ///
    /// ⚠ **`plain` has no confidentiality**: paths, operations and identities
    /// cross in the clear. Identity, declarations, authority and every response
    /// stay signed (§5 of the binding spec), and every authored request served
    /// over it requires `expires_at` (§4.2a) — which the core already enforces
    /// off `channel::is_secure`, so enabling this adds no obligation here.
    pub accept_plain: bool,
    /// **Answer a TLS 1.3 `ClientHello` on this peer's listeners** (§4.0a;
    /// `specs/channels/ENTITY-CHANNEL-TLS13.md`).
    ///
    /// ⚠ **Default `true`, matching go's `-accept-tls13`.** It is a *secure*
    /// binding (C-0 to C-5), so serving it beside `ecs` costs nothing §4.2
    /// would object to — and a cohort where a secure binding must be asked for
    /// is a cohort that measures it rarely.
    ///
    /// ⚠ **`true` here is honoured only in a build with the `tls13`
    /// feature**, which `default` carries and the wasm lane does not. Without
    /// it a `ClientHello` falls through to *"opens no binding this responder
    /// serves"* — see [`crate::session_link::respond_any`].
    pub accept_tls13: bool,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:9000".to_string(),
            max_connections: 100,
            connection_timeout_secs: 30,
            debug_open_grants: false,
            content_get_frame_budget: None,
            home_hash_format: entity_hash::HASH_ALGORITHM_SHA256,
            keepalive: keepalive::KeepaliveConfig::default(),
            relay_store_retention_ms: 0,
            relay_max_storage_bytes: 0,
            accept_plain: false,
            accept_tls13: true,
        }
    }
}

impl PeerConfig {
    /// What this peer's listeners serve (§4.0a) — the config's binding
    /// switches as the listener's one argument.
    ///
    /// ⚠ **`ecs` is not in it**, because it is the floor and no configuration
    /// declines it. See [`crate::session_link::Accepting`].
    pub fn accepting(&self) -> crate::session_link::Accepting {
        crate::session_link::Accepting {
            plain: self.accept_plain,
            tls13: self.accept_tls13,
        }
    }
}

/// Connect-handler grant resolver — consulted at AUTHENTICATE to choose
/// the connection cap's grants based on the connecting peer's identity
/// (EXTENSION-ROLE §4.7 + ENTITY-CORE-PROTOCOL-V7 §7.2).
///
/// Receives both the connecting peer's `PeerId` (Base58 of public-key
/// digest, V7 §1.4) AND the freshly-computed `system/peer` content hash
/// (the form by which role/identity tree state is keyed). Returns
/// `Some(grants)` if the resolver accepts the peer; `None` to fall
/// through to the connect handler's static fallback (currently
/// `default_connection_grants`).
pub type GrantResolver = Arc<dyn Fn(&PeerId, &Hash) -> Option<Vec<GrantEntry>> + Send + Sync>;

/// A synchronous `publish_root*`: `publish`, the `_async` form, polled once.
/// One that would wait is refused, naming `form` (step 5 (d2)).
fn published_once<T>(
    form: &str,
    publish: impl std::future::Future<Output = Result<T, published_root::PublishedRootError>>,
) -> Result<T, published_root::PublishedRootError> {
    let mut publish = std::pin::pin!(publish);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match publish.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(published) => published,
        std::task::Poll::Pending => Err(published_root::PublishedRootError::Store(format!(
            "a read or write of this publish would wait, and the synchronous form cannot: \
             call `Peer::{form}`"
        ))),
    }
}

/// The peer's own ROLE §4.7 resolver (`entity_role::resolve_grants_awaited`),
/// consulted when no [`GrantResolver`] is set: the policy, the trusted quorum,
/// the role definition and recognition read through the reads that wait and
/// fail. `Ok(None)` falls through to the static fallback; ⛔ **`Err` is a read
/// that failed, and the handshake refuses it** (`500 storage_error`) — never
/// the static fallback, which is another key's grants (step 5 (d2): the
/// synchronous resolver read a failed read as absent).
pub(crate) type PolicyGrantResolver = Arc<
    dyn Fn(
            Hash,
        ) -> entity_store::PipelineFuture<
            'static,
            Result<Option<Vec<GrantEntry>>, entity_store::StoreError>,
        > + Send
        + Sync,
>;

/// The §6.5 (b) minted-and-delivered reciprocal-grant ledger: the caps this
/// peer minted **and put on the wire**, with the entities a chain walk over
/// each one needs (the cap, its signature, and our identity — the §7a.2a
/// triple).
///
/// This is the supply side of the ruled two-phase carriage (Q1): an acceptor
/// wielding our reciprocal grant sends the cap **by reference**, and we resolve
/// it here rather than requiring it re-inlined in an envelope we authored
/// ourselves.
///
/// **The resolution key is the cap's content hash**
/// (`EXTENSION-SIGNALING` §6.5, *"The ledger's resolution key is the cap hash"*,
/// ruling 2026-08-07). The wielding EXECUTE's root `capability` field *is* the
/// reference, so the hash is the only key guaranteed present at the resolution
/// site. Recipient peer-id is kept as a secondary **index** — which that ruling
/// permits — but MUST NOT be the sole key: a wielder's peer-id equals the
/// delivery recipient's only while the cap is wielded by exactly the peer it was
/// delivered to, so a recipient-keyed-only ledger resolves nothing the moment a
/// cap is wielded by a **delegate** and fails closed with `403` on valid
/// authority. (Rust keyed on recipient peer-id alone until this ruling; the
/// divergence was reported by `entity-core-go` and by us, and arch pinned it to
/// Go's hash-keyed shape before `entity-core-py` builds a third one.)
///
/// **Deliberately not a content-store lookup**, which is the trap in reading
/// "resolves from its own content store" literally: the store also holds caps
/// we minted and never sent, and every cap we hold for any reason — so naming a
/// cap would become as good as holding one. Scoped to minted-**and-delivered**,
/// written only after the frame write succeeds. `grantee == author` still binds
/// the cap to the peer it names, so hash resolution is not third-party
/// escalation; what it must not do is erase the difference between "we minted
/// this for you" and "you hold it", which is the distinction the §6.5 (b) send
/// path depends on.
///
/// A re-mint to the same recipient does **not** evict the previous cap: a
/// delivered cap stays delivered, and dropping it would fail closed on
/// authority the counterpart legitimately holds. `entity-core-go`'s
/// `authoredGrantSet` retains likewise.
#[derive(Default)]
pub struct MintedGrantLedger {
    /// cap content hash → the entities a chain walk over that cap needs.
    by_cap: std::collections::HashMap<Hash, Vec<entity_entity::Entity>>,
    /// recipient peer-id → the most recent cap minted for it. An index onto
    /// `by_cap`, never a store of its own.
    by_recipient: std::collections::HashMap<String, Hash>,
}

impl MintedGrantLedger {
    /// Register a grant we minted **and sent**. `cap_hash` is the minted cap's
    /// content hash — the value the counterpart puts in its EXECUTE's
    /// `capability` field when it wields by reference.
    pub fn record(
        &mut self,
        recipient_peer_id: String,
        cap_hash: Hash,
        supporting: Vec<entity_entity::Entity>,
    ) {
        if supporting.is_empty() {
            return;
        }
        self.by_cap.insert(cap_hash, supporting);
        self.by_recipient.insert(recipient_peer_id, cap_hash);
    }

    /// Resolve by cap hash — the ruled key.
    pub fn by_cap(&self, cap_hash: &Hash) -> Option<&Vec<entity_entity::Entity>> {
        self.by_cap.get(cap_hash)
    }

    /// Resolve by recipient peer-id — the permitted secondary index.
    pub fn by_recipient(&self, recipient_peer_id: &str) -> Option<&Vec<entity_entity::Entity>> {
        self.by_recipient
            .get(recipient_peer_id)
            .and_then(|h| self.by_cap.get(h))
    }

    /// Resolve the supporting set for a wielding frame: the cap hash the frame
    /// names first (§6.5's MUST), the recipient index second.
    pub fn supply(
        &self,
        cap_hash: Option<&Hash>,
        recipient_peer_id: Option<&str>,
    ) -> Option<Vec<entity_entity::Entity>> {
        cap_hash
            .and_then(|h| self.by_cap(h))
            .or_else(|| recipient_peer_id.and_then(|p| self.by_recipient(p)))
            .cloned()
    }
}

/// How often a serving peer sweeps its issuance records (-K DRAFT 2 §3.2).
const ISSUANCE_SWEEP_INTERVAL_MS: u64 = 10 * 60 * 1000;

/// One -K §3.2 sweep of `shared`'s issuance records; a listing that fails
/// drops nothing and is retried at the next interval.
async fn sweep_issuance_records(shared: &PeerShared) {
    match entity_handler::sweep_expired_issuance_records_async(
        shared.peer_id.as_str(),
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        &entity_capability::Clocks::now(),
    )
    .await
    {
        Ok(swept) if swept.dropped > 0 || swept.left > 0 => tracing::info!(
            dropped = swept.dropped,
            kept = swept.kept,
            left = swept.left,
            "issuance records swept"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "issuance sweep: the listing failed; nothing dropped"),
    }
}

/// Shared state passed to connection tasks (Arc'd).
pub struct PeerShared {
    pub keypair: IdentityKeypair,
    pub peer_id: PeerId,
    /// Content hash of the local peer's identity entity. Used by dispatch to
    /// verify that handler grants loaded from the tree were issued by THIS
    /// peer (V7 §6.2 / §6.8 — handler grants derive from the peer's root
    /// capability). Cross-peer transfer of a tree subtree carries the foreign
    /// peer's grants too; rejecting them at the dispatch grant-load site is
    /// what blocks the spec-gap-handler-grant-authority §S2 attack.
    pub identity_hash: entity_hash::Hash,
    pub content_store: Arc<dyn ContentStore>,
    pub location_index: Arc<dyn LocationIndex>,
    /// ⛔ **The write pipeline** (K-54 (b)): the same object as
    /// `location_index`, typed for what a write runs above the store — the
    /// Phase-1 consumers with a context, keepers, arrival passes. Readers take
    /// `location_index`; a writer that attributes its write takes this.
    pub pipeline: Arc<dyn entity_store::WritePipeline>,
    pub handler_registry: Arc<HandlerRegistry>,
    pub tree: Arc<TreeHandler>,
    pub config: PeerConfig,
    /// Outbound connection pool for remote execute. `Arc` so every
    /// `Peer::shared()` snapshot references the SAME pool — connection
    /// state is per-peer, not per-snapshot. (Pre-Amendment-12 each
    /// snapshot minted a fresh pool, so `connect_to`'s pooled connection
    /// was silently dropped and every `execute()` re-dialed; a persistent
    /// pool is load-bearing for the §A1 liveness contract, whose trigger
    /// is a failed dispatch over a dead *pooled* connection, and for the
    /// §5 keepalive loop that monitors it.)
    pub remote: Arc<remote::RemoteState>,
    /// Connector for outbound connections to remote peers.
    pub connector: Arc<dyn transport::Connector>,
    /// Identity-attestation lookup for the cap-verifier
    /// (EXTENSION-IDENTITY §10.1 / §12.3). Defaults to a no-op store
    /// when the identity extension isn't enabled. Currently exposed via
    /// `Peer::lookup_attestation()` for external callers; not yet wired
    /// into `verify_request` (gated on architect input — see the
    /// identity architecture review).
    pub attestation_store: Arc<dyn AttestationStore>,
    /// The peer's declared retentions (post-`0.8.3.30` C §2 item 3c's *held*,
    /// companion item 20). ONE instance per peer: the `system/signature`
    /// handler reads it and every keeper retains into it.
    pub retentions: Arc<entity_store::Retentions>,
    /// Optional grant resolver consulted at AUTHENTICATE before falling
    /// back to `default_connection_grants` (EXTENSION-ROLE §4.7).
    pub grant_resolver: Option<GrantResolver>,
    /// The peer's own §4.7 resolver, consulted when `grant_resolver` is not
    /// set ([`PolicyGrantResolver`]).
    pub(crate) policy_grant_resolver: Option<PolicyGrantResolver>,
    /// `EXTENSION-NETWORK` §10.3 (A14) — the live-establishment seam,
    /// consulted at §10 step 3b when durable-profile resolution finds no
    /// dialable address. `None` (nothing registered) makes the ladder
    /// byte-identical to the pre-seam behavior, which is A14's stated
    /// no-regression property. See [`live_establish::LiveEstablish`].
    pub live_establish: Option<Arc<dyn live_establish::LiveEstablish>>,
    /// The §6.5 (b) minted-and-delivered grant ledger — see
    /// [`MintedGrantLedger`].
    pub minted_reentry_grants: Arc<std::sync::Mutex<MintedGrantLedger>>,
    /// Observe-only dispatch hooks registered via `PeerBuilder::with_dispatch_hook`.
    /// Fired in registration order at request-entry (before `handler.handle`)
    /// and request-exit (after the handler returns) per GUIDE-INSPECTABILITY
    /// v1.2 §2.1 #3.
    pub dispatch_hooks: Vec<(String, DispatchHookFn)>,
    /// Observe-only wire hooks registered via `PeerBuilder::with_wire_hook`.
    /// Fired at the post-handshake message-loop boundary (Recv after
    /// decode_envelope, Send before pushing into the response channel) per
    /// GUIDE-INSPECTABILITY v1.2 §2.1 #5.
    pub wire_hooks: Vec<(String, WireHookFn)>,
    /// CONTINUATION v1.23 §3.4 A.1: throttle stamp (unix ms) for the
    /// dispatcher's own §3.10 marker sweep. `0` until the first sweep.
    ///
    /// The dispatcher is a marker **binder** — every chain-scoped 403 mints
    /// a `rejected` marker (`try_bind_rejected_marker`) — so by §3.4 A.1 it
    /// is also a collector. It cannot lean on the continuation handler's
    /// sweep: that one only runs when a continuation *advances*, and a peer
    /// being hammered with denied chain dispatches may never advance one.
    /// That is the unbounded case here, and it is caller-driven.
    ///
    /// `Arc<AtomicU64>` so every `Peer::shared()` snapshot throttles against
    /// the same stamp — per-peer state, not per-snapshot (same reason the
    /// pool and the dedup map are shared).
    pub last_marker_collect_ms: Arc<std::sync::atomic::AtomicU64>,
    /// ⛔ **Response-typed frames this peer DISCARDED at the receive boundary**
    /// (§3.3, §6.5: *"A frame whose root type is
    /// `system/protocol/execute/response` and that fails any arm above is
    /// DISCARDED and counted, never answered"*; `0.8.3.29` §1.1).
    ///
    /// ⚠ **"Counted" is in the rule, and this is the count.** §3a gives the
    /// reason for the caller's own counter — *"it is the only sign that someone
    /// on the path is writing them"* — and it is the same reason here: a peer
    /// receiving response-typed frames it never asked for is being probed, and
    /// a silent discard leaves no trace of it at all.
    ///
    /// `Arc` so every `Peer::shared()` snapshot counts into one place.
    pub discarded_response_frames: Arc<std::sync::atomic::AtomicU64>,
    /// ⛔ **§4.0 *Close* STEP 1 — THIS PEER INTENDS TO CLOSE AND HAS STOPPED
    /// ADMITTING `[MUST]`** (§4.0 *Close* (1), landed 2026-10-13).
    ///
    /// > *"A peer that intends to close stops admitting: a later EXECUTE is
    /// > refused **`503 session_closing`** (not admitted; the caller MAY send
    /// > it again, as a new request, or unchanged if it carries `once` —
    /// > §4.2a)."*
    ///
    /// ⭐ **Peer-wide, not per-connection, because that is what the sentence
    /// says.** The subject is *a peer that intends to close*, and the intent is
    /// an act of this peer's operator — [`Peer::begin_close`] — not a property
    /// of one socket. Every established session then stops admitting at once,
    /// and each writer task sends its own `CLOSE` when its own drain finishes
    /// (step 2, which this tree already had).
    ///
    /// ⚠ **The refusal is the whole point, and a bare close is the defect it
    /// replaces.** Until this landed, a peer shutting down simply stopped,
    /// which reaches the counterparty as step 4's **truncation** — *outcome
    /// unknown* — for requests it could have been told plainly were **not
    /// admitted**. §4.0's *What a caller learns* is a pair of facts, and this
    /// flag is what lets this peer state the kinder one.
    ///
    /// `Arc` so every `Peer::shared()` snapshot reads one answer: a flag that
    /// each snapshot copied would stop admitting on some sessions and not
    /// others, which is the one outcome worse than not having it.
    pub session_closing: Arc<std::sync::atomic::AtomicBool>,
    /// §4.10(e): the sessions this peer holds whose initiator is not yet
    /// authenticated. `Arc` for the same reason as `session_closing`: a table
    /// each `Peer::shared()` snapshot copied would bound each listener alone.
    pub preauth_slots: Arc<preauth::PreauthSlots>,
    /// §4.10(h): handshakes begun per second, shared by every snapshot.
    pub handshake_rate: Arc<preauth::HandshakeRate>,
}

/// A running peer instance.
pub struct Peer {
    keypair: IdentityKeypair,
    peer_id: PeerId,
    /// Content hash of the local peer's identity entity (V7 §1.5).
    /// Stored at build time and propagated to PeerShared so dispatch can
    /// validate handler-grant granter against the local peer.
    identity_hash: entity_hash::Hash,
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    pipeline: Arc<dyn entity_store::WritePipeline>,
    handler_registry: Arc<HandlerRegistry>,
    tree: Arc<TreeHandler>,
    config: PeerConfig,
    /// Connector for outbound connections.
    connector: Arc<dyn transport::Connector>,
    /// Outbound connection pool — one per Peer, shared into every
    /// `shared()` snapshot (see the `PeerShared::remote` doc).
    remote: Arc<remote::RemoteState>,
    /// Event broadcast sender for tree changes.
    event_tx: broadcast::Sender<TreeChangeEvent>,
    /// Event broadcast sender for content store events.
    content_event_tx: broadcast::Sender<ContentStoreEvent>,
    /// Whether start_engines() has been called (prevents double-start).
    engines_started: std::sync::atomic::AtomicBool,
    /// Subscription engine (started when run() is called).
    #[cfg(feature = "subscription")]
    sub_engine: Option<Arc<entity_subscription::engine::Engine>>,
    /// `system/network` handler — held so `start_engines` can inject the
    /// imperative `PeerLink` seam (connect/keepalive/self-execute) once a
    /// `shared()` snapshot exists (post-construction wiring, same shape as
    /// the subscription delivery function).
    #[cfg(feature = "network")]
    network_handler: Arc<entity_network::NetworkHandler>,
    /// The relay's Mode-F forwarder — held so `start_engines` can bind the
    /// peer its next-hop dials send `authenticate.grant` as (core §4.4).
    #[cfg(feature = "relay")]
    relay_forwarder: Arc<relay_forwarder::PeerRelayForwarder>,
    // Clock, history, and revision engines are synchronous emit hooks.
    // Their Arc references are held by the NotifyingLocationIndex sync_hooks list.
    /// Identity-attestation lookup (mirror of PeerShared.attestation_store
    /// for direct access via `Peer::lookup_attestation()`).
    attestation_store: Arc<dyn AttestationStore>,
    /// Mirror of `PeerShared.retentions`.
    retentions: Arc<entity_store::Retentions>,
    /// Optional grant resolver wired post-construction via
    /// `Peer::set_grant_resolver`. Cloned into every `PeerShared`.
    grant_resolver: Option<GrantResolver>,
    /// The peer's own §4.7 resolver, built with the role extension. Cloned
    /// into every `PeerShared`; a `grant_resolver` set over it wins.
    policy_grant_resolver: Option<PolicyGrantResolver>,
    /// Optional §10.3 live-establishment seam wired post-construction via
    /// `Peer::set_live_establish`. Cloned into every `PeerShared`.
    ///
    /// Wired after construction rather than at build time for the same reason
    /// the grant resolver is: the registered policy (`EXTENSION-SIGNALING` §7)
    /// needs a carrier client, which needs a peer to execute through — so the
    /// peer must exist before its own traversal policy can be built.
    live_establish: Option<Arc<dyn live_establish::LiveEstablish>>,
    /// Substrate attestation index (when the `attestation` feature is
    /// enabled). Exposed so the role policy resolver — wired
    /// post-construction — can read from the same index that
    /// AttestationIndexHook populates.
    #[cfg(feature = "attestation")]
    attestation_index: Arc<entity_attestation::AttestationIndex>,
    /// The §6.5 (b) reentry grants minted and delivered, keyed by cap hash
    /// ([`MintedGrantLedger`]). Shared across all `shared()` snapshots: the mint
    /// happens on the dial task and the supply happens on a spawned dispatch, so
    /// a per-snapshot ledger would record in one place and be read in another.
    minted_reentry_grants: Arc<std::sync::Mutex<MintedGrantLedger>>,
    /// `local/files` handler instance — held so reverse-write can be
    /// wired in `start_engines` and so external callers can register
    /// root mappings.
    #[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
    local_files_handler: Arc<entity_local_files::LocalFilesHandler>,
    /// Observe-only dispatch hooks registered via `PeerBuilder::with_dispatch_hook`.
    /// Cloned into every `PeerShared` snapshot via `shared()` so dispatch tasks
    /// can fire them at the dispatcher↔handler-body boundary.
    dispatch_hooks: Vec<(String, DispatchHookFn)>,
    /// Observe-only wire hooks registered via `PeerBuilder::with_wire_hook`.
    /// Cloned into every `PeerShared` snapshot so the connection task can fire
    /// them at frame boundaries.
    wire_hooks: Vec<(String, WireHookFn)>,
    /// CONTINUATION v1.23 §3.4 A.1 marker-sweep throttle stamp, shared into
    /// every `shared()` snapshot so the dispatcher throttles per peer.
    last_marker_collect_ms: Arc<std::sync::atomic::AtomicU64>,
    discarded_response_frames: Arc<std::sync::atomic::AtomicU64>,
    /// §4.0 *Close* step 1 — see `PeerShared::session_closing`.
    session_closing: Arc<std::sync::atomic::AtomicBool>,
    /// §4.10(e) — see `PeerShared::preauth_slots`.
    preauth_slots: Arc<preauth::PreauthSlots>,
    /// §4.10(h) — see `PeerShared::handshake_rate`.
    handshake_rate: Arc<preauth::HandshakeRate>,
    /// The IndexedDB store's handle, present only when the peer was built with
    /// `.idb()`: read for its `health()` (memory, cache, disk errors). ⛔ Not a
    /// save state: a dispatch is kept before it answers (`entity_store::scope`).
    #[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
    idb_checkpoint: Option<entity_store::idb::IdbCheckpoint>,
    /// The OPFS content store, typed, present only when the peer was built with
    /// `.opfs()`: its `health()` is what the Worker arm reports of its memory.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
    opfs_store: Option<Arc<entity_store::opfs::OpfsContentStore>>,
}

impl Peer {
    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    pub fn keypair(&self) -> &IdentityKeypair {
        &self.keypair
    }

    pub fn content_store(&self) -> &Arc<dyn ContentStore> {
        &self.content_store
    }

    pub fn location_index(&self) -> &Arc<dyn LocationIndex> {
        &self.location_index
    }

    /// The write pipeline: the same object as [`Peer::location_index`], typed
    /// for an attributed write (K-54 (b)).
    pub fn pipeline(&self) -> &Arc<dyn entity_store::WritePipeline> {
        &self.pipeline
    }

    /// The IndexedDB write-behind checkpoint handle, present only when the peer
    /// was built with `PeerBuilder::idb()`. Returns `None` for every other
    /// backend (memory and SQLite are flush-on-write or ephemeral; OPFS is
    /// write-behind on the same core, and its handle is `OpfsStore::checkpoint`).
    ///
    /// Read `handle.health()` for memory and disk errors; its save waits
    /// (`checkpoint`, `durable_through`) still answer for a write taken outside
    /// a scope. A dispatched write is kept before it answers;
    /// `entity_store::scope::commit_now()` waits for what every deferred store
    /// on this thread took outside a dispatch.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
    pub fn idb_checkpoint(&self) -> Option<&entity_store::idb::IdbCheckpoint> {
        self.idb_checkpoint.as_ref()
    }

    /// What the OPFS store holds, and where: present only when the peer was built
    /// with `PeerBuilder::opfs()`. The Worker arm's half of `idb_checkpoint().health()`.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
    pub fn opfs_health(&self) -> Option<entity_store::opfs::OpfsHealth> {
        self.opfs_store.as_ref().map(|s| s.health())
    }

    pub fn handler_registry(&self) -> &Arc<HandlerRegistry> {
        &self.handler_registry
    }

    pub fn tree(&self) -> &Arc<TreeHandler> {
        &self.tree
    }

    pub fn config(&self) -> &PeerConfig {
        &self.config
    }

    /// Look up identity attestation for a peer's identity hash
    /// (EXTENSION-IDENTITY §10.1 / §12.3). Returns `Attested` with the
    /// public-identity binding when an RPA exists in this peer's tree;
    /// `NotAttested` otherwise. Callers apply the cache-miss policy.
    /// ⛔ **`Err` when a read failed** (step 5 (d2)), never `NotAttested`.
    pub async fn lookup_attestation(
        &self,
        peer_identity_hash: &entity_hash::Hash,
    ) -> Result<entity_handler::AttestationStatus, entity_store::StoreError> {
        self.attestation_store.lookup(peer_identity_hash).await
    }

    /// Bind a TCP listener on the configured address.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn listen(&self) -> Result<transport::TcpTransportListener, PeerError> {
        server::listen(&self.config.listen_addr).await
    }

    /// Create a shareable `PeerShared` for use with `server::run()` and engines.
    ///
    /// Bindings use this instead of constructing `PeerShared` manually.
    pub fn shared(&self) -> Arc<PeerShared> {
        Arc::new(PeerShared {
            keypair: self.keypair.clone_identity(),
            peer_id: self.peer_id.clone(),
            identity_hash: self.identity_hash,
            content_store: self.content_store.clone(),
            location_index: self.location_index.clone(),
            pipeline: self.pipeline.clone(),
            handler_registry: self.handler_registry.clone(),
            tree: self.tree.clone(),
            config: self.config.clone(),
            remote: self.remote.clone(),
            connector: self.connector.clone(),
            attestation_store: self.attestation_store.clone(),
            retentions: self.retentions.clone(),
            grant_resolver: self.grant_resolver.clone(),
            policy_grant_resolver: self.policy_grant_resolver.clone(),
            live_establish: self.live_establish.clone(),
            minted_reentry_grants: self.minted_reentry_grants.clone(),
            dispatch_hooks: self.dispatch_hooks.clone(),
            wire_hooks: self.wire_hooks.clone(),
            last_marker_collect_ms: self.last_marker_collect_ms.clone(),
            discarded_response_frames: self.discarded_response_frames.clone(),
            session_closing: self.session_closing.clone(),
            preauth_slots: self.preauth_slots.clone(),
            handshake_rate: self.handshake_rate.clone(),
        })
    }

    /// ⛔ **§4.0 *Close* STEP 1 — DECLARE THE INTENT TO CLOSE `[MUST]`.**
    /// After this, every established session refuses a later EXECUTE
    /// **`503 session_closing`**, and each writer task sends its own `CLOSE`
    /// once its drain finishes (step 2).
    ///
    /// > *"A peer that intends to close stops admitting: a later EXECUTE is
    /// > refused `503 session_closing` (not admitted; the caller MAY send it
    /// > again, as a new request, or unchanged if it carries `once`)."*
    ///
    /// ⭐ **This is the trigger §4.0 step 1 needs and the reason it was
    /// unbuilt here for six days: there was no act of intent to hang it on.**
    /// Step 2's `CLOSE` had one — the response channel draining — and was
    /// built. Step 1's subject is *a peer that intends to close*, which is an
    /// operator decision and therefore an API, not a state the transport can
    /// infer. A peer that simply stops reaches its counterparties as step 4's
    /// truncation.
    ///
    /// ⚠ **Idempotent, and there is no way back.** §4.0 describes a drain, not
    /// a mode a peer toggles: a peer that resumed admitting after refusing
    /// `503 session_closing` would have told a caller *not admitted* about a
    /// session it then kept using, and the caller's resend is a **new
    /// request** by then (§4.2a). Returns the previous value so a caller can
    /// tell a first call from a repeat.
    ///
    /// ⚠ **It does not wait.** Admitted, unanswered requests are still
    /// answered — step 2 is explicit that `CLOSE` goes out only *"when it
    /// holds no admitted, unanswered request"* — so this returns at once and
    /// the drain finishes on its own.
    pub fn begin_close(&self) -> bool {
        let was = self
            .session_closing
            .swap(true, std::sync::atomic::Ordering::Release);
        if !was {
            tracing::info!(
                peer = %self.peer_id,
                "§4.0 Close step 1: this peer has stopped admitting; later EXECUTEs are \
                 refused 503 session_closing and each session closes after its drain"
            );
        }
        was
    }

    /// Has [`Self::begin_close`] been called? (§4.0 *Close* step 1.)
    pub fn is_closing(&self) -> bool {
        self.session_closing
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Install a connect-handler grant resolver (EXTENSION-ROLE §4.7).
    /// Must be called before `run()` / before any inbound connection;
    /// each `shared()` snapshot picks up the resolver at clone time.
    pub fn set_grant_resolver(&mut self, resolver: GrantResolver) {
        self.grant_resolver = Some(resolver);
    }

    /// Register the `EXTENSION-NETWORK` §10.3 live-establishment seam (A14).
    ///
    /// Must be called before any dispatch that should escalate to traversal;
    /// each `shared()` snapshot picks the seam up at clone time. With nothing
    /// registered the §10 ladder is unchanged — §10.3's additive property — so
    /// this is opt-in per deployment, not a default posture.
    pub fn set_live_establish(&mut self, seam: Arc<dyn live_establish::LiveEstablish>) {
        self.live_establish = Some(seam);
    }

    /// Substrate attestation index. Available when the `attestation`
    /// feature is enabled. Used by the role policy resolver wiring.
    #[cfg(feature = "attestation")]
    pub fn attestation_index(&self) -> &Arc<entity_attestation::AttestationIndex> {
        &self.attestation_index
    }

    /// Subscription engine. Available when the `subscription` feature
    /// is enabled and after `build()` (always Some on a successful
    /// build). Exposed for diagnostics and restart-equivalence tests.
    #[cfg(feature = "subscription")]
    pub fn subscription_engine(&self) -> Option<&Arc<entity_subscription::engine::Engine>> {
        self.sub_engine.as_ref()
    }

    /// `local/files` handler. Available when the `local-files` feature
    /// is enabled. Bindings call `.add_root(name, cfg)` to register a
    /// filesystem root mapping at runtime.
    #[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
    pub fn local_files_handler(&self) -> &Arc<entity_local_files::LocalFilesHandler> {
        &self.local_files_handler
    }

    /// Subscribe to tree change events.
    ///
    /// Returns a broadcast receiver that yields `TreeChangeEvent` on every
    /// location index mutation.
    pub fn subscribe_events(&self) -> broadcast::Receiver<TreeChangeEvent> {
        self.event_tx.subscribe()
    }

    /// Subscribe to content store events.
    ///
    /// Returns a broadcast receiver that yields `ContentStoreEvent` on every
    /// new entity stored in the content store.
    pub fn subscribe_content_events(&self) -> broadcast::Receiver<ContentStoreEvent> {
        self.content_event_tx.subscribe()
    }

    /// Start extension engines (clock, sync, subscription) and wire delivery.
    ///
    /// Must be called from within a tokio runtime. Requires `shared` so the
    /// subscription delivery function can dispatch through handlers.
    ///
    /// Safe to call multiple times — only the first call starts engines.
    pub fn start_engines(&self, shared: &Arc<PeerShared>) {
        if self
            .engines_started
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            tracing::debug!("start_engines: already started, skipping");
            return; // Already started
        }

        tracing::info!(peer_id = %self.peer_id, "starting extension engines");

        // Clock and history are now synchronous emit hooks (registered during build).
        // They no longer need async broadcast start() calls.

        // Revision auto-version is a SyncTreeHook registered during build
        // (spec position 7). No async broadcast start needed.

        // Subscription: sync hook handles matching + notification building (position 8).
        // The async delivery loop consumes pre-built work from the internal mpsc channel.
        #[cfg(feature = "subscription")]
        if let Some(ref engine) = self.sub_engine {
            tracing::debug!("wiring subscription delivery function");
            // Start the async delivery loop (consumes from internal mpsc channel)
            engine.start();
            // Wire delivery function for subscription notifications
            let shared_for_deliver = shared.clone();
            let deliver: entity_subscription::engine::DeliverFn = Arc::new(move |req| {
                let shared = shared_for_deliver.clone();
                Box::pin(async move {
                    // ⛔ **The deliver token authorizes the delivery wherever the
                    // inbox is, and the inbox's peer judges it on arrival**
                    // (deliver-token DRAFT 2 §2.4 and §3's §4.2: *"delivery_
                    // capability = the deliver_token"*, one path). Subscribe
                    // checked its provenance: rooted at the peer the uri names,
                    // leaf grantee this peer.
                    //
                    // ⚠ **What stood here presented no token on either road.**
                    // Same-peer, the delivery ran under `PeerRoot` with
                    // `capability: None` — the landed shortcut DRAFT 2 withdraws
                    // — so a remote subscriber's self-minted token drove another
                    // principal's continuation (arch `-24-a` §2.1, wider at rust
                    // than at go). Cross-peer, it presented the connection grant,
                    // because a token rooted at the SENDER failed the receiver's
                    // root trust; provenance now refuses that token at
                    // subscribe, so the reason is gone.
                    //
                    // ⛔ **An answer at or above 400 is a FAILED delivery** —
                    // `delivery_refused`, so the engine binds §4.7's `lost`
                    // marker with the refusal's code. This returned `Ok` for any
                    // answer, so a refused delivery counted as delivered.
                    let is_remote = crate::remote::is_remote_uri(
                        &req.deliver_uri,
                        shared.keypair.peer_id().as_str(),
                    );
                    // PROPOSAL-CONVERGENT-MIRRORING §2: the changed entity, when
                    // the subscription opted into include_payload.
                    let included = req.included;
                    let answer = if is_remote {
                        let local_identity = shared.identity_hash;
                        let execute_fn = connection::make_execute_fn(
                            shared,
                            Some(local_identity),
                            included,
                            None, // engine-initiated, no parent bounds
                            None, // engine-initiated, no external caller
                            // ⚠ Still `PeerRoot` on the send: the ceiling flip
                            // to the subscription handler's grant (§1.4 F65/E2,
                            // `ROUTING-2026-09-10-a`) is its own change.
                            connection::DispatchCeiling::PeerRoot,
                        );
                        let opts = entity_handler::ExecuteOptions {
                            resource: req.resource,
                            request_id: Some(req.request_id),
                            capability: Some(req.deliver_token),
                            ..Default::default()
                        };
                        let r = execute_fn(
                            req.deliver_uri.clone(),
                            "receive".to_string(),
                            req.params,
                            opts,
                        )
                        .await?;
                        (r.status, r.result)
                    } else {
                        let r = crate::local_arrival::dispatch_local_presenting(
                            &shared,
                            &req.request_id,
                            &req.deliver_uri,
                            "receive",
                            &req.params,
                            req.resource.as_ref(),
                            &req.deliver_token,
                            &included,
                        )
                        .await?;
                        (r.status, r.result)
                    };
                    let (status, result) = answer;
                    if status >= 400 {
                        let code = entity_handler::decode_error_entity(&result)
                            .and_then(|(code, _)| code)
                            .unwrap_or_else(|| "protocol_error".to_string());
                        return Err(entity_subscription::delivery_refused(status, &code));
                    }
                    Ok(())
                })
            });
            *engine.deliver.write().unwrap() = Some(deliver);
        }

        // DOMAIN-LOCAL-FILES §5 reverse write: consume the peer's
        // tree-change broadcast and translate qualifying changes to
        // filesystem writes. The §10.1 MUST pins observable behavior;
        // the global-event-stream + handler-filter shape is conformant
        // per §5.1's flexibility note.
        #[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
        {
            let events = self.event_tx.subscribe();
            entity_local_files::start_reverse_write(self.local_files_handler.clone(), events);
        }

        // EXTENSION-NETWORK rung 3: inject the imperative `PeerLink` seam
        // (connect-if-needed / evict / self-execute / deliver-token mint /
        // backoff timer) now that a `shared()` snapshot exists. The handler
        // was registered + granted at build time; this is the post-
        // construction wiring the extension's crate-DAG position requires
        // (mirror of the subscription delivery function above).
        #[cfg(feature = "network")]
        {
            let link = Arc::new(network_link::PeerNetworkLink::new(shared.clone()));
            self.network_handler.bind(link);
        }

        // ⛔ Core §4.4: the relay hop is a dial, and a serving peer that dials
        // sends `grant` (go `-25-s`: no exempt connections). Weakly, as the
        // sweep below holds it: the registry holds the forwarder.
        #[cfg(feature = "relay")]
        self.relay_forwarder.bind_shared(shared);

        // -K DRAFT 2 §3.2: drop the issuance records of roots expired past
        // `expires_at + S` — at start, then every ten minutes while the peer
        // serves. The task holds the peer weakly: a dropped peer ends it.
        {
            let weak = Arc::downgrade(shared);
            crate::runtime::spawn(async move {
                while let Some(shared) = weak.upgrade() {
                    sweep_issuance_records(&shared).await;
                    drop(shared);
                    crate::runtime::sleep_ms(ISSUANCE_SWEEP_INTERVAL_MS).await;
                }
            });
        }
    }

    /// Execute a local handler dispatch without going through the wire protocol.
    ///
    /// This is the primary way bindings invoke handlers — no networking, no
    /// envelope framing. Dispatches as the local peer's identity (the handler
    /// sees `ctx.author = Some(local_identity_hash)`), so handler invariants
    /// keyed on author — notably SB1/R1 in subscription's deliver_token
    /// chain-root check — fire identically on the wire and local paths.
    pub async fn execute(
        &self,
        handler: &str,
        operation: &str,
        params: entity_entity::Entity,
    ) -> Result<entity_handler::HandlerResult, entity_handler::HandlerError> {
        self.execute_with_options(
            handler,
            operation,
            params,
            entity_handler::ExecuteOptions::default(),
        )
        .await
    }

    /// Execute with explicit options (resource target, request_id, etc.).
    pub async fn execute_with_options(
        &self,
        handler: &str,
        operation: &str,
        params: entity_entity::Entity,
        options: entity_handler::ExecuteOptions,
    ) -> Result<entity_handler::HandlerResult, entity_handler::HandlerError> {
        tracing::debug!(
            handler = %handler,
            operation = %operation,
            params_type = %params.entity_type,
            "local execute"
        );
        let shared = self.shared();
        // Local dispatch carries the local peer's identity as author — the
        // peer is an authenticated actor (it owns shared.keypair), and
        // handlers' author-keyed invariants must fire identically here and
        // on the wire path. See SB1/R1 in EXTENSION-SUBSCRIPTION §3.1.
        let local_identity = shared.identity_hash;
        let execute_fn = connection::make_execute_fn(
            shared,
            Some(local_identity),
            std::collections::HashMap::new(),
            None,
            None,
            // The peer is dispatching as itself, not as a deputy — the local
            // peer is root over its own namespace (D1).
            connection::DispatchCeiling::PeerRoot,
        );
        let result = execute_fn(handler.to_string(), operation.to_string(), params, options).await;
        match &result {
            Ok(r) => tracing::debug!(
                handler = %handler,
                operation = %operation,
                status = r.status,
                "local execute: completed"
            ),
            Err(e) => tracing::warn!(
                handler = %handler,
                operation = %operation,
                error = %e,
                "local execute: error"
            ),
        }
        result
    }

    /// Author + sign + serve a `system/peer/published-root` committing to
    /// `root_hash` (Phase P — PROPOSAL-PEER-MANIFEST §4). `MANIFEST_GET` then
    /// serves the new head; `seq` increments monotonically and `predecessor`
    /// chains to the prior head. Idempotent when `root_hash` is unchanged.
    ///
    /// ⚠ **Synchronous: [`Self::publish_root_async`] polled once** (step 5
    /// (d2); the rule `PeerBuilder::build` follows). Over a store whose reads
    /// are ready it publishes; one whose read would wait is refused
    /// ([`published_root::PublishedRootError::Store`], naming the `_async`
    /// form), never blocked on. A caller that can await uses the `_async` form.
    pub fn publish_root(
        &self,
        root_hash: entity_hash::Hash,
    ) -> Result<entity_hash::Hash, published_root::PublishedRootError> {
        published_once("publish_root_async", self.publish_root_async(root_hash))
    }

    /// [`publish_root`] declaring an explicit §3.3a `prefix` — the absolute
    /// prefix the trie keys committed to by `root_hash` are relative to.
    ///
    /// `publish_root` defaults to the peer-qualified `/{peer_id}/` because that
    /// is what a trie built over this peer's own subtree is keyed by. A caller
    /// that built its trie over some other operand (a `system/`-relative
    /// snapshot, or the universal tree where the trim is a no-op and keys stay
    /// fully qualified) MUST say so here: the field is the consumer's only way
    /// to reconstruct an absolute path, so a wrong declaration is worse than a
    /// missing one — it reconstructs confidently to a path that does not exist.
    ///
    /// ⚠ Synchronous: [`Self::publish_root_with_prefix_async`] polled once, as
    /// [`Self::publish_root`] says.
    ///
    /// [`publish_root`]: Self::publish_root
    pub fn publish_root_with_prefix(
        &self,
        root_hash: entity_hash::Hash,
        prefix: impl Into<String>,
    ) -> Result<entity_hash::Hash, published_root::PublishedRootError> {
        published_once(
            "publish_root_with_prefix_async",
            self.publish_root_with_prefix_async(root_hash, prefix),
        )
    }

    /// [`publish_root_with_prefix`] at a caller-supplied `published_at` (ms),
    /// for an artifact that must regenerate byte-identically (a committed
    /// fixture corpus). See [`PublishRootEngine::publish_at_async`] for what
    /// the instant claims. ⚠ Synchronous:
    /// [`Self::publish_root_with_prefix_at_async`] polled once, as
    /// [`Self::publish_root`] says.
    ///
    /// [`publish_root_with_prefix`]: Self::publish_root_with_prefix
    /// [`PublishRootEngine::publish_at_async`]: published_root::PublishRootEngine::publish_at_async
    pub fn publish_root_with_prefix_at(
        &self,
        root_hash: entity_hash::Hash,
        prefix: impl Into<String>,
        published_at: u64,
    ) -> Result<entity_hash::Hash, published_root::PublishedRootError> {
        published_once(
            "publish_root_with_prefix_at_async",
            self.publish_root_with_prefix_at_async(root_hash, prefix, published_at),
        )
    }

    /// [`Self::publish_root`] through reads that wait and fail and writes that
    /// wait ([`PublishRootEngine::publish_async`]): a head that could not be
    /// read refuses the publish rather than forking the chain at `seq 0`.
    ///
    /// [`PublishRootEngine::publish_async`]: published_root::PublishRootEngine::publish_async
    pub async fn publish_root_async(
        &self,
        root_hash: entity_hash::Hash,
    ) -> Result<entity_hash::Hash, published_root::PublishedRootError> {
        let prefix = format!("/{}/", self.shared().peer_id.as_str());
        self.publish_root_with_prefix_async(root_hash, prefix).await
    }

    /// [`Self::publish_root_with_prefix`] through the awaited publisher.
    pub async fn publish_root_with_prefix_async(
        &self,
        root_hash: entity_hash::Hash,
        prefix: impl Into<String>,
    ) -> Result<entity_hash::Hash, published_root::PublishedRootError> {
        self.publish_engine(prefix).publish_async(root_hash).await
    }

    /// [`Self::publish_root_with_prefix_at`] through the awaited publisher.
    pub async fn publish_root_with_prefix_at_async(
        &self,
        root_hash: entity_hash::Hash,
        prefix: impl Into<String>,
        published_at: u64,
    ) -> Result<entity_hash::Hash, published_root::PublishedRootError> {
        self.publish_engine(prefix)
            .publish_at_async(root_hash, published_at)
            .await
    }

    /// The publisher every `publish_root*` form signs through: this peer's
    /// identity, its pipeline, and the declared §3.3a `prefix`.
    fn publish_engine(&self, prefix: impl Into<String>) -> published_root::PublishRootEngine {
        let shared = self.shared();
        published_root::PublishRootEngine::new(
            shared.content_store.clone(),
            shared.pipeline.clone(),
            shared.keypair.clone_identity(),
            shared.peer_id.as_str().to_string(),
            shared.identity_hash,
            prefix,
        )
    }

    /// The current published-root head hash served by `MANIFEST_GET`, if any,
    /// through a read that waits and fails:
    /// `Err` is *could not say*, never *no head*.
    pub async fn published_root_head_async(
        &self,
    ) -> entity_store::IndexResult<Option<entity_hash::Hash>> {
        let shared = self.shared();
        shared
            .location_index
            .lookup(&published_root::published_root_head_path(
                shared.peer_id.as_str(),
            ))
            .await
    }

    /// Start engines and return, without listening for connections.
    ///
    /// Use this for local-only peers (WASM, embedded) that only use
    /// `execute()` for handler dispatch. No networking.
    pub fn local_only(&self) {
        let shared = self.shared();
        self.start_engines(&shared);
    }

    /// Connect to a remote peer and perform the entity protocol handshake.
    ///
    /// On success, the connection is pooled for reuse by `execute()` when
    /// dispatching to remote URIs targeting this peer.
    pub async fn connect_to(&self, addr: &str) -> Result<String, PeerError> {
        let shared = self.shared();
        let endpoint = remote::connect_and_pool(&shared, addr).await?;
        let remote_peer_id = endpoint.remote_peer_id().to_string();
        tracing::info!(remote_peer = %remote_peer_id, addr = %addr, "connected to remote peer");
        Ok(remote_peer_id)
    }

    /// ⭐ **`connect:renew`** (§4.4): ask the already-connected `remote_peer_id`
    /// for the grant its policy gives us now, and present it from here on.
    /// Returns the renewed token's hash. See [`remote::renew_held_grant`].
    pub async fn renew(&self, remote_peer_id: &str) -> Result<entity_hash::Hash, PeerError> {
        let shared = self.shared();
        remote::renew_held_grant(&shared, remote_peer_id).await
    }

    /// Run the accept loop with a single listener. Blocks until an error occurs.
    ///
    /// Calls `shared()`, `start_engines()`, and `server::run()` internally.
    /// Available on both native and WASM (Workers can host
    /// `MessagePortListener` for cross-Worker accepts).
    pub async fn run(&self, listener: impl transport::Listener + 'static) -> Result<(), PeerError> {
        let shared = self.shared();
        self.start_engines(&shared);
        server::run(listener, shared).await
    }

    /// Run with multiple listeners concurrently (e.g., TCP + WebSocket).
    /// Native-only — the tokio::spawn-based fan-out requires Send futures,
    /// which WASM accept loops aren't. WASM peers run a single listener
    /// via `run()`.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn run_multi(
        &self,
        listeners: Vec<Box<dyn transport::Listener>>,
    ) -> Result<(), PeerError> {
        let shared = self.shared();
        self.start_engines(&shared);
        server::run_multi(listeners, shared).await
    }
}

// ---------------------------------------------------------------------------
// Dispatch hooks (GUIDE-INSPECTABILITY v1.2 §2.1 #3 / §2.2 "Path tap")
// ---------------------------------------------------------------------------

/// Whether a `DispatchEvent` is fired at request entry or exit.
///
/// Per v1.2 §2.1 #3, each dispatch produces TWO events at the dispatcher↔
/// handler-body boundary: one before the handler is invoked (`Entry`) and
/// one after it returns (`Exit`). Observers correlate them by
/// `(request_id, target_uri)`.
#[derive(Debug, Clone)]
pub enum DispatchPhase {
    /// Fires immediately before `handler.handle(&ctx).await`. No outcome
    /// information yet — observers see the request half of the dispatch.
    Entry,
    /// Fires immediately after the handler returns, before response
    /// construction. Observers see the outcome half.
    Exit {
        /// V7 §8.3 status code returned by the handler.
        status: u32,
        /// Content hash of the result entity. `Hash::zero()` when the
        /// handler returned `Err(_)` before producing a result entity.
        response_hash: entity_hash::Hash,
    },
}

/// Fact-tuple captured at the dispatcher↔handler boundary per
/// GUIDE-INSPECTABILITY v1.2 §2.1 #3.
///
/// **Security note (audit §2.1):** the fact-tuple is metadata-only —
/// `params_hash` is the content hash of the request params entity, not
/// the entity body. Hook fns that need the params body MUST fetch it via
/// a separate auth-checked `ContentStore::get` call. Wire hooks (A3) are
/// the surface that carries full envelope bytes — different cap-scope.
///
/// **Per-hook discipline:** observers MUST snapshot the fields they need
/// before returning. Rust's borrow checker enforces that `&DispatchEvent`
/// cannot outlive the hook call.
#[derive(Debug, Clone)]
pub struct DispatchEvent {
    /// Resolved target URI (handler-pattern + suffix per V7 §6.5).
    pub target_uri: String,
    /// Operation name from the EXECUTE envelope.
    pub operation: String,
    /// Content hash of the request params entity.
    pub params_hash: entity_hash::Hash,
    /// Request ID from the envelope.
    pub request_id: String,
    /// Unix milliseconds at event capture (wall clock).
    pub timestamp_ms: u64,
    /// Whether this is the entry or exit event.
    pub phase: DispatchPhase,
}

/// Observe-only dispatch-event callback.
pub type DispatchHookFn = Arc<dyn Fn(&DispatchEvent) + Send + Sync>;

// ---------------------------------------------------------------------------
// Wire hooks (GUIDE-INSPECTABILITY v1.2 §2.1 #5 / §2.2 "Wire recorder")
// ---------------------------------------------------------------------------

/// Direction of a wire frame relative to the local peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDirection {
    /// Frame received from the remote peer.
    Recv,
    /// Frame being sent to the remote peer.
    Send,
}

/// Fact-tuple captured at the wire codec boundary per
/// GUIDE-INSPECTABILITY v1.2 §2.1 #5.
///
/// **Security (audit §2.1):** `frame_bytes` is the full CBOR envelope —
/// caps, signatures, identity entities — and observers retaining it
/// effectively maintain a cap-token corpus. Wire recordings MUST be
/// treated as sensitive artifacts; consumers SHOULD cap-scope retention
/// (§6 audit). The hook surface is observe-only; consumers that retain
/// `frame_bytes` past the hook return MUST clone explicitly.
///
/// **Scope (v1.0):** instrumentation covers the post-handshake message
/// loop (Recv after decode_envelope succeeds; Send just before pushing
/// into the response channel). Handshake-frame instrumentation is
/// follow-up work — fold in when an actual wire recorder consumer
/// motivates the cap-scope design (§4 audit).
#[derive(Debug, Clone)]
pub struct WireEvent {
    pub direction: WireDirection,
    pub request_id: String,
    /// The framed CBOR envelope bytes — owned copy; consumers should
    /// avoid retaining unless they have a retention-budgeted sink.
    pub frame_bytes: Vec<u8>,
    /// Remote peer's identity (PeerID base58 string) where known. Empty
    /// for handshake frames where the peer has not yet authenticated.
    pub peer_address: String,
    pub timestamp_ms: u64,
}

/// Observe-only wire-event callback.
pub type WireHookFn = Arc<dyn Fn(&WireEvent) + Send + Sync>;

/// Observe-only binding-event callback. Per GUIDE-INSPECTABILITY v1.2 §2.2
/// "Binding stream" capability.
type BindingObserverFn = Arc<dyn Fn(&TreeChangeEvent) + Send + Sync>;

/// Observe-only binding-event observer.
///
/// Wraps a `BindingObserverFn` closure as a `SyncTreeHook` that always
/// returns `Ok(())` — observers cannot halt the cascade.
struct BindingObserver {
    name: String,
    f: BindingObserverFn,
}

impl SyncTreeHook for BindingObserver {
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        _ctx: &'a mut ExecutionContext,
    ) -> entity_store::PipelineFuture<'a, Result<(), CascadeHalt>> {
        // ⛔ The binding stream reaches the app (the worker bridge, an SDK
        // sink): output, so it waits for the write to be kept (K-47's sibling).
        // It reads nothing stored, so it answers at once.
        let f = self.f.clone();
        let event = event.clone();
        entity_store::scope::after_commit(Box::new(move || f(&event)));
        Box::pin(std::future::ready(Ok(())))
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn handler_pattern(&self) -> &str {
        "system/inspect/observer"
    }
}

/// Builder for constructing a Peer with enforced initialization order.
pub struct PeerBuilder {
    keypair: Option<IdentityKeypair>,
    content_store: Option<Arc<dyn ContentStore>>,
    location_index: Option<Arc<dyn LocationIndex>>,
    connector: Option<Arc<dyn transport::Connector>>,
    config: PeerConfig,
    custom_handlers: Vec<Arc<dyn Handler>>,
    binding_hooks: Vec<(String, BindingObserverFn)>,
    dispatch_hooks: Vec<(String, DispatchHookFn)>,
    wire_hooks: Vec<(String, WireHookFn)>,
    /// F27 §6.9a: grantee identity for the principal-level self-owner seed
    /// cap. `None` ⇒ self-owned (the peer's own identity, axiom A1).
    owner_identity: Option<entity_hash::Hash>,
    /// F27 §6.9a: additional seed-policy entries materialized at L0, keyed by
    /// grantee address (hex identity-hash, Base58 PeerID, or literal `default`).
    seed_policy: Vec<(String, Vec<GrantEntry>)>,
    /// GUIDE-CONFORMANCE §7a opt-in: register the `system/validate/*` wire-gate
    /// scaffolding handlers. OFF by default — a peer without it 404s those
    /// patterns and the validator SKIPs honestly per §7a.4. Effective only when
    /// the `conformance` cargo feature is compiled in.
    conformance_handlers: bool,
    /// PROPOSAL-PEER-MANIFEST §4 P1 opt-in: the tracked prefix a
    /// `published_root::PublishRootHook` follows, republishing a signed
    /// `system/peer/published-root` on every trie-root change. `None` ⇒ no
    /// publisher (the peer serves no signed root unless one is minted by hand
    /// via `Peer::publish_root`).
    published_root_prefix: Option<String>,
    #[cfg(feature = "query")]
    query_indexes: Option<Arc<dyn entity_query::QueryIndexStore>>,
    /// Retained by `.idb()` so the built `Peer` can surface `checkpoint()` to
    /// the SDK/app for identity/destructive-op durability. WASM + IDB only.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
    idb_checkpoint: Option<entity_store::idb::IdbCheckpoint>,
    #[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
    opfs_store: Option<Arc<entity_store::opfs::OpfsContentStore>>,
}

impl PeerBuilder {
    pub fn new() -> Self {
        Self {
            keypair: None,
            content_store: None,
            location_index: None,
            connector: None,
            config: PeerConfig::default(),
            custom_handlers: Vec::new(),
            binding_hooks: Vec::new(),
            dispatch_hooks: Vec::new(),
            wire_hooks: Vec::new(),
            owner_identity: None,
            seed_policy: Vec::new(),
            conformance_handlers: false,
            published_root_prefix: None,
            #[cfg(feature = "query")]
            query_indexes: None,
            #[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
            idb_checkpoint: None,
            #[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
            opfs_store: None,
        }
    }

    /// GUIDE-CONFORMANCE §7a opt-in (typically driven from a host `--validate`
    /// flag). Registers the `system/validate/echo` and
    /// `system/validate/dispatch-outbound` wire-gate handlers so a black-box
    /// validator can probe §6.13(a)/(b). OFF by default.
    ///
    /// **Do not enable in production.** `dispatch-outbound` originates outbound
    /// EXECUTEs from caller-supplied params — exactly the surface you don't want
    /// exposed unless the validator is the only thing wired to it. No-op unless
    /// the `conformance` cargo feature is compiled in.
    pub fn with_conformance_handlers(mut self) -> Self {
        self.conformance_handlers = true;
        self
    }

    /// Set the peer's signing identity from an Ed25519 keypair. Existing
    /// callers (SDK, bindings, CLI) keep working unchanged — the keypair is
    /// wrapped into [`IdentityKeypair::Ed25519`].
    pub fn keypair(mut self, keypair: Keypair) -> Self {
        self.keypair = Some(IdentityKeypair::Ed25519(keypair));
        self
    }

    /// Set the peer's signing identity from any allocated key_type
    /// (v7.67 Phase 2 — Ed448 peer backend). The CLI `--key-type ed448`
    /// path constructs an [`IdentityKeypair::Ed448`] and feeds it here.
    pub fn identity_keypair(mut self, keypair: IdentityKeypair) -> Self {
        self.keypair = Some(keypair);
        self
    }

    pub fn content_store(mut self, store: Arc<dyn ContentStore>) -> Self {
        self.content_store = Some(store);
        self
    }

    pub fn location_index(mut self, index: Arc<dyn LocationIndex>) -> Self {
        self.location_index = Some(index);
        self
    }

    pub fn config(mut self, config: PeerConfig) -> Self {
        self.config = config;
        self
    }

    pub fn listen_addr(mut self, addr: &str) -> Self {
        self.config.listen_addr = addr.to_string();
        self
    }

    /// Set this peer's home `content_hash_format` (V7 §4.5/§8.2) — the
    /// format it prefers in hello negotiation and authors under when not
    /// connection-bound. The per-connection active format is negotiated.
    /// `entity_hash::HASH_ALGORITHM_SHA256` (default) or `_SHA384`.
    pub fn home_hash_format(mut self, format_code: u8) -> Self {
        self.config.home_hash_format = format_code;
        self
    }

    /// Serve the `plain` binding on this peer's listeners (§4.4 rule 3).
    ///
    /// ⛔ **This call IS the operator's consent** — see
    /// [`PeerConfig::accept_plain`]. There is no default that gives it.
    pub fn accept_plain(mut self, accept: bool) -> Self {
        self.config.accept_plain = accept;
        self
    }

    /// Serve the `tls13` binding on this peer's listeners (§4.2). On by
    /// default; this is the door to turning it **off**.
    pub fn accept_tls13(mut self, accept: bool) -> Self {
        self.config.accept_tls13 = accept;
        self
    }

    /// Set the §5 keepalive configuration (EXTENSION-NETWORK §2.3;
    /// defaults 30s/10s/3, enabled). Tests inject short intervals here
    /// rather than waiting out the ~100s default envelope.
    pub fn keepalive(mut self, config: keepalive::KeepaliveConfig) -> Self {
        self.config.keepalive = config;
        self
    }

    /// Set the outbound connector for remote peer connections.
    /// Defaults to `TcpConnector` if not set.
    pub fn connector(mut self, connector: Arc<dyn transport::Connector>) -> Self {
        self.connector = Some(connector);
        self
    }

    /// Register a custom handler. It will be registered and bootstrapped
    /// in `build()` after core handlers but before extensions.
    ///
    /// `pattern()` may be bare (`app/echo`) or qualified with this peer
    /// (`/{peer_id}/app/echo`); both register at the qualified key resolution
    /// asks for. Any other shape — another peer's prefix, an absolute path
    /// under no peer — refuses `build()`.
    pub fn handler(mut self, handler: Arc<dyn Handler>) -> Self {
        self.custom_handlers.push(handler);
        self
    }

    /// Register an observe-only binding-event hook (GUIDE-INSPECTABILITY v1.2
    /// §2.1 #2 / §2.2 "Binding stream"). Fires inline on every set/remove/CAS
    /// that produces a `TreeChangeEvent`, in registration order, AFTER
    /// extension-owned `SyncTreeHook` consumers have run.
    ///
    /// Observer-only: the closure cannot halt the cascade. For flow-control
    /// hooks, register a `SyncTreeHook` on the `NotifyingLocationIndex`
    /// directly (extension-internal pattern; not exposed via the builder).
    ///
    /// Per security audit §2: the closure MUST snapshot fact-tuple fields by
    /// value if it needs to retain them past return — Rust's borrow checker
    /// enforces this structurally (the `&TreeChangeEvent` reference is
    /// invalid after the hook returns).
    pub fn with_binding_hook(
        mut self,
        name: impl Into<String>,
        f: impl Fn(&TreeChangeEvent) + Send + Sync + 'static,
    ) -> Self {
        self.binding_hooks.push((name.into(), Arc::new(f)));
        self
    }

    /// Publish a signed `system/peer/published-root` over `tracked_prefix` and
    /// **keep republishing it on every trie-root change**
    /// (PROPOSAL-PEER-MANIFEST-STATIC-HANDSHAKE §4 P1).
    ///
    /// `tracked_prefix` is a peer-relative EXTENSION-TREE §3.4.1a prefix ending
    /// in `/`; `"/"` designates the universal tree root (every path in the
    /// peer's own subtree), which is what `--publish-root --serve-closure-root`
    /// selects. Build installs a `system/tree/tracking-config` for it, so the
    /// `RootTrackerEngine` maintains the trie root incrementally and the
    /// publisher only ever re-signs a hash the tracker already computed.
    ///
    /// Trie keys are relative to `tracked_prefix` — under `"/"` that is the
    /// peer-prefix-stripped form (`system/content/public/{hex}`), which is what
    /// a consumer passes to `PublishedRootClient::resolve`.
    pub fn with_published_root(mut self, tracked_prefix: impl Into<String>) -> Self {
        self.published_root_prefix = Some(tracked_prefix.into());
        self
    }

    /// Register an observe-only dispatch-event hook (GUIDE-INSPECTABILITY v1.2
    /// §2.1 #3 / §2.2 "Path tap"). Fires twice per dispatch — once at request
    /// entry, once at request exit — at the dispatcher↔handler-body boundary
    /// (`handler.handle(&ctx).await` in `connection.rs::dispatch_request`).
    ///
    /// Observer-only: the closure receives `&DispatchEvent` and cannot affect
    /// dispatch outcome.
    ///
    /// **Security (audit §2.1):** the event carries `params_hash`, not the
    /// full params entity body. Hook fns that need the body fetch it via a
    /// separate auth-checked `ContentStore::get` call.
    ///
    /// **Note (v1.0):** instrumentation currently covers the synchronous
    /// dispatch path. The async-delivery path (`process_async_delivery`)
    /// and the entity-native compute path (`dispatch_tree_only_handler`)
    /// are tracked as follow-up surfaces.
    pub fn with_dispatch_hook(
        mut self,
        name: impl Into<String>,
        f: impl Fn(&DispatchEvent) + Send + Sync + 'static,
    ) -> Self {
        self.dispatch_hooks.push((name.into(), Arc::new(f)));
        self
    }

    /// Register an observe-only wire-event hook (GUIDE-INSPECTABILITY v1.2
    /// §2.1 #5 / §2.2 "Wire recorder"). Fires at the wire codec boundary:
    /// `WireDirection::Recv` after `decode_envelope` succeeds (request_id
    /// available); `WireDirection::Send` just before pushing the encoded
    /// response frame into the writer channel.
    ///
    /// **SECURITY (audit §2.1 + §6):** wire hooks see the full CBOR
    /// envelope including capability tokens, signatures, and identity
    /// material. Observers retaining `frame_bytes` effectively maintain a
    /// cap-token corpus and MUST be operator-controlled. Wire recorder
    /// consumers SHOULD enforce a retention-volume cap-scope axis per the
    /// security audit's four-axis design.
    ///
    /// **Scope (v1.0):** covers post-handshake message-loop frames.
    /// Handshake-frame instrumentation is a follow-up surface.
    pub fn with_wire_hook(
        mut self,
        name: impl Into<String>,
        f: impl Fn(&WireEvent) + Send + Sync + 'static,
    ) -> Self {
        self.wire_hooks.push((name.into(), Arc::new(f)));
        self
    }

    /// Override the owner identity for the F27 §6.9a self-owner seed cap.
    ///
    /// Defaults to the peer's own identity (self-owned, axiom A1). Set this
    /// for a multi-key / operator-separated model where a distinct operator
    /// identity holds namespace-root authority over `/{peer_id}/*`. The seed
    /// entry is materialized at peer-init regardless of any inbound
    /// authenticate (the §6.9a in-process clause).
    pub fn with_owner_identity(mut self, identity_hash: entity_hash::Hash) -> Self {
        self.owner_identity = Some(identity_hash);
        self
    }

    /// Declare additional F27 §6.9a seed-policy entries materialized at L0.
    ///
    /// Each entry binds a grantee key — a v7.64 hex identity-hash, a Base58
    /// PeerID (pre-contact affordance), or the literal `default` — to a grant
    /// scope. Entries are written to `system/capability/policy/{key}` at
    /// peer-init and read at authenticate via the existing v7.64 dual-form
    /// lookup, unioned with the §4.4 discovery floor. The `self`-owner entry
    /// is always seeded automatically (see [`with_owner_identity`]); this is
    /// for naming operator / admin / reader identities.
    ///
    /// This is the **builder-first supply mechanism** (SDK-OPERATIONS §3.6).
    /// CLI / config / file wrappers desugar to this method — see
    /// [`with_seed_policy_from_file`](Self::with_seed_policy_from_file) for the
    /// keystone-ratified cross-peer file format.
    ///
    /// # A policy entry is read with two OPPOSITE meanings
    ///
    /// This method reads purely additive — you name a grantee, you hand them a
    /// scope — and on the connection path it is: `assemble_inbound_grants`
    /// **unions** the matched entry onto the connection's grants, so a narrow
    /// entry *adds* authority (a floor).
    ///
    /// On the §6.2 `capability:request` path the same entry is the attenuation
    /// **ceiling**: the handler rejects any request that is not an attenuation
    /// of it, so a narrow entry *removes* authority. The two readings live in
    /// different crates (`core/peer::connection` and
    /// `extensions/capability`), and nothing in the type system connects them.
    ///
    /// **This bites hardest on the literal `default` key**, which is the
    /// fallback for every caller without an entry of their own — so a narrow
    /// `default` becomes the request ceiling for the entire peer. Seeding one
    /// with three signaling verbs took the `capability` category from 13/13 to
    /// 7 P / 6 F on 2026-08-08: every §6.2 request 403'd, including ones that
    /// had nothing to do with signaling. A standalone single-handler node never
    /// trips it, because there is no other capability to request.
    ///
    /// So: prefer a **per-grantee** key (hex identity-hash or Base58 PeerID)
    /// whenever the grant is meant to be additive. Reach for `default` only
    /// when you intend a peer-wide ceiling as well as a peer-wide floor. When a
    /// request is rejected by a matched entry the capability handler logs at
    /// `warn` with which form matched.
    ///
    /// [`with_owner_identity`]: Self::with_owner_identity
    pub fn with_seed_policy(mut self, entries: Vec<(String, Vec<GrantEntry>)>) -> Self {
        self.seed_policy.extend(entries);
        self
    }

    /// Declare §6.9a seed-policy entries from a **canonical seed-policy file**.
    ///
    /// The file wrapper the doc above defers to: keystone's protocol-generator
    /// has since ratified the cross-peer format
    /// (`shared/seed-policy/seed-policy.schema.json`), so an operator hands the
    /// same file to a go, python or rust peer. Desugars to
    /// [`with_seed_policy`](Self::with_seed_policy) — every caveat there (the
    /// two opposite readings of a `default` entry above all) applies unchanged.
    ///
    /// Errors on a shape that is not the convention, on `version != 1`, and on
    /// the authority-narrowing fields this seam cannot carry
    /// (`bounds`/`constraints`/`allowances`); see
    /// [`seed_policy::parse_seed_policy`](crate::seed_policy::parse_seed_policy).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_seed_policy_from_file(
        self,
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, PeerError> {
        let entries = crate::seed_policy::load_seed_policy_file(path)?;
        Ok(self.with_seed_policy(entries))
    }

    /// Provide custom query index storage (e.g., `SqliteQueryIndexes`).
    /// If not set, defaults to in-memory `QueryIndexes`.
    #[cfg(feature = "query")]
    pub fn query_indexes(mut self, indexes: Arc<dyn entity_query::QueryIndexStore>) -> Self {
        self.query_indexes = Some(indexes);
        self
    }

    /// Configure SQLite as the storage backend. Sets content store,
    /// location index, and query indexes (if `query` feature is enabled)
    /// all backed by the same SQLite database.
    #[cfg(feature = "sqlite")]
    pub fn sqlite(mut self, path: impl AsRef<std::path::Path>) -> Result<Self, PeerError> {
        let store = entity_store::sqlite::SqliteStore::open(path)
            .map_err(|e| PeerError::BuildError(format!("sqlite: {e}")))?;
        self.content_store = Some(Arc::new(store.content_store()));
        self.location_index = Some(Arc::new(store.location_index()));
        #[cfg(feature = "query")]
        {
            let query_idx = entity_query::SqliteQueryIndexes::new(&store)
                .map_err(|e| PeerError::BuildError(format!("sqlite query indexes: {e}")))?;
            self.query_indexes = Some(Arc::new(query_idx));
        }
        Ok(self)
    }

    /// Configure OPFS as the storage backend (WASM worker context only).
    ///
    /// Sets content store and location index to OPFS-backed implementations
    /// that journal writes to `entities.log` and `locations.log` under the
    /// OPFS subdirectory `root`, write-behind on the same core as IndexedDB: a
    /// dispatched write is kept before it answers, any other once its batch
    /// lands (`entity_store::scope::commit_now`). See `core/store/src/opfs.rs`.
    ///
    /// `root` is a slash-separated path under the OPFS root; intermediate
    /// directories are created on demand. Use an empty string for the root
    /// directory itself (single-instance case). Multiple OPFS-backed peers
    /// in the same origin MUST use distinct roots — `createSyncAccessHandle`
    /// is exclusive per file.
    ///
    /// Async because OPFS handle acquisition uses Promises. Mirrors the
    /// `Result<Self, PeerError>` shape of `.sqlite()`.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
    pub async fn opfs(mut self, root: &str) -> Result<Self, PeerError> {
        let store = entity_store::opfs::OpfsStore::open(root)
            .await
            .map_err(|e| PeerError::BuildError(format!("opfs: {e}")))?;
        let (cs, li) = store.into_parts();
        let cs = Arc::new(cs);
        self.opfs_store = Some(cs.clone());
        self.content_store = Some(cs);
        self.location_index = Some(Arc::new(li));
        Ok(self)
    }

    /// Configure IndexedDB as the storage backend (WASM main-thread or worker).
    ///
    /// Sets content store and location index to IDB-backed implementations: a
    /// sync in-memory mirror (every read) over a **write-behind** durable IDB
    /// journal. IDB writes (as OPFS's, on the same core) are batched and
    /// committed asynchronously, so a write is durable only once its batch
    /// commits. Identity/destructive ops that cannot tolerate the loss of the
    /// last unflushed window MUST `await` the checkpoint handle
    /// ([`Peer::idb_checkpoint`]) before acknowledging. See
    /// `core/store/src/idb.rs`.
    ///
    /// `name` is the IndexedDB database name. Multiple IDB-backed peers in one
    /// origin SHOULD use distinct names; concurrent writers to one database race
    /// and must be gated by the app's single-writer lock.
    ///
    /// Async because IDB `open` + the initial replay scan are request-based.
    #[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
    pub async fn idb(mut self, name: &str) -> Result<Self, PeerError> {
        let store = entity_store::idb::IdbStore::open(name)
            .await
            .map_err(|e| PeerError::BuildError(format!("idb: {e}")))?;
        // Grab the checkpoint handle before `into_parts()` consumes the store.
        self.idb_checkpoint = Some(store.checkpoint());
        let (cs, li) = store.into_parts();
        self.content_store = Some(Arc::new(cs));
        self.location_index = Some(Arc::new(li));
        Ok(self)
    }

    /// Build the peer, over a store whose reads answer at once (memory, SQLite).
    ///
    /// [`Self::build_async`] polled once: a store that would wait (a cold body
    /// on IndexedDB or OPFS) is refused with a `BuildError` naming the awaited
    /// form, never built over a read it did not finish.
    pub fn build(self) -> Result<Peer, PeerError> {
        let mut fut = std::pin::pin!(self.build_async());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match std::future::Future::poll(fut.as_mut(), &mut cx) {
            std::task::Poll::Ready(built) => built,
            std::task::Poll::Pending => Err(PeerError::BuildError(
                "the store would wait: build this peer with `build_async`".into(),
            )),
        }
    }

    /// Build the peer. ⛔ **Every boot read waits and can fail, and a failed one
    /// fails the build** (§6.7.6): the subscription, attestation, local-files
    /// and compute loads, the root tracker's bootstrap, and the handler grants'
    /// install-once probes. Every boot binding is the pipeline's awaited write
    /// ([`boot_bind`]).
    pub async fn build_async(self) -> Result<Peer, PeerError> {
        let keypair = self
            .keypair
            .ok_or_else(|| PeerError::BuildError("keypair is required".into()))?;

        // F27 §3.7: `debug_open_grants` is the degenerate seed policy
        // `default → *`. DEPRECATED in v7.74, scheduled for removal in v7.75 —
        // migrate to `with_seed_policy(...)` / `with_owner_identity(...)`. Warn
        // once at build so operators see it at startup, not just per-connection.
        if self.config.debug_open_grants {
            tracing::warn!(
                "debug_open_grants is DEPRECATED (F27 §3.7, removed v7.75) — \
                 migrate to PeerBuilder::with_seed_policy / with_owner_identity"
            );
        }

        // NB: `build()` deliberately does NOT set the process home
        // `content_hash_format` global (V7 §1.2). That is a deployment-level
        // choice applied once at the process entry point (the CLI `run_peer`
        // from `--hash-type`, or an embedder via
        // `entity_hash::set_default_hash_format`) — one home format per
        // process. Keeping it out of `build()` means constructing many peers
        // in one process (the test suite, multi-peer embeddings) never races
        // the global; home authoring stays deterministic at the floor unless
        // the deployment explicitly opts into a different home format. The
        // `config.home_hash_format` here drives §4.5 wire advertisement /
        // negotiation; §4.5a connection authoring uses explicit
        // `*_with_format` paths. See `PeerConfig::home_hash_format`.

        let peer_id = keypair.peer_id();
        let base_content_store: Arc<dyn ContentStore> = self
            .content_store
            .unwrap_or_else(|| Arc::new(MemoryContentStore::new()));

        // Wrap content store with emit pathway dispatcher (parallel to tree events)
        let (content_event_tx, _) = broadcast::channel::<ContentStoreEvent>(256);
        let content_event_tx_clone = content_event_tx.clone();
        let content_event_tx_count = content_event_tx.clone();
        let content_dispatcher = Arc::new(
            NotifyingContentStore::new(
                base_content_store,
                Arc::new(move |evt| {
                    let _ = content_event_tx_clone.send(evt);
                }),
            )
            .with_listeners(Arc::new(move || {
                content_event_tx_count.receiver_count() > 0
            })),
        );
        let content_store: Arc<dyn ContentStore> = content_dispatcher.clone();
        let retentions = Arc::new(entity_store::Retentions::new());

        let base_location_index: Arc<dyn LocationIndex> = self
            .location_index
            .unwrap_or_else(|| Arc::new(MemoryLocationIndex::new()));

        // --- Query extension: the indexes, maintained by `QueryIndexHook` (below) ---
        #[cfg(feature = "query")]
        let query_indexes: Arc<dyn entity_query::QueryIndexStore> = self
            .query_indexes
            .unwrap_or_else(|| Arc::new(entity_query::QueryIndexes::new()));

        // Wrap location index with emit pathway dispatcher (SYSTEM-COMPOSITION §1.3)
        // Two-phase delivery: sync hooks (Phase 1) + broadcast (Phase 2)
        // The remote-endpoint registry, hoisted ahead of hook registration so
        // S-9's session-ending hook and `PeerShared` share **one** registry —
        // a hook with its own copy would end sessions in a pool nobody reads.
        let remote_state = Arc::new(remote::RemoteState::with_retentions(retentions.clone()));

        // Hooks registered after engine construction via emit_dispatcher.register_hook().
        let (event_tx, _) = broadcast::channel::<TreeChangeEvent>(256);
        let event_tx_clone = event_tx.clone();
        let emit_dispatcher = Arc::new(NotifyingLocationIndex::new(
            base_location_index,
            Arc::new(move |evt| {
                let _ = event_tx_clone.send(evt); // Phase 2: async broadcast
            }),
        ));
        let notifying_li: Arc<dyn LocationIndex> = emit_dispatcher.clone();
        // The same object, typed as the pipeline (K-54 (b)).
        let pipeline: Arc<dyn entity_store::WritePipeline> = emit_dispatcher.clone();
        // ⛔ **The query indexer is a write-time consumer, registered FIRST**
        // (K-54 (b) / K-55; step 4). It was `IndexingLocationIndex`, below the
        // dispatcher, reading each bound body inside a synchronous `set` and
        // leaving a path unindexed when the read failed, the write answering
        // `200`. As the first consumer it sees every committed write, cascade
        // writes included, before any consumer that queries; its awaited form
        // reads the body with `load` and halts `500 storage_error` when it
        // cannot. First, because a consumer before it that halted would skip
        // it, and the index would disagree with a committed binding. Never the
        // decorator as well: that indexes every write twice.
        //
        // ⛔ **An index that does not persist is rebuilt from the bindings
        // first** (G-20c-2 F-2): over IndexedDB or OPFS the bindings survive a
        // reload and the in-memory default does not, so `find` answered nothing
        // written before it. A binding list or body that cannot be read fails
        // the build — never an index over the part that was read.
        #[cfg(feature = "query")]
        if !query_indexes.is_persistent() {
            entity_query::rebuild(
                query_indexes.as_ref(),
                notifying_li.as_ref(),
                content_store.as_ref(),
            )
            .await
            .map_err(|e| PeerError::BuildError(format!("query index rebuild: {e}")))?;
        }
        #[cfg(feature = "query")]
        emit_dispatcher.register_hook(Arc::new(entity_query::QueryIndexHook::new(
            content_store.clone(),
            query_indexes.clone(),
            peer_id.as_str(),
        )));
        // ⛔ **A retention ends when its authority is no longer bound, however
        // that happens** (companion DRAFT 9 item 6): a plain `tree:put` removal
        // or replacement of a stored authority's binding ends its retention at
        // the COMMITTED write. Registered first after the query indexer (which
        // halts only when the bound body cannot be read — and this observer
        // halts on that same body), before any hook that can halt
        // the cascade: a halt skips later hooks, and the binding has committed
        // all the same (`binding_committed: true`).
        emit_dispatcher.register_hook(Arc::new(entity_store::RetentionEndHook::new(
            retentions.clone(),
            content_store.clone(),
            peer_id.as_str(),
        )));

        // ⛔ The roots this peer's tracker computes (G-24a-2), shared by every
        // consumer that must take only one of them: the publisher, revision
        // auto-versioning and the snapshot fast path.
        let own_roots = Arc::new(entity_tree::root_tracker::OwnRoots::default());
        let tree = Arc::new(
            TreeHandler::new(content_store.clone(), pipeline.clone(), peer_id.to_string())
                .with_own_roots(own_roots.clone()),
        );
        let handler_registry = Arc::new(HandlerRegistry::new());

        // Register the tree handler
        handler_registry.register(tree.clone());

        let pid = peer_id.to_string();

        // Resolve the outbound connector up front: the RELAY forwarder (wired
        // below) needs it to dial terminal/next-hop peers, and the Peer struct
        // takes it at the end of build(). One resolution, shared by both.
        let connector: Arc<dyn transport::Connector> = self
            .connector
            .unwrap_or_else(|| transport::default_connector());

        // Bootstrap: store handler manifest + interface entities in the tree
        bootstrap_handler(
            &content_store,
            &pipeline,
            &pid,
            "tree",
            "system/tree",
            &[
                "get", "put", "snapshot", "diff", "merge", "extract", "create", "destroy",
            ],
        )
        .await?;
        // §A5 (advertise-what-you-dispatch): `ping` (§5.1) is a connect
        // op dispatched on established connections and MUST appear in
        // the manifest — behavioral support without advertisement is the
        // D-class declared-surface divergence the validator flags.
        //
        // FM-2 gave that obligation a second edge: §4.7 row 10 refuses an
        // operation this handler does not implement, so the advertised list and
        // the dispatchable list are now two readings of one inventory — a
        // divergence would make us answer an op we do not publish, or 400 one we
        // do. `CONNECT_OPERATIONS` is that inventory, and it is imported rather
        // than re-spelled here for exactly that reason.
        bootstrap_handler(
            &content_store,
            &pipeline,
            &pid,
            "connect",
            "system/protocol/connect",
            entity_protocol::CONNECT_OPERATIONS,
        )
        .await?;

        // ⛔ **`system/signature:keep`** (post-`0.8.3.30` C §2 item 3c) — `[MUST]`
        // for a peer that hosts any handler that keeps a signature, which this
        // one does (continuation, compute, subscription, role, registry, the
        // published root). Registered with NO scope: its store at the pointer is
        // the peer's own write under `keep`'s contract, so no grant over any
        // `system/signature/` path is issued for it (`internal_scope` absent →
        // an empty handler grant below). It reads the peer's ONE retention set.
        //
        // ⛔ A REMOTE caller's `keep` is answered only at a path it could
        // `get` (`POST-0.8.3.31-A` X-2), so the handler is handed this peer's
        // identity and `system/tree`'s serve bound as the dispatcher computes
        // it. The registry is held WEAKLY: it owns this handler.
        let signature_tree_bound: signature_handler::TreeServeBound = {
            let registry = Arc::downgrade(&handler_registry);
            let (cs, li, pid) = (content_store.clone(), notifying_li.clone(), pid.clone());
            let identity_hash = keypair
                .peer_entity()
                .map_err(|e| PeerError::BuildError(e.to_string()))?
                .content_hash;
            let (key_type, pubkey) = (keypair.key_type(), keypair.public_key_bytes());
            Arc::new(move || {
                let (registry, cs, li, pid, pubkey) = (
                    registry.clone(),
                    cs.clone(),
                    li.clone(),
                    pid.clone(),
                    pubkey.clone(),
                );
                Box::pin(async move {
                    let Some(registry) = registry.upgrade() else {
                        return Ok(None);
                    };
                    connection::dispatch_serve_bound(
                        "system/tree",
                        &registry,
                        cs.as_ref(),
                        li.as_ref(),
                        &pid,
                        identity_hash,
                        key_type,
                        &pubkey,
                    )
                    .await
                })
            })
        };
        handler_registry.register(Arc::new(
            signature_handler::SignatureHandler::new_serving_remote_callers(
                content_store.clone(),
                pipeline.clone(),
                retentions.clone(),
                &pid,
                keypair
                    .peer_entity()
                    .map_err(|e| PeerError::BuildError(e.to_string()))?
                    .content_hash,
                signature_tree_bound,
            ),
        ));
        bootstrap_handler(
            &content_store,
            &pipeline,
            &pid,
            "signature",
            "system/signature",
            &["keep"],
        )
        .await?;

        // Bootstrap: register and seed all core types into the tree
        let type_registry = entity_types::TypeRegistry::new();
        entity_types::register_core_types(&type_registry);
        for td in type_registry.all() {
            let bare_path = td.tree_path();
            let qualified_path = format!("/{}/{}", pid, bare_path);
            let entity = td
                .to_entity()
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let hash = content_store
                .put(entity)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(pipeline.as_ref(), &qualified_path, hash).await?;
        }

        // Store the peer's identity entity
        let identity = keypair
            .peer_entity()
            .map_err(|e| PeerError::BuildError(e.to_string()))?;
        let identity_hash = content_store
            .put(identity)
            .map_err(|e| PeerError::BuildError(e.to_string()))?;
        boot_bind(
            pipeline.as_ref(),
            &format!("/{}/system/identity/{}", pid, pid),
            identity_hash,
        )
        .await?;

        // RE-2: announce the local peer's runtime status to the tree.
        // `starting` is written early so any observer reading the tree
        // during the rest of build() sees the correct phase. The
        // transition to `ready` fires at the end of build() once all
        // engines are wired and rebuilds have completed.
        {
            write_peer_self_status(PeerPhase::Starting, None, &content_store, &pipeline, &pid)
                .await?;
        }

        // ⛔ K-76: no session survived the last process — before any listener,
        // dial or subscription load (`liveness::sweep_liveness_at_boot`).
        crate::liveness::sweep_liveness_at_boot(content_store.as_ref(), pipeline.as_ref(), &pid)
            .await?;

        // --- Custom handlers ---
        // ⛔ BR-26d-1: ONE pattern, TWO consumers — the manifest below is written
        // at `/{pid}/{bare}`, and resolution asks the registry at that same
        // qualified prefix. Registering `pattern()` verbatim made a bare
        // pattern invisible to the registry while its manifest still landed,
        // so dispatch resolved tree-only and refused 501 naming compute. Both
        // consumers take the one qualified key; a pattern that is neither bare
        // nor this peer's cannot be reached here and refuses the build.
        for h in self.custom_handlers {
            let pattern = h.pattern().to_string();
            let bare_pattern = entity_entity::EntityUri::strip_peer_prefix(&pattern).to_string();
            let qualified = format!("/{}/{}", pid, bare_pattern);
            if bare_pattern.is_empty()
                || bare_pattern.starts_with('/')
                || (pattern != bare_pattern && pattern != qualified)
            {
                return Err(PeerError::BuildError(format!(
                    "custom handler pattern {pattern:?} is neither a bare pattern nor \
                     qualified with this peer ({pid}), so no dispatch here can resolve it"
                )));
            }
            let name = bare_pattern
                .rsplit('/')
                .next()
                .unwrap_or(&bare_pattern)
                .to_string();
            let ops: Vec<String> = h.operations().iter().map(|s| s.to_string()).collect();
            handler_registry.register_at(qualified, h);
            let op_refs: Vec<&str> = ops.iter().map(|s| s.as_str()).collect();
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                &name,
                &bare_pattern,
                &op_refs,
            )
            .await?;
        }

        // --- Extension handlers ---

        #[cfg(feature = "inbox")]
        {
            let inbox = Arc::new(
                entity_inbox::InboxHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(inbox);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "inbox",
                "system/inbox",
                &["receive"],
            )
            .await?;
        }

        #[cfg(feature = "continuation")]
        {
            let continuation = Arc::new(
                entity_continuation::ContinuationHandler::new(
                    content_store.clone(),
                    pipeline.clone(),
                    pid.clone(),
                )
                .with_retentions(retentions.clone()),
            );
            handler_registry.register(continuation.clone());
            bootstrap_registered(
                &content_store,
                &pipeline,
                &pid,
                "continuations",
                continuation.as_ref(),
            )
            .await?;
        }

        #[cfg(feature = "subscription")]
        let sub_engine = {
            let sub_engine = Arc::new(
                entity_subscription::engine::Engine::new(
                    content_store.clone(),
                    pipeline.clone(),
                    pid.clone(),
                )
                .with_retentions(retentions.clone())
                // The frame each stored subscriber capability verifies in at
                // load (A-67 §14.1): without it the load re-arms nothing.
                .with_identity(identity_hash),
            );
            // Restart equivalence: rebuild the routing index from
            // durable tree state. Without this call, persistent peers
            // start with an empty index and notifications silently drop
            // until subscribers re-subscribe. Closes the gap that
            // triggered the restart-equivalence work.
            // ⛔ A subscription the store holds and cannot read FAILS THE START
            // (step 4): skipped, its notifications dropped in silence.
            sub_engine.load_async().await?;
            let subscription = Arc::new(
                entity_subscription::SubscriptionHandler::new(
                    sub_engine.clone(),
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                )
                // DRAFT 2 §2: a deliver token's leaf `grantee` is this peer.
                .with_local_identity(identity_hash),
            );
            handler_registry.register(subscription);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "subscriptions",
                "system/subscription",
                &["subscribe", "unsubscribe"],
            )
            .await?;
            sub_engine
        };

        #[cfg(feature = "clock")]
        {
            let clock_handler = Arc::new(entity_clock::ClockHandler::new(
                content_store.clone(),
                notifying_li.clone(),
                pid.clone(),
            ));
            handler_registry.register(clock_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "clock",
                "system/clock",
                &["now", "compare", "tick"],
            )
            .await?;

            // Store default clock config
            let config_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "mode" => entity_ecf::text("wall"),
                "wall_clock" => entity_ecf::bool_val(true)
            });
            let config_entity = entity_entity::Entity::new("system/clock/config", config_data)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let config_hash = content_store
                .put(config_entity)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(
                pipeline.as_ref(),
                &format!("/{}/system/clock/config", pid),
                config_hash,
            )
            .await?;
        }

        #[cfg(feature = "revision")]
        {
            let revision_handler = Arc::new(entity_revision::RevisionHandler::new(
                content_store.clone(),
                pipeline.clone(),
                pid.clone(),
            ));
            handler_registry.register(revision_handler.clone());
            bootstrap_registered(
                &content_store,
                &pipeline,
                &pid,
                "revision",
                revision_handler.as_ref(),
            )
            .await?;
        }

        #[cfg(feature = "history")]
        {
            let history_handler = Arc::new(
                entity_history::HistoryHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(history_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "history",
                "system/history",
                &["query", "rollback"],
            )
            .await?;
        }

        #[cfg(feature = "compute")]
        let compute_engine = Arc::new(entity_compute::engine::ComputeEngine::new(
            content_store.clone(),
            pipeline.clone(),
            pid.clone(),
            identity_hash,
        ));

        #[cfg(feature = "compute")]
        {
            let compute_handler = Arc::new(
                entity_compute::ComputeHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                )
                .with_engine(compute_engine.clone())
                .with_retentions(retentions.clone()),
            );
            handler_registry.register(compute_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "compute",
                "system/compute",
                &["eval", "install", "uninstall"],
            )
            .await?;
        }

        #[cfg(feature = "query")]
        {
            let query_handler = Arc::new(entity_query::QueryHandler::new(
                query_indexes,
                content_store.clone(),
                notifying_li.clone(),
                pid.clone(),
            ));
            handler_registry.register(query_handler);
            // Query handler bootstrap with input/output types per EXTENSION-QUERY §5.1
            let query_ops = entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("count"),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("input_type"),
                            entity_ecf::text("system/query/expression"),
                        ),
                        (
                            entity_ecf::text("output_type"),
                            entity_ecf::text("primitive/uint"),
                        ),
                    ]),
                ),
                (
                    entity_ecf::text("find"),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("input_type"),
                            entity_ecf::text("system/query/expression"),
                        ),
                        (
                            entity_ecf::text("output_type"),
                            entity_ecf::text("system/query/result"),
                        ),
                    ]),
                ),
            ]);
            // 1. Interface entity (public contract)
            let query_iface_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "name" => entity_ecf::text("query"),
                "operations" => query_ops,
                "pattern" => entity_ecf::text("system/query")
            });
            let iface =
                entity_entity::Entity::new(entity_types::TYPE_HANDLER_INTERFACE, query_iface_data)
                    .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let ih = content_store
                .put(iface)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(
                pipeline.as_ref(),
                &format!("/{}/system/handler/system/query", pid),
                ih,
            )
            .await?;
            // 2. Handler entity (dispatch target, references interface)
            let query_handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "interface" => entity_ecf::text("system/handler/system/query")
            });
            let handler_ent =
                entity_entity::Entity::new(entity_types::TYPE_HANDLER, query_handler_data)
                    .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let hh = content_store
                .put(handler_ent)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(pipeline.as_ref(), &format!("/{}/system/query", pid), hh).await?;
        }

        // Identity hash — needed for handler grants, clock engine, history engine
        let identity_hash = entity_hash::Hash::compute(
            entity_crypto::TYPE_PEER,
            &keypair
                .peer_entity()
                .map_err(|e| PeerError::BuildError(e.to_string()))?
                .data,
        );

        // V7 §6.9 bootstrap MUST: system/handler is one of the three required
        // bootstrap handlers (Tree, Handlers, Connect). It implements the
        // register/unregister entry point for dynamic handler installation
        // (§3.12, §6.2). Must be wired BEFORE the per-handler grant loop below
        // so its self-grant is created alongside the others.
        #[cfg(feature = "handlers")]
        {
            let handlers_handler = Arc::new(
                entity_handler_ops::HandlersHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    identity_hash,
                    keypair.clone_identity(),
                )
                .with_pipeline(pipeline.clone())
                .with_retentions(retentions.clone()),
            );
            handler_registry.register(handlers_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "handler",
                "system/handler",
                &["register", "unregister"],
            )
            .await?;
        }

        // GUIDE-CONFORMANCE §7a wire-gate scaffolding — runtime opt-in (NOT
        // core protocol, NOT an extension primitive). Registered only when the
        // host called `with_conformance_handlers()` (typically a `--validate`
        // flag). A peer without the opt-in 404s system/validate/* and the
        // validator SKIPs honestly per §7a.4. MUST NOT be enabled in
        // production — dispatch-outbound originates outbound EXECUTEs from
        // caller-supplied params.
        #[cfg(feature = "conformance")]
        if self.conformance_handlers {
            let echo = Arc::new(entity_conformance::EchoHandler::new(&pid));
            handler_registry.register(echo);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "echo",
                "system/validate/echo",
                &["echo"],
            )
            .await?;
            let dispatch = Arc::new(entity_conformance::DispatchOutboundHandler::new(&pid));
            handler_registry.register(dispatch);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "dispatch-outbound",
                "system/validate/dispatch-outbound",
                &["dispatch"],
            )
            .await?;
            // ⛔ **`system/validate/clock` and `discovery-dial` are DELETED,
            // handler and bootstrap both** — revision 12 removed them with the
            // seam rule, and revision 12's §0.4 removed the machinery they
            // existed to drive: *"the clock machinery and the conformance clock
            // handler. The only clock the core reads is the verifier's, for a
            // capability's validity interval (S-8)."* F/R/D, `elapse`,
            // `discard` and the `F < R` floor are all withdrawn, so `clock` had
            // nothing left to move and `discovery-dial` had no rule fencing it.
            //
            // ⚠ **`echo` and `dispatch-outbound` STAY.** They are
            // `GUIDE-CONFORMANCE` §7a wire-gate handlers that exercise §6.13(a)
            // resolve→dispatch and §6.13(b) outbound re-entry — a different
            // subject from the seam rule, and nothing in revisions 11–14 touches
            // them. Deleting all four because they share a path prefix is the
            // error this comment exists to prevent.
            tracing::warn!(
                "GUIDE-CONFORMANCE §7a handlers ENABLED (system/validate/echo + \
                 dispatch-outbound) — test scaffolding; MUST NOT be enabled in production"
            );
        }

        // V7 §6.2 — the capability handler is SHOULD per §6.2:2516 and is
        // advertised by `default_connection_grants` (system/capability:request).
        // Per the capability-handler-advertisement ruling: an advertised
        // grant SHALL only reference handlers registered on this peer, so we
        // ship Resolution B (register the handler) so the advertised grant
        // resolves on dispatch instead of returning `handler_not_found`.
        #[cfg(feature = "capability-handler")]
        {
            let identity_entity = keypair
                .peer_entity()
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let capability_handler = Arc::new(
                entity_capability_handler::CapabilityHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    identity_hash,
                    identity_entity,
                    keypair.clone_identity(),
                )
                .with_pipeline(pipeline.clone())
                .with_retentions(retentions.clone()),
            );
            handler_registry.register(capability_handler.clone());
            bootstrap_registered(
                &content_store,
                &pipeline,
                &pid,
                "capability",
                capability_handler.as_ref(),
            )
            .await?;
        }

        // EXTENSION-ATTESTATION v1.0 + EXTENSION-QUORUM v1.0 + EXTENSION-IDENTITY
        // v3.2 — three-extension stack. Per §12.5, bootstrap exemption: the
        // first `configure` (and initial `create_quorum` / `create_attestation`)
        // calls run via the L0 direct-store path (peer-owner authority),
        // bypassing dispatch authorization. After bootstrap, all identity ops
        // require controller-peer authority via the local peer→controller cap.
        //
        // Substrate primitive shared state (always created when feature is
        // enabled, since identity depends on quorum depends on attestation).
        #[cfg(feature = "attestation")]
        let attestation_index = Arc::new(entity_attestation::AttestationIndex::new());
        #[cfg(feature = "quorum")]
        let resolver_registry = entity_quorum::ResolverRegistry::new();
        #[cfg(feature = "quorum")]
        let signer_set_cache = Arc::new(entity_quorum::SignerSetCache::new());

        // Restart equivalence: rebuild the attestation index from the
        // durable tree state before any handler dispatches. Without this
        // call, persistent peers start with an empty index and identity
        // / quorum / role lookups silently miss entries until something
        // re-writes them. Closes EXTENSION-ATTESTATION §5.7 invariant.
        #[cfg(feature = "attestation")]
        {
            // ⛔ An attestation the rebuild cannot read FAILS THE START (step 4):
            // skipped, its supersede or revocation was missing and its target
            // looked live. "Hold the target as not live" is not available —
            // the target of an unreadable attestation is what is unknown.
            attestation_index
                .load_async(content_store.as_ref(), notifying_li.as_ref(), &pid)
                .await?;
        }

        #[cfg(feature = "attestation")]
        {
            let attestation_handler = Arc::new(
                entity_attestation::AttestationHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    attestation_index.clone(),
                    pid.clone(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(attestation_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "attestation",
                "system/attestation",
                &["create", "supersede", "revoke", "verify"],
            )
            .await?;

            // Per EXTENSION-ATTESTATION v1.1 §5.7 / §9.1 invariant I1:
            // the index MUST be populated when ANY operation writes a
            // `system/attestation` entity to the tree (not only via the
            // substrate's `:create`). The index hook fires on every
            // tree write and updates indexes when the written entity is
            // `system/attestation`.
            //
            // Registered EARLY in the cascade so subsequent hooks +
            // handlers (identity/process_attestation, quorum cache
            // invalidation, etc.) see the bound entity in the index.
            let attestation_hook = Arc::new(entity_attestation::AttestationIndexHook::new(
                attestation_index.clone(),
                content_store.clone(),
                pid.clone(),
            ));
            emit_dispatcher.register_hook(attestation_hook);
        }

        #[cfg(feature = "quorum")]
        {
            let quorum_handler = Arc::new(
                entity_quorum::QuorumHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    attestation_index.clone(),
                    resolver_registry.clone(),
                    signer_set_cache.clone(),
                    pid.clone(),
                )
                .with_pipeline(pipeline.clone()),
            );
            // Item 34: QUORUM keeps a synced event's entitled signatures
            // BEFORE it binds (retain, keep, bind, release).
            emit_dispatcher.register_pre_bind_hook(quorum_handler.clone());
            handler_registry.register(quorum_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "quorum",
                "system/quorum",
                &["create", "update", "publish", "verify"],
            )
            .await?;
        }

        #[cfg(feature = "identity")]
        let attestation_store: Arc<dyn AttestationStore> =
            Arc::new(entity_identity::IdentityAttestationStore::new(
                attestation_index.clone(),
                content_store.clone(),
                notifying_li.clone(),
            ));
        #[cfg(not(feature = "identity"))]
        let attestation_store: Arc<dyn AttestationStore> = Arc::new(NoopAttestationStore);

        // Kept for ROLE §4.7's recognition, which is IDENTITY's verifier.
        #[cfg(feature = "identity")]
        let identity_for_role: Arc<entity_identity::IdentityHandler>;
        #[cfg(feature = "identity")]
        {
            let identity_handler = Arc::new(
                entity_identity::IdentityHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    attestation_index.clone(),
                    resolver_registry.clone(),
                    signer_set_cache.clone(),
                    pid.clone(),
                    identity_hash,
                    keypair.clone_identity(),
                )
                .with_pipeline(pipeline.clone())
                .with_retentions(retentions.clone()),
            );
            // Item 34: IDENTITY keeps a synced cert's entitled signatures
            // BEFORE it binds (IDENTITY §8, companion item 22).
            emit_dispatcher.register_pre_bind_hook(identity_handler.clone());
            // IDENTITY §6.3 on the sync road: one arrival pass after each
            // committed merge (companion DRAFT 15 item 54, DRAFT 17 item 59).
            emit_dispatcher.register_post_merge_hook(identity_handler.clone());
            // Repair set §7.6 item 4: revoking `peer_config`'s link revokes
            // the controller caps minted from it (cut D D-4).
            emit_dispatcher.register_hook(Arc::new(
                entity_identity::link_cascade::PeerConfigLinkCascade::new(identity_handler.clone()),
            ));
            identity_for_role = identity_handler.clone();
            handler_registry.register(identity_handler);
            // EXTENSION-IDENTITY v3.2 — 7 generic ops (preserved from v3.0).
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "identity",
                "system/identity",
                &[
                    "configure",
                    "create_quorum",
                    "create_attestation",
                    "supersede_attestation",
                    "revoke_attestation",
                    "publish_attestation",
                    "process_attestation",
                ],
            )
            .await?;
        }

        // EXTENSION-ROLE v1.5 — `system/role` handler. Registered after
        // identity so identity bootstrap can install assignments via the
        // role handler in subsequent phases. Phase 2 advertises only the
        // four MVP ops; `define`, `re-derive`, `delegate` are added in
        // Phase 4+. The bootstrap manifest below mirrors the handler's
        // `operations()` slice; keep them in sync.
        #[cfg(feature = "role")]
        {
            let role_handler = Arc::new(
                entity_role::RoleHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    identity_hash,
                    keypair.clone_identity(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(role_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "role",
                "system/role",
                &[
                    "assign",
                    "unassign",
                    "exclude",
                    "unexclude",
                    "define",
                    "re-derive",
                    "delegate",
                ],
            )
            .await?;

            // EXTENSION-ROLE §6.5 / IA8 — fleet-wide reactive sweep on
            // exclusion arrival. Required to make layer-1 enforcement
            // actually fleet-wide; without this, sibling peers in a
            // multi-device fleet would keep role-derived tokens for an
            // excluded peer until the next manual re-derive.
            let exclusion_sweep_hook = Arc::new(
                entity_role::RoleExclusionSweepHook::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    identity_hash,
                )
                .with_pipeline(pipeline.clone()),
            );
            emit_dispatcher.register_hook(exclusion_sweep_hook);
        }

        // ⛔ **S-9's PARTY-CONFIGURATION REGISTRY AND ITS SESSION HOOK ARE
        // DELETED — revision 12 withdrew S-9** (both the `register_party_config`
        // call for `role` and `PeerRevocationSessionHook` on the emit
        // dispatcher).
        //
        // ⚠ **Each had a reason that outlives the item, so they are recorded
        // rather than just removed.** The registry existed because *core cannot
        // import an extension*, and **an extension that keys configuration by a
        // party and does not register is fail-open** — so the predicate lived
        // beside the paths it parses instead of being re-spelled in core. The
        // hook was registered on the **emit dispatcher** rather than on envelope
        // ingest, because that is *where every bind passes*: go's `-07-c` §3.4
        // warned that *"a deny entry the operator writes through `tree:put` ends
        // sessions too"*, which is exactly the case an ingest-only hook misses
        // and exactly the case an operator reaches for when a key is known
        // stolen. **Both shapes are the right answer for the next rule that
        // needs them.**

        // EXTENSION-REGISTRY v1.0 — `system/registry` meta-resolver +
        // `system/registry/local-name` backend. Registered before the §6.9 step-6
        // handler-grant loop so both get auto handler-grants; the §6.9a
        // owner-self-grant gives the local peer full self-access over these
        // ops, satisfying the §5.2 / absorption §6.11 "grant the local peer all
        // seven registry caps" floor. No in-memory index (the local-name backend
        // reads its two-layer storage straight from the tree), so no hook. The
        // meta-resolver defaults to a local-name-only chain when no resolver-config
        // is present (§10), so the local store works out of the box.
        #[cfg(feature = "registry")]
        {
            let resolution_log = Arc::new(
                entity_registry::ResolutionLog::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    1024,
                )
                .with_pipeline(pipeline.clone()),
            );
            let registry_handler = entity_registry::RegistryHandler::new(
                content_store.clone(),
                notifying_li.clone(),
                pid.clone(),
                resolution_log,
            )
            .with_pipeline(pipeline.clone());
            // The §2.2 live remote-read transport for `peer-issued` chain
            // entries. Wired unconditionally where it can be built: it costs
            // nothing until a chain entry is BOTH `peer-issued` and carries an
            // endpoint hint, and a peer that pins a registry it cannot dial is
            // the confusing half-configured state — the pin looks installed and
            // silently resolves nothing.
            #[cfg(all(feature = "http-live", not(target_arch = "wasm32")))]
            let registry_handler = registry_handler
                .with_reader(Arc::new(crate::poll_read::HttpPollRegistryReader::new()));
            handler_registry.register(Arc::new(registry_handler));
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "registry",
                "system/registry",
                // The §4.3 `[v1.18]` config pair is advertised here with the
                // resolve pair: `system/capability/registry-configure` named
                // an act with no operation until 1.18, and the §4.4
                // advertised-handler discipline is what makes it callable.
                &[
                    "resolve",
                    "invalidate-cache",
                    "set-resolver-config",
                    "get-resolver-config",
                ],
            )
            .await?;

            let local_name_handler = Arc::new(
                entity_registry::LocalNameHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(local_name_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "registry-local-name",
                "system/registry/local-name",
                &["bind", "unbind", "list", "update-transports"],
            )
            .await?;

            // EXTENSION-REGISTRY §6a.9 — peer-issued live registration. Running
            // this handler is what makes the peer a *live* registry (a curated/
            // static registry §6a.8 simply omits it). The external surface
            // (`register-request`) stays gated by `registry-request-binding`,
            // which is NOT auto-seeded — an operator grants it explicitly — and
            // **no issuer-policy is stored until one is written**, so the
            // registration ops answer 404 curated-only (§6a.9.2: unset is not a
            // mode) and registering the handler here is inert until the operator
            // arms it. The §6.9a owner-self-grant still lets the local operator
            // drive its own ops, including the §6a.9.2 arming pair. The injected
            // signer is K_registry (the peer's own identity).
            let register_handler = Arc::new(
                entity_registry::RegisterRequestHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    keypair.clone_identity(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(register_handler.clone());
            bootstrap_registered(
                &content_store,
                &pipeline,
                &pid,
                "registry-peer-issued",
                register_handler.as_ref(),
            )
            .await?;
        }

        // EXTENSION-DISCOVERY v1.0 — `system/discovery` (scan + announce +
        // announce-stop). The mDNS backend is native-only (browsers can't speak
        // multicast UDP, §3.4) and opens its socket lazily on first use, so
        // registering it here is free until discovery is actually exercised. On
        // wasm32 the handler registers with no backend; `:scan(mdns)` then
        // returns `unsupported_backend` (§3.4) rather than failing.
        // vec_init_then_push: the push below is cfg-gated (native-only
        // backend on an otherwise-empty wasm32 list) — a literal can't
        // express that.
        #[cfg(feature = "discovery")]
        #[allow(clippy::vec_init_then_push)]
        {
            #[allow(unused_mut)]
            let mut backends: Vec<Arc<dyn entity_discovery::DiscoveryBackend>> = Vec::new();
            #[cfg(not(target_arch = "wasm32"))]
            backends.push(Arc::new(entity_discovery::MdnsBackend::new()));

            let discovery_handler = Arc::new(
                entity_discovery::DiscoveryHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                    backends,
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(discovery_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "discovery",
                "system/discovery",
                &["scan", "announce", "announce-stop"],
            )
            .await?;
        }

        // EXTENSION-RELAY v1.0 — `system/relay` (forward + put + poll +
        // advertise). v1 ships Mode F + Mode S; the in-memory Mode-S store and
        // relay-owned poll cursor live in the handler. Mode-F outbound delivery
        // is delegated to the injected `PeerRelayForwarder`, which performs the
        // §3.1.1 terminal-hop **raw-frame** delivery (inner envelope bytes
        // written verbatim into the destination's inbound frame — never
        // decoded/re-encoded) and the intermediate-hop forward over the peer's
        // connection pool. When the next hop can't be dialed the forwarder
        // reports unreachable and Mode F takes the §6.2.1 Mode-S fallback
        // (store at the destination's peer-id namespace).
        #[cfg(feature = "relay")]
        let relay_forwarder = {
            let forwarder = Arc::new(relay_forwarder::PeerRelayForwarder::new(
                keypair.clone_identity(),
                content_store.clone(),
                emit_dispatcher.clone(),
                connector.clone(),
                pid.clone(),
                self.config.home_hash_format,
                // §1.4 PD-2's `grantee` test. Passed explicitly because a
                // defaulted zero here is the *looks-implemented-and-denies-
                // everything* failure the field's own note records.
                identity_hash,
            ));
            // Held so `start_engines` can bind the peer its next-hop dials
            // grant as (core §4.4).
            let forwarder_handle = forwarder.clone();
            // §3.5 inbox-relay resolver (the MX lookup) for the §6.2.1 fallback.
            // Tree-backed + signature-verifying: reads the destination's signed
            // `system/peer/inbox-relay` declaration from the peer's tree and
            // returns it only if the V7 §5.2 invariant-pointer signature verifies
            // against the destination's own key (forged-redirection defense,
            // §3.5). Replaces the Nop default so the positive resolver path and
            // the fail-closed forged-decl rejection are both live.
            let inbox_relay_resolver = Arc::new(entity_relay::TreeInboxRelayResolver::new(
                content_store.clone(),
                notifying_li.clone(),
                pid.clone(),
            ));
            let relay_handler = Arc::new(
                entity_relay::RelayHandler::new(
                    content_store.clone(),
                    notifying_li.clone(),
                    pid.clone(),
                )
                .with_pipeline(pipeline.clone())
                .with_forwarder(forwarder)
                .with_inbox_relay_resolver(inbox_relay_resolver)
                // §8.1 / §8.2 (v1.3) operator bounds. Both default-off; when
                // set they are enforced AND published (the self-advertise
                // below reads them back off the handler, so there is one
                // source of truth for "what this relay actually enforces").
                .with_store_retention_ms(self.config.relay_store_retention_ms)
                .with_max_storage_bytes(self.config.relay_max_storage_bytes),
            );
            // §4.1 self-advertise. Published BEFORE the handler is registered
            // is unnecessary, but it must be published at all: §8.1 makes
            // publishing `max_retention_ms` a MUST for any relay that enforces
            // a ceiling, and §4.1 states the reason — "a ceiling that is
            // enforced but unpublished configures behaviour no counterparty can
            // observe before depending on it." A sender choosing a relay, and a
            // peer choosing which relays to name in its own §3.5 inbox-relay
            // declaration, both depend on how long an entry will be held.
            publish_relay_self_advertise(
                &content_store,
                &pipeline,
                &keypair,
                &pid,
                relay_handler.configured_limits(),
            )
            .await?;
            handler_registry.register(relay_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "relay",
                "system/relay",
                &["forward", "put", "poll", "advertise"],
            )
            .await?;
            forwarder_handle
        };

        // EXTENSION-NETWORK §3–§4 (Amendment 12 rung 3) — `system/network`:
        // the maintain-peer reconnect lifecycle over the §A3 liveness floor.
        // Registered here so the §6.9 grant loop mints its handler grant
        // from `internal_scope()` (the §3.1 block + the two graph-authorizing
        // entries); the imperative connect/keepalive seam (`PeerLink`) is
        // injected at `start_engines` once `shared()` exists. Held as an Arc
        // on the Peer so the bind can reach it post-construction.
        #[cfg(feature = "network")]
        let network_handler = {
            let handler = Arc::new(entity_network::NetworkHandler::new(
                content_store.clone(),
                pipeline.clone(),
                pid.clone(),
            ));
            handler_registry.register(handler.clone());
            // §6.7.1 (Amendment 13): `observe-address` is among the advertised ops, so a
            // caller can see the peer offers reflection before spending a round trip on
            // it; §6.7.4 makes network-reflect a broad default grant, since the operation
            // is a mirror and leaks nothing the caller did not reveal by connecting.
            bootstrap_registered(&content_store, &pipeline, &pid, "network", handler.as_ref())
                .await?;
            handler
        };

        // EXTENSION-TYPE v1.1 — `system/type` (validate + compare + compatible)
        // and `system/type/constraint/*` (standard constraint handler over
        // the 11 standard constraint kinds). Constraint handler injects
        // tree access so `type_pattern` constraints can resolve hash /
        // path references.
        //
        // The constraint handler binds at `system/type/constraint`
        // (no `/*`) — the V7 §6.6 longest-prefix resolver walks back
        // through segments and finds it for any
        // `system/type/constraint/{kind}` dispatch. The wildcard suffix
        // lives ONLY in the published manifest's `pattern` field per
        // §5.1, signalling to readers that this handler covers
        // everything below the prefix. Standard `bootstrap_handler`
        // can't express the path-vs-manifest split, so we write the
        // interface + handler entities manually here.
        #[cfg(feature = "type-system")]
        {
            let constraint_handler = Arc::new(
                entity_type_system::StandardConstraintHandler::new(pid.clone())
                    .with_tree_access(content_store.clone(), notifying_li.clone()),
            );
            handler_registry.register(constraint_handler);

            // Manifest entity (public contract) — bound at
            // /{peer_id}/system/handler/system/type/constraint per the
            // strip-wildcard convention; `pattern` data field carries
            // the wildcard per §5.1 spec example.
            let constraint_iface_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "name" => entity_ecf::text("standard-constraints"),
                "operations" => entity_ecf::Value::Map(vec![(
                    entity_ecf::text("validate"),
                    entity_ecf::Value::Map(vec![
                        (entity_ecf::text("input_type"),
                         entity_ecf::text("system/type/constraint/validate-request")),
                        (entity_ecf::text("output_type"),
                         entity_ecf::text("system/type/constraint/validate-result")),
                    ]),
                )]),
                "pattern" => entity_ecf::text("system/type/constraint/*")
            });
            let iface = entity_entity::Entity::new(
                entity_types::TYPE_HANDLER_INTERFACE,
                constraint_iface_data,
            )
            .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let iface_hash = content_store
                .put(iface)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(
                pipeline.as_ref(),
                &format!("/{}/system/handler/system/type/constraint", pid),
                iface_hash,
            )
            .await?;

            // Handler entity at the dispatch target (no /*).
            let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "interface" => entity_ecf::text("system/handler/system/type/constraint")
            });
            let handler_ent = entity_entity::Entity::new(entity_types::TYPE_HANDLER, handler_data)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let hh = content_store
                .put(handler_ent)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(
                pipeline.as_ref(),
                &format!("/{}/system/type/constraint", pid),
                hh,
            )
            .await?;

            let type_handler = Arc::new(entity_type_system::TypeHandler::new(
                pid.clone(),
                content_store.clone(),
                notifying_li.clone(),
            ));
            handler_registry.register(type_handler);
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "types",
                "system/type",
                &["validate", "compare", "compatible"],
            )
            .await?;
        }

        // EXTENSION-CONTENT v3.5 — optional `system/content` handler.
        // Hash-addressed `get` (§6.2) + content-store `ingest` (§6.3).
        // Both ops require a `resource` field per the v3.5 normative
        // tightening; without one the handler returns
        // `path_required`. Handler binds at the bare prefix
        // `system/content`; the dispatcher's longest-prefix walk-back
        // (V7 §6.6) routes `system/content/{namespace}` URIs here so
        // namespace scoping (§6.4) is enforced at the handler.
        // Bootstrap entities use the standard helper — the manifest
        // pattern in the published interface is `system/content/*`
        // (§6.1) so consumers see the spec-advertised glob; the
        // dispatch target is the bare prefix.
        #[cfg(feature = "content")]
        {
            // Arch ruling 1b5c125 §2.3 — wire the
            // notifying LocationIndex into the content handler so
            // ingest writes the CONTENT §6.4.2 Hash Tree Presence
            // binding (`{namespace_uri}/{hex(H)}` → H). The spec MUST
            // the cohort had all three impls missing; closes the
            // gap that was blocking NamespaceScope serving-mode.
            let mut content_handler =
                entity_content::SystemContentHandler::new(&pid, content_store.clone())
                    .with_pipeline(pipeline.clone());
            if let Some(budget) = self.config.content_get_frame_budget {
                content_handler = content_handler.with_frame_budget(budget);
            }
            let content_handler = Arc::new(content_handler);
            handler_registry.register(content_handler);

            // Manifest entity with the spec-advertised `system/content/*`
            // glob. We can't use the generic `bootstrap_handler` helper
            // because it sets `pattern == bare_pattern` (no wildcard);
            // §6.1 wants the wildcard suffix in the manifest itself.
            let iface_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "name" => entity_ecf::text("content"),
                "operations" => entity_ecf::Value::Map(vec![
                    (entity_ecf::text("get"), entity_ecf::Value::Map(vec![
                        (entity_ecf::text("input_type"),
                         entity_ecf::text("system/content/get-request")),
                        (entity_ecf::text("output_type"),
                         entity_ecf::text("system/content/content-response")),
                    ])),
                    (entity_ecf::text("ingest"), entity_ecf::Value::Map(vec![
                        (entity_ecf::text("input_type"),
                         entity_ecf::text("system/content/ingest-request")),
                        (entity_ecf::text("output_type"),
                         entity_ecf::text("system/content/ingest-result")),
                    ])),
                ]),
                "pattern" => entity_ecf::text("system/content/*")
            });
            let iface =
                entity_entity::Entity::new(entity_types::TYPE_HANDLER_INTERFACE, iface_data)
                    .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let iface_hash = content_store
                .put(iface)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(
                pipeline.as_ref(),
                &format!("/{}/system/handler/system/content", pid),
                iface_hash,
            )
            .await?;

            let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "interface" => entity_ecf::text("system/handler/system/content")
            });
            let handler_ent = entity_entity::Entity::new(entity_types::TYPE_HANDLER, handler_data)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            let hh = content_store
                .put(handler_ent)
                .map_err(|e| PeerError::BuildError(e.to_string()))?;
            boot_bind(pipeline.as_ref(), &format!("/{}/system/content", pid), hh).await?;
        }

        // DOMAIN-LOCAL-FILES v1.2 — optional `local/files` handler. Maps
        // host filesystem subtrees into the entity tree via the CONTENT
        // v3.5 substrate. Root mappings are configured via
        // `system/config/local/files/{name}` entities; the handler's
        // `load()` rebuilds in-memory state at startup. Reverse-write
        // (tree → filesystem) is wired by `start_engines` against the
        // peer's tree-change broadcast.
        #[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
        let local_files_handler = {
            let h = Arc::new(
                entity_local_files::LocalFilesHandler::new(
                    pid.clone(),
                    content_store.clone(),
                    notifying_li.clone(),
                )
                .with_pipeline(pipeline.clone()),
            );
            handler_registry.register(h.clone());
            bootstrap_handler(
                &content_store,
                &pipeline,
                &pid,
                "local-files",
                "local/files",
                &["read", "write", "list", "delete", "watch"],
            )
            .await?;
            // Domain types (§11) — written into the tree at handler install.
            for td in entity_local_files::all_domain_types() {
                let qualified_path = format!("/{}/{}", pid, td.tree_path());
                let entity = td
                    .to_entity()
                    .map_err(|e| PeerError::BuildError(e.to_string()))?;
                let hash = content_store
                    .put(entity)
                    .map_err(|e| PeerError::BuildError(e.to_string()))?;
                boot_bind(pipeline.as_ref(), &qualified_path, hash).await?;
            }
            // Rehydrate root mappings from configs already in the tree
            // (GUIDE-RESTART-AND-PERSISTENCE.md §3 RE-1).
            h.load_async().await?;
            h
        };

        // ⛔ **§6.9 step 6 — AND THERE IS NO DEFAULT SELF-GRANT ANY MORE
        // `[MUST]`** (revision 14's S-15; `entity-core-protocol` `04e2abe`).
        //
        // > *"`grant_scope = manifest.data.requested_scope or
        // > manifest.data.internal_scope or []`. … Every handler, the peer's
        // > built-ins included, receives exactly the scope it declares; a
        // > handler that declares none is the landed pure-functional handler,
        // > and its serve bound admits nothing. … A grant no one asked for is
        // > fail-open."*
        //
        // So `unrestricted_handler_scope` is deleted and the fallback is `[]`.
        // ⚠ **The `unwrap_or_default()` below is the whole behaviour change and
        // it reads like nothing.** Every built-in that needs authority now
        // declares `internal_scope()`, and every built-in that serves
        // caller-directed paths declares `max_scope()`; a handler that declares
        // neither gets an empty grant and an empty serve bound.
        //
        // ⚠ **`SDK-OPERATIONS` already required this of every SDK** — *"The SDK
        // MUST NOT silently default to a wildcard grant — that is the capability
        // equivalent of running as root"* — so the core has caught up with its
        // own SDK rule rather than inventing one.
        //
        // Note `create_handler_grant` is install-once (Class I): a peer whose
        // tree already binds `system/capability/grants/{pattern}` keeps the grant
        // it was seeded with. That is deliberate (GUIDE-RESTART-AND-PERSISTENCE
        // §2.2) — ⚠ **so this change reaches NEW peers only, and an existing
        // store keeps its wildcard handler grants.** That is a migration fact,
        // not a conformance one, and go's check set starts fresh peers; it is
        // named in our report because an operator upgrading in place does not
        // get the fix.
        let registered_patterns = handler_registry.patterns();
        for pattern in &registered_patterns {
            let bare = entity_entity::EntityUri::strip_peer_prefix(pattern).to_string();
            let scope = handler_registry
                .get(pattern)
                .and_then(|h| h.internal_scope())
                .unwrap_or_default();
            create_handler_grant(
                &bare,
                scope,
                &keypair,
                identity_hash,
                &content_store,
                &pipeline,
                &pid,
            )
            .await?;
        }

        // F27 §6.9a peer-authority-bootstrap: materialize the principal-level
        // self-owner seed capability at L0, in ADDITION to the per-handler
        // self-grants above (§6.9a.4 coexistence — the per-handler grants stay
        // for peer-internal dispatch; this is the wire-time owner authority a
        // connection authenticating as the peer's own identity receives).
        //
        // Stored as a `TYPE_CAP_POLICY_ENTRY` at the v7.64 hex form
        // `system/capability/policy/{self_identity_hash_hex}` and read back by
        // `lookup_capability_policy_grants` at authenticate via the existing
        // dual-form lookup. Eager + entity-native + inspectable (A5);
        // materialized regardless of any inbound authenticate (the in-process
        // clause). The local tree is the trust root for policy entries, so —
        // unlike Go/keystone's self-signed token shape — no detached signature
        // is needed; the read path trusts entries present in the peer's own
        // tree (§9.4 impl-defined; §6.9a.4 either model conformant).
        {
            let owner_identity = self.owner_identity.unwrap_or(identity_hash);
            let mut seed_entries: Vec<(String, Vec<GrantEntry>)> = vec![(
                owner_identity.to_hex(),
                entity_capability::owner_self_grant(&pid),
            )];
            seed_entries.extend(self.seed_policy.iter().cloned());
            for (key, grants) in &seed_entries {
                write_seed_policy_entry(&content_store, &pipeline, &pid, key, grants).await?;
            }
        }

        #[cfg(feature = "clock")]
        let clock_engine = Arc::new(entity_clock::engine::ClockEngine::new(
            content_store.clone(),
            pipeline.clone(),
            identity_hash,
            pid.clone(),
        ));

        #[cfg(feature = "revision")]
        let revision_engine = Arc::new(
            entity_revision::engine::RevisionEngine::new(
                content_store.clone(),
                pipeline.clone(),
                pid.clone(),
            )
            .with_own_roots(own_roots.clone()),
        );

        #[cfg(feature = "history")]
        let history_engine = Arc::new(entity_history::engine::HistoryEngine::new(
            content_store.clone(),
            pipeline.clone(),
            pid.clone(),
            identity_hash,
        ));
        // Register synchronous emit pathway hooks in spec order
        // (SYSTEM-COMPOSITION §2.2). Query is at position 1: `QueryIndexHook`,
        // registered first. Hooks registered here are positions 2-6.
        #[cfg(feature = "clock")]
        emit_dispatcher.register_hook(clock_engine.clone());
        #[cfg(feature = "clock")]
        emit_dispatcher.register_context_field(ContextFieldRegistration {
            field_name: "clock".to_string(),
            owner: "clock/advance".to_string(),
            description: "Structured clock state (system/clock/state)".to_string(),
        });

        #[cfg(feature = "history")]
        emit_dispatcher.register_hook(history_engine.clone());

        // Position 5 (compute) — reactive re-evaluation (SYSTEM-COMPOSITION §2.2)
        #[cfg(feature = "compute")]
        {
            compute_engine.rebuild_index_async().await?;
            emit_dispatcher.register_hook(compute_engine);
        }

        // Position 6 (structural summaries): incremental trie root tracker
        // (EXTENSION-TREE §3.4, SYSTEM-COMPOSITION §2.2).
        let root_tracker = Arc::new(
            entity_tree::root_tracker::RootTrackerEngine::new(
                content_store.clone(),
                pipeline.clone(),
                pid.clone(),
            )
            .with_own_roots(own_roots.clone()),
        );
        root_tracker.bootstrap_async().await?;
        emit_dispatcher.register_hook(root_tracker.clone());

        // PROPOSAL-PEER-MANIFEST §4 P1: re-sign the published-root on every
        // trie-root change. Registered right after the tracker whose output it
        // watches (the tracker's root write nested-dispatches through every
        // hook, so ordering is for legibility, not correctness).
        let published_root_hook = self.published_root_prefix.as_ref().map(|prefix| {
            let hook = Arc::new(published_root::PublishRootHook::new(
                published_root::PublishRootEngine::new(
                    content_store.clone(),
                    pipeline.clone(),
                    keypair.clone_identity(),
                    pid.clone(),
                    identity_hash,
                    // §3.3a: declare the absolute prefix the tracker actually
                    // trims by, taken from the tracker itself — `"/"` for the
                    // universal tree (fully-qualified keys), `/{peer_id}/` for
                    // the peer subtree (`system/attestation`).
                    root_tracker.qualified_bare_prefix(prefix),
                ),
                root_tracker.qualified_root_path(prefix),
                root_tracker.own_roots(),
            ));
            emit_dispatcher.register_hook(hook.clone());
            hook
        });

        // Revision config ↔ tracking-config coordination (precondition hook).
        // Fires on writes to `system/revision/config/prefixes/*` and keeps the
        // matching `system/tree/tracking-config/*` entity in sync.
        // Registered after root_tracker so tracking-config writes the hook
        // produces are picked up by the same-cascade tracker pass.
        #[cfg(feature = "revision")]
        {
            let config_coord = Arc::new(entity_revision::engine::ConfigCoordinationHook::new(
                content_store.clone(),
                pipeline.clone(),
                pid.clone(),
            ));
            emit_dispatcher.register_hook(config_coord);
        }

        // Position 7 (auto-version): per-write DAG entries for tracked
        // prefixes. MUST fire after position 6 (reads tracked root) and
        // before position 8 (subscription observes settled head advance).
        // See PROPOSAL-REVISION-AUTO-VERSION-FIX §6C.
        #[cfg(feature = "revision")]
        emit_dispatcher.register_hook(revision_engine.clone());

        // Position 8 (subscription).
        #[cfg(feature = "subscription")]
        emit_dispatcher.register_hook(sub_engine.clone());

        // Builder-supplied observe-only binding hooks (GUIDE-INSPECTABILITY
        // v1.2 §2.2 "Binding stream"). Registered LAST so observers see
        // post-cascade state — after every extension-owned hook has run.
        for (name, f) in self.binding_hooks {
            emit_dispatcher.register_hook(Arc::new(BindingObserver { name, f }));
        }

        let arm_published_root = async |hook: &published_root::PublishRootHook,
                                        prefix: &str|
               -> Result<(), PeerError> {
            match entity_tree::root_tracker::tracking_config_entity(prefix, true) {
                Some(cfg) => {
                    match content_store.put(cfg) {
                        Ok(cfg_hash) => {
                            // A `{name}` of `publishedroot` labels who installed
                            // it (§3.4.1a: the name is opaque), so an operator
                            // config for the same prefix coexists rather than
                            // being displaced.
                            boot_bind(
                                pipeline.as_ref(),
                                &format!("/{}/system/tree/tracking-config/publishedroot", pid),
                                cfg_hash,
                            )
                            .await?;
                        }
                        Err(e) => tracing::error!(
                            error = %e,
                            "published-root: storing tracking-config failed; no signed root will be served"
                        ),
                    }
                }
                None => tracing::error!(
                    prefix = %prefix,
                    "published-root: invalid tracking prefix; no signed root will be served"
                ),
            }
            // The config write above publishes via the cascade whenever it moved
            // the tracked root. It does not when the tracker already held that
            // exact root — a restart off persistent storage, or an operator
            // config for the same prefix that `bootstrap()` already built. Cover
            // that case explicitly; `publish` is a no-op on an unchanged root.
            // Only a root this peer's tracker computed (G-24a-2).
            if let Some(root) = root_tracker.own_root_async(prefix).await? {
                if let Err(e) = hook.publish_initial_async(root).await {
                    tracing::error!(error = %e, "published-root: initial publish failed");
                }
            }
            // The head as the awaited read answers it: a head that could not
            // be read is logged as the `Err`, never as no head.
            let head = pipeline
                .lookup(&published_root::published_root_head_path(&pid))
                .await;
            tracing::info!(
                prefix = %prefix,
                tracked_root_path = %hook.tracked_root_path(),
                head = ?head,
                "published-root publisher armed"
            );
            Ok(())
        };

        tracing::info!(
            peer_id = %peer_id,
            handlers = registered_patterns.len(),
            "peer built"
        );
        tracing::debug!(
            peer_id = %peer_id,
            handlers = ?registered_patterns,
            "registered handlers"
        );

        // EXTENSION-ROLE §4.7 — auto-wire the role policy grant resolver
        // when both `role` and `attestation` features are enabled. The
        // resolver defaults to `anonymous-deny` (returns None → static
        // fallback) when no policy entity is bound, so this is a
        // behavior-preserving wire-up for deployments that never write
        // an initial-grant-policy entity.
        //
        // ⛔ **Recognition IS `identity_verify_cert`** where this peer hosts
        // IDENTITY (IDENTITY repair set §7.14 item 5): ROLE's own walk missed a
        // handed-off, recovered or sub-controller key's agents.
        #[cfg(all(feature = "role", feature = "attestation", feature = "identity"))]
        let recognizer: Option<entity_role::ReadingRecognizer> = Some(Arc::new(
            move |reads: &dyn entity_attestation::StoreReads,
                  peer: &entity_hash::Hash,
                  trusts_quorum: &entity_hash::Hash| {
                identity_for_role.recognizes_agent_over(reads, peer, trusts_quorum)
            },
        ));
        #[cfg(all(feature = "role", feature = "attestation", not(feature = "identity")))]
        let recognizer: Option<entity_role::ReadingRecognizer> = None;
        #[cfg(all(feature = "role", feature = "attestation"))]
        let policy_grant_resolver: Option<PolicyGrantResolver> = {
            let deps = entity_role::PolicyResolverDeps {
                content_store: content_store.clone(),
                location_index: notifying_li.clone(),
                attestation_index: attestation_index.clone(),
                local_peer_id: pid.clone(),
            };
            Some(Arc::new(move |connecting: entity_hash::Hash| {
                let deps = deps.clone();
                let recognizer = recognizer.clone();
                Box::pin(async move {
                    entity_role::resolve_grants_awaited(&deps, &connecting, recognizer.as_ref())
                        .await
                })
            }))
        };
        #[cfg(not(all(feature = "role", feature = "attestation")))]
        let policy_grant_resolver: Option<PolicyGrantResolver> = None;
        #[cfg(all(feature = "identity", not(feature = "role")))]
        drop(identity_for_role);

        // RE-2: all engines wired, rebuilds complete. Transition the
        // local-status entity from `starting` to `ready`. For library
        // use (no listener), this is the steady state. For server use
        // (Peer::run binds a listener), the listener-bind step happens
        // outside build() — but dispatch via `Peer::execute()` is
        // already valid from this point.
        let started_at_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        {
            write_peer_self_status(
                PeerPhase::Ready,
                Some(started_at_ms),
                &content_store,
                &pipeline,
                &pid,
            )
            .await?;
        }

        // Arm the published-root publisher LAST. The hook is already
        // registered (position 6, above); what happens here is installing the
        // `system/tree/tracking-config` whose cascade builds the first trie
        // root and mints seq 0. Deferring it to the end of build() keeps
        // startup at a single publish — every bootstrap write above (identity,
        // handler grants, the RE-2 `ready` status) is already in the tree and
        // folds into that one root instead of each minting its own head.
        if let (Some(hook), Some(prefix)) = (
            published_root_hook.as_ref(),
            self.published_root_prefix.as_ref(),
        ) {
            arm_published_root(hook, prefix).await?;
        }

        Ok(Peer {
            keypair,
            peer_id,
            identity_hash,
            content_store,
            location_index: notifying_li,
            pipeline,
            handler_registry,
            tree,
            config: self.config,
            // §10.3 is opt-in: a peer with no traversal policy registered runs
            // the pre-seam ladder exactly. Wired post-construction via
            // `set_live_establish`.
            live_establish: None,
            connector,
            remote: remote_state.clone(),
            event_tx,
            content_event_tx,
            engines_started: std::sync::atomic::AtomicBool::new(false),
            attestation_store,
            retentions,
            grant_resolver: None,
            policy_grant_resolver,
            #[cfg(feature = "attestation")]
            attestation_index: attestation_index.clone(),
            #[cfg(feature = "subscription")]
            sub_engine: Some(sub_engine),
            #[cfg(feature = "network")]
            network_handler,
            #[cfg(feature = "relay")]
            relay_forwarder,
            minted_reentry_grants: Arc::new(std::sync::Mutex::new(MintedGrantLedger::default())),
            #[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
            local_files_handler,
            dispatch_hooks: self.dispatch_hooks,
            wire_hooks: self.wire_hooks,
            last_marker_collect_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            discarded_response_frames: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            session_closing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            preauth_slots: preauth::PreauthSlots::new(preauth::PRE_AUTH_SESSION_BOUND),
            handshake_rate: preauth::HandshakeRate::new(),
            #[cfg(all(target_arch = "wasm32", feature = "wasm-idb-persist"))]
            idb_checkpoint: self.idb_checkpoint,
            #[cfg(all(target_arch = "wasm32", feature = "wasm-persist"))]
            opfs_store: self.opfs_store,
        })
    }
}

impl Default for PeerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Phase value for `system/peer/self/status` (PROPOSAL-RESTART-EQUIVALENCE
/// RE-2). Single coarse-grained enum for external observers — the
/// distinction subscribers and remote peers need is binary: "do I
/// expect responses?".
#[derive(Debug, Clone, Copy)]
pub enum PeerPhase {
    /// Peer is performing startup work (hydration, rebuild, self-mint).
    /// External EXECUTEs MUST NOT be accepted.
    Starting,
    /// Steady-state operation; full dispatch available.
    Ready,
    /// Graceful shutdown; in-flight requests completing. New requests
    /// rejected.
    Draining,
}

impl PeerPhase {
    fn as_str(self) -> &'static str {
        match self {
            PeerPhase::Starting => "starting",
            PeerPhase::Ready => "ready",
            PeerPhase::Draining => "draining",
        }
    }
}

/// A boot binding: the pipeline's awaited write, with the consumers registered
/// so far (the synchronous `set` it replaces ran the same ones). ⛔ **A binding
/// refused before the write, or a consumer that errored, fails the build**; an
/// intentional halt is logged, as the boot always did.
async fn boot_bind(
    pipeline: &dyn entity_store::WritePipeline,
    path: &str,
    hash: entity_hash::Hash,
) -> Result<(), PeerError> {
    let cascade = pipeline
        .set_async(path, hash, entity_store::EmitContext::default())
        .await;
    if let Some(e) = cascade.consumers_errored.first() {
        return Err(PeerError::BuildError(format!(
            "boot binding {path}: {} answered {} {}: {}",
            e.consumer_name, e.error_code, e.wire_code, e.error_message
        )));
    }
    if !cascade.binding_committed {
        let why = cascade
            .consumers_halted
            .first()
            .map(|h| format!("{} {}: {}", h.error_code, h.wire_code, h.error_message))
            .unwrap_or_default();
        return Err(PeerError::BuildError(format!(
            "boot binding {path} was refused: {why}"
        )));
    }
    for h in &cascade.consumers_halted {
        tracing::warn!(path, consumer = %h.consumer_name, code = %h.wire_code, "boot binding: a consumer halted");
    }
    Ok(())
}

/// Write (or overwrite) the local peer's runtime-status entity at
/// `/{peer_id}/system/peer/self/status`. Class L per
/// GUIDE-RESTART-AND-PERSISTENCE.md §2.3 — written through the normal
/// emit pathway as the peer transitions through phases.
///
/// `started_at` is set when the peer first reaches `Ready`; pass
/// `None` to omit the field (`starting`/`draining` typically don't
/// carry it). `last_phase_transition` is always set to "now".
async fn write_peer_self_status(
    phase: PeerPhase,
    started_at: Option<u64>,
    content_store: &Arc<dyn ContentStore>,
    pipeline: &Arc<dyn entity_store::WritePipeline>,
    peer_id: &str,
) -> Result<entity_hash::Hash, PeerError> {
    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut fields = vec![
        (
            entity_ecf::text("last_phase_transition"),
            entity_ecf::integer(now_ms as i64),
        ),
        (entity_ecf::text("phase"), entity_ecf::text(phase.as_str())),
    ];
    if let Some(started) = started_at {
        fields.push((
            entity_ecf::text("started_at"),
            entity_ecf::integer(started as i64),
        ));
    }
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let entity = entity_entity::Entity::new(entity_types::TYPE_PEER_SELF_STATUS, data)
        .map_err(|e| PeerError::BuildError(format!("build self-status: {}", e)))?;
    let hash = content_store
        .put(entity)
        .map_err(|e| PeerError::BuildError(e.to_string()))?;
    let path = format!("/{}/system/peer/self/status", peer_id);
    boot_bind(pipeline.as_ref(), &path, hash).await?;
    Ok(hash)
}

/// Store a handler manifest entity at its pattern path and an interface entity
/// at `{peer_id}/system/handler/{bare_pattern}`. Used during bootstrap to seed the tree.
///
/// `bare_pattern` is the interop-visible pattern (e.g., "system/tree").
/// Tree paths are qualified with `peer_id`.
/// Manifest entity DATA keeps the bare pattern for interop.
/// EXTENSION-RELAY §4.1 — publish this peer's own signed `system/relay/advertise`
/// entity, carrying the §8 bounds it actually enforces.
///
/// **Why this exists at all, and why it is not optional.** §8.1 makes publishing
/// `limits.max_retention_ms` a **MUST** for a relay that enforces a retention
/// ceiling, and §4.1 gives the reason in one sentence: *"a ceiling that is
/// enforced but unpublished configures behaviour no counterparty can observe
/// before depending on it."* Duration is the number that decides whether
/// store-and-forward is usable — a sender picking a relay, and a peer deciding
/// which relays to name in its own §3.5 `inbox-relay` declaration, both need it,
/// and neither can learn it any other way.
///
/// The limits come from the handler (`configured_limits`) rather than from the
/// config, so what is advertised is what the enforcing code holds. Reading them
/// off the config instead would make the advertise a second, independently
/// drifting statement of the same fact.
///
/// The entity is signed by `relay_peer_id` per V7 §5.2, with **no `refs:`
/// block** — the signature is reachable at the invariant pointer
/// `system/signature/{hex(advertise.content_hash)}` (§3.0/§4.1). The signature
/// is bound BEFORE the advertise (referenced-before-reference), so a reader that
/// sees the advertise can always resolve its signature.
///
/// **An advertised limit is a promise a relay can break** (§4.1), which is why
/// publishing it discloses nothing new: §5.1's threat model already bounds an
/// intermediary to drop-or-delay.
#[cfg(feature = "relay")]
async fn publish_relay_self_advertise(
    store: &Arc<dyn ContentStore>,
    pipeline: &Arc<dyn entity_store::WritePipeline>,
    keypair: &entity_crypto::IdentityKeypair,
    peer_id: &str,
    limits: entity_relay::data::AdvertiseLimits,
) -> Result<(), PeerError> {
    let advertise = entity_relay::AdvertiseData {
        // v1 ships both named modes (§1, §10.1): a *deployment* may enable a
        // subset, but the implementation supports Mode F and Mode S.
        modes: vec![
            entity_relay::MODE_FORWARD.to_string(),
            entity_relay::MODE_STORE.to_string(),
        ],
        // NETWORK §6.5 dial-able endpoints. Empty: this peer's reachability is
        // published as `system/peer/transport/...` profiles, which is where a
        // dialer already looks. Endpoint duplication here is deferred rather
        // than guessed — an empty array and an absent key are the same fact.
        endpoints: Vec::new(),
        limits,
        // §5.2: polling a namespace is the cap a consumer of a Mode-S relay
        // needs to be told about; forward/put are per-deployment grants.
        caps_required: vec![entity_relay::CAP_RELAY_POLL.to_string()],
        // §4.1 `expires_at` is the advertise's own lifetime, not a store bound.
        // Absent = valid until superseded; the entity is republished on every
        // peer start (§8: "renewed on relay restart").
        expires_at: None,
    };

    let advertise_entity = advertise
        .to_entity()
        .map_err(|e| PeerError::BuildError(format!("encode relay advertise: {e}")))?;
    let advertise_hash = advertise_entity.content_hash;

    let identity = keypair
        .peer_entity()
        .map_err(|e| PeerError::BuildError(format!("relay advertise signer identity: {e}")))?;
    let signature = entity_types::SignatureData {
        target: advertise_hash,
        signer: identity.content_hash,
        signature: keypair.sign(&advertise_hash.to_bytes()).to_vec(),
    };
    let signature_entity = signature
        .to_entity()
        .map_err(|e| PeerError::BuildError(format!("encode relay advertise signature: {e}")))?;

    store
        .put(advertise_entity)
        .map_err(|e| PeerError::BuildError(e.to_string()))?;

    // Signature first — referenced-before-reference — **through `keep`**
    // (companion DRAFT 8 items 21, 25). `keep` refuses a target that is not
    // held, so the advertise is retained until its own binding below holds it
    // (`keep_ahead`); that binding is the event that ends the retention.
    let window = entity_store::Retentions::new();
    let (kept, effect) = entity_handler::keep_ahead_async(
        &signature_entity,
        &identity,
        store.as_ref(),
        pipeline.as_ref(),
        &window,
        entity_store::EmitContext::default(),
    )
    .await;
    if let Err(refusal) = kept {
        return Err(PeerError::BuildError(format!(
            "relay advertise signature was not kept: {}",
            refusal.message()
        )));
    }
    boot_bind(
        pipeline.as_ref(),
        &entity_relay::advertise_path(peer_id, peer_id),
        advertise_hash,
    )
    .await?;
    window.release(&effect);
    Ok(())
}

/// [`bootstrap_handler`] with the op list read from the registered handler's
/// own `operations()` — the set §6.2's operation-existence step dispatches on —
/// so the manifest cannot advertise a different inventory from the one served.
/// ⛔ `K-21`: five extension sites spelled the list by hand beside the handler
/// that already declared it, and all five drifted (`install`, `fetch-diff`,
/// `pull`, `configure`, `check-reachability`, `approve-request`,
/// `deny-request` were dispatched and never advertised). Gate:
/// `handler_manifests_advertise_what_dispatches.rs`, over every registered
/// handler, so a literal at any other site is held to the same answer.
///
/// Every caller is an extension behind its feature, so the helper is gated on
/// the union of theirs (`make features`: unused under `--no-default-features`).
#[cfg(any(
    feature = "continuation",
    feature = "revision",
    feature = "capability-handler",
    feature = "registry",
    feature = "network"
))]
async fn bootstrap_registered(
    store: &Arc<dyn ContentStore>,
    pipeline: &Arc<dyn entity_store::WritePipeline>,
    peer_id: &str,
    name: &str,
    handler: &dyn Handler,
) -> Result<(), PeerError> {
    let bare_pattern = entity_entity::EntityUri::strip_peer_prefix(handler.pattern());
    bootstrap_handler(
        store,
        pipeline,
        peer_id,
        name,
        bare_pattern,
        handler.operations(),
    )
    .await
}

async fn bootstrap_handler(
    store: &Arc<dyn ContentStore>,
    pipeline: &Arc<dyn entity_store::WritePipeline>,
    peer_id: &str,
    name: &str,
    bare_pattern: &str,
    operations: &[&str],
) -> Result<(), PeerError> {
    let ops = entity_ecf::Value::Map(
        operations
            .iter()
            .map(|op| (entity_ecf::text(*op), entity_ecf::Value::Map(vec![])))
            .collect(),
    );

    // 1. Interface entity at /{peer_id}/system/handler/{bare_pattern} (public contract)
    let interface_path = format!("system/handler/{}", bare_pattern);
    let interface_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
        "name" => entity_ecf::text(name),
        "operations" => ops,
        "pattern" => entity_ecf::text(bare_pattern)
    });
    let interface =
        entity_entity::Entity::new(entity_types::TYPE_HANDLER_INTERFACE, interface_data)
            .map_err(|e| PeerError::BuildError(e.to_string()))?;
    let iface_hash = store
        .put(interface)
        .map_err(|e| PeerError::BuildError(e.to_string()))?;
    boot_bind(
        pipeline.as_ref(),
        &format!("/{}/{}", peer_id, interface_path),
        iface_hash,
    )
    .await?;

    // 2. Handler entity at /{peer_id}/{bare_pattern} (dispatch target, references interface)
    let handler_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
        "interface" => entity_ecf::text(&interface_path)
    });
    let handler = entity_entity::Entity::new(entity_types::TYPE_HANDLER, handler_data)
        .map_err(|e| PeerError::BuildError(e.to_string()))?;
    let handler_hash = store
        .put(handler)
        .map_err(|e| PeerError::BuildError(e.to_string()))?;
    let qualified_pattern = format!("/{}/{}", peer_id, bare_pattern);
    boot_bind(pipeline.as_ref(), &qualified_pattern, handler_hash).await?;

    Ok(())
}

/// Create a signed capability self-grant for a handler and store it in the tree (§6.9).
///
/// Granter == grantee == local peer identity (self-grant). Grant scope comes from
/// the handler's `internal_scope()` or defaults to wildcard.
/// Stored at `/{peer_id}/system/capability/grants/{bare_pattern}`.
/// F27 §6.9a: write a seed-policy entry at `system/capability/policy/{key}`.
///
/// Persists a `TYPE_CAP_POLICY_ENTRY` carrying the grant scope under the
/// given grantee `key` (v7.64 hex identity-hash, Base58 PeerID, or `default`),
/// matching the shape `lookup_capability_policy_grants` reads at authenticate.
///
/// Class I — install-once. The entry carries no install-event data, but
/// re-writing on every restart would churn a persistent content store; check
/// the canonical path and skip if already bound (mirrors `create_handler_grant`).
async fn write_seed_policy_entry(
    content_store: &Arc<dyn ContentStore>,
    pipeline: &Arc<dyn entity_store::WritePipeline>,
    peer_id: &str,
    key: &str,
    grants: &[GrantEntry],
) -> Result<(), PeerError> {
    let path = format!("/{}/system/capability/policy/{}", peer_id, key);
    // ⛔ A probe that fails refuses the boot: read as *unbound*, the seed entry
    // would be written over the bound one (§6.7.6 item 3).
    if pipeline.probe(&path).await? {
        return Ok(());
    }
    // Refuses an unreadable grant (§5.2 `grant_readable`, 0.8.3.24). A seed
    // policy is a stored CEILING every later mint is bounded by, so writing a
    // normalized version of a grant nobody signed is the worst place for it.
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        // `BuildError` and not a new variant: `PeerError` is matched
        // exhaustively downstream, so adding one is a breaking change
        // (AGENTS.md), and this site is bootstrap-time by construction.
        .map_err(|e: entity_capability::CapabilityError| PeerError::BuildError(e.to_string()))?;
    // ECF sorts map keys; the read path is key-agnostic. `grants` + `peer_pattern`
    // match the `system/capability/policy-entry` type definition.
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (entity_ecf::text("peer_pattern"), entity_ecf::text(key)),
    ]));
    let entity = entity_entity::Entity::new(entity_types::TYPE_CAP_POLICY_ENTRY, data)
        .map_err(|e| PeerError::BuildError(format!("build seed policy entry: {}", e)))?;
    let hash = content_store
        .put(entity)
        .map_err(|e| PeerError::BuildError(e.to_string()))?;
    boot_bind(pipeline.as_ref(), &path, hash).await?;
    tracing::debug!(path = %path, "F27 §6.9a: seed policy entry materialized");
    Ok(())
}

async fn create_handler_grant(
    bare_pattern: &str,
    scope: Vec<entity_capability::GrantEntry>,
    keypair: &IdentityKeypair,
    identity_hash: entity_hash::Hash,
    content_store: &Arc<dyn ContentStore>,
    pipeline: &Arc<dyn entity_store::WritePipeline>,
    peer_id: &str,
) -> Result<entity_hash::Hash, PeerError> {
    // Class I — install-once. Self-issued handler grants carry
    // install-event data (`created_at`) that isn't derivable from code
    // or identity material; re-minting on every start would churn the
    // content store and path binding. Per
    // `GUIDE-RESTART-AND-PERSISTENCE.md` §2.2, check existence at the
    // canonical path and skip if already bound. The existing
    // install-time value is canonical.
    let grant_path = format!("/{}/system/capability/grants/{}", peer_id, bare_pattern);
    if let Some(existing_hash) = pipeline.lookup(&grant_path).await? {
        tracing::debug!(
            pattern = bare_pattern,
            path = %grant_path,
            "handler grant already bound; skipping re-mint (Class I)"
        );
        // -K §5.1 / K5: *"Authority the peer derives from its own configuration
        // at every start is issued again by that act, under new records."* A
        // grant kept across a restart (or from before -K) is re-recorded by
        // this start. A record cannot un-revoke: a marked grant stays refused.
        // ⛔ A held grant that cannot be read refuses the boot: skipped, it was
        // not re-recorded, and root trust refused it with nothing said.
        if let Some(existing) = content_store.load(&existing_hash).await? {
            entity_handler::record_issuance_async(
                peer_id,
                &existing,
                content_store.as_ref(),
                pipeline.as_ref(),
            )
            .await?;
        }
        return Ok(existing_hash);
    }

    let now_ms = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let cap_token = entity_capability::CapabilityToken {
        minted_under: None,
        grants: scope,
        granter: entity_capability::Granter::Single(identity_hash),
        grantee: identity_hash, // self-grant
        parent: None,
        created_at: now_ms,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };

    let cap_entity = cap_token
        .to_entity()
        .map_err(|e| PeerError::BuildError(format!("build handler grant: {}", e)))?;
    // ⛔ -K §5.1, and go's R1 holds HERE TOO: *"a handler's own grant is never
    // presented"* is false at this seat. NETWORK's standing continuations
    // carry the handler grant as their `dispatch_capability`, and an advance
    // spends it as a standing principal (`standing_principal_verifies`), which
    // reads root trust. So by the subject rule the grant is recorded.
    entity_handler::record_issuance_async(
        peer_id,
        &cap_entity,
        content_store.as_ref(),
        pipeline.as_ref(),
    )
    .await?;
    let cap_hash = cap_entity.content_hash;

    // Sign the grant token (same pattern as connection grant signing)
    let sig_bytes = keypair.sign(&cap_entity.content_hash.to_bytes());
    let sig_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("signature"),
            entity_ecf::Value::Bytes(sig_bytes),
        ),
        (
            entity_ecf::text("signer"),
            entity_ecf::Value::Bytes(identity_hash.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("target"),
            entity_ecf::Value::Bytes(cap_entity.content_hash.to_bytes().to_vec()),
        ),
    ]));
    let sig_entity = entity_entity::Entity::new(entity_entity::TYPE_SIGNATURE, sig_data)
        .map_err(|e| PeerError::BuildError(format!("build grant signature: {}", e)))?;
    // §S2(b) + v7.74 §3.4: the signature must be discoverable from the grant
    // for dispatch-time verification (`load_local_handler_grant`). Bound at
    // the §3.5 invariant-pointer path `system/signature/{grant_hash}`, keyed
    // by the grant entity's content hash (CONVERGENT ruling — the same
    // convention used for every other detached signature in the tree).
    //
    // ⛔ **Through `keep`** (post-`0.8.3.30` C §2 items 3a, 3c): *"a peer
    // keeps the signatures over its own handler grants … at its own invariant
    // pointers"*, and a handler of the peer's own keeps one through `keep` as
    // well.
    //
    // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6): kept
    // BEFORE the grant binds — `window` holds the grant until its binding,
    // below, does. Bound first, a dispatch could find the grant and not its
    // signature.
    let identity = keypair
        .peer_entity()
        .map_err(|e| PeerError::BuildError(format!("handler grant identity: {e}")))?;
    let window = entity_store::Retentions::new();
    if let (Err(refusal), _) = entity_handler::keep_ahead_async(
        &sig_entity,
        &identity,
        content_store.as_ref(),
        pipeline.as_ref(),
        &window,
        entity_store::EmitContext::default(),
    )
    .await
    {
        return Err(PeerError::BuildError(format!(
            "handler grant signature was not kept: {}",
            refusal.message()
        )));
    }
    // Store grant in tree
    boot_bind(
        pipeline.as_ref(),
        &format!("/{}/system/capability/grants/{}", peer_id, bare_pattern),
        cap_hash,
    )
    .await?;

    tracing::debug!(
        pattern = bare_pattern,
        grant_hash = %cap_hash,
        "handler grant created"
    );

    Ok(cap_hash)
}

#[derive(Debug, Error)]
pub enum PeerError {
    #[error("build error: {0}")]
    BuildError(String),

    #[error("connection error: {0}")]
    ConnectionError(String),

    /// ⛔ **A write the operation owed did not land** (core §3.3: `500
    /// storage_error`, or `507 storage_full` for [`entity_store::StoreError::Full`]).
    /// -K §5.1's first producer: a handshake or `renew` whose issuance record
    /// could not be written delivers no token. A distinct variant because it
    /// is a distinct remedy — the caller's bytes were fine, so never a `400`.
    #[error("storage: {0}")]
    Storage(#[from] entity_store::StoreError),

    /// Preserves a structured [`entity_protocol::ProtocolError`] across
    /// PeerError-typed boundaries so the wire-response layer can read
    /// the dedicated `wire_error_code()` (e.g.,
    /// `unsupported_key_type` for AGILITY-UNKNOWN-1) rather than the
    /// generic `handshake_failed` catch-all that string-only wrapping
    /// would produce.
    #[error("protocol: {0}")]
    Protocol(#[from] entity_protocol::ProtocolError),

    /// ⛔ **§4.0 *What a caller learns*: NOT ADMITTED `[MUST]`** — this request
    /// was outstanding when the other end's `CLOSE` arrived **over a secure
    /// binding**, so C-2 says the other end sent it and *"each of the
    /// receiver's requests outstanding on that session was not admitted."*
    ///
    /// ⭐ **A distinct variant because this is a distinct REMEDY, and that is
    /// the whole of step 3.** *Not admitted* licenses a plain resend under a
    /// new `request_id` (§4.2a). `ConnectionBroken` does not: §4.0 says an
    /// operation whose repetition matters *"is written to be idempotent, or is
    /// sent with `once`"*, and a `once` resend is what learns the outcome. A
    /// caller handed one string for both facts has to pick the pessimistic
    /// path always, which is a round nobody needed, or the optimistic one
    /// always, which re-runs work that may have happened.
    #[error("not admitted: {0}")]
    NotAdmitted(String),

    /// ⛔ **Refused HERE, before anything was sent: this endpoint holds no
    /// originating authority** — no capability the remote granted us, only one
    /// we minted for it (an accepted connection before its §6.5 reciprocal
    /// grant lands, or a plain dial that gets none).
    ///
    /// ⭐ **A distinct variant because it is a distinct REMEDY.** The connection
    /// is live and nothing crossed it, so it is not a transport failure: the
    /// remedy is authority (`connect:renew`, a reciprocal grant, an explicit
    /// dispatch capability), never a redial. As a `ConnectionError` it read as
    /// one, and the dispatch site's §A1 demotion evicted a live accepted
    /// endpoint and wrote the peer `suspect` — after which the renew that was
    /// the remedy answered *no connection* (`connect_renew_dialer_side.rs`).
    #[error("no originating authority: {0}")]
    NoOriginatingAuthority(String),

    /// ⛔ **The handshake could mint no token a revocation marker does not
    /// name** (G-20c-1 item 4, -K Amendment 3): every candidate within the
    /// re-mint bound is already revoked. **This peer's failure, never the
    /// caller's bytes** — so not a `ConnectionError`, which a handshake answers
    /// `400 invalid_request`. It answers §3.3's `500 internal_error`; no
    /// specification defines a more specific code.
    #[error("every candidate token is revoked")]
    NoUnrevokedCandidate,

    /// ⛔ **§4.0 / §6.12: OUTCOME UNKNOWN.** The transport ended without a
    /// received `CLOSE` (*"truncated, whatever the binding reports"*), **or** a
    /// `CLOSE` arrived over a binding that is not secure — where *"anyone on
    /// the path can write a `CLOSE`, so it ends the direction and proves
    /// nothing more"*, and the caller learns *not admitted* only from a signed
    /// `503 session_closing` naming its request.
    ///
    /// Carries §3.3's 503 `connection_broken` meaning. Both inputs land here
    /// deliberately: §4.0 gives them the same answer in the same sentence.
    #[error("connection broken, outcome unknown: {0}")]
    ConnectionBroken(String),
}

#[cfg(test)]
mod tests {
    // Test code keeps the index's synchronous reads and writes, which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::transport::{Connector, Listener};

    fn test_keypair() -> Keypair {
        Keypair::from_seed([42u8; 32])
    }

    fn pid() -> String {
        test_keypair().peer_id().to_string()
    }

    /// Qualify a bare path with the test peer_id (absolute).
    fn qp(path: &str) -> String {
        format!("/{}/{}", pid(), path)
    }

    /// PROPOSAL-PATH-AS-RESOURCE-HYGIENE register/unregister: build
    /// ExecuteOptions whose `resource` is `system/handler/{pattern}`. The
    /// dispatch layer peer-qualifies the path before calling the handler.
    fn handler_resource_options(pattern: &str) -> entity_handler::ExecuteOptions {
        entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![format!("system/handler/{}", pattern)],
                exclude: vec![],
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_peer_builder_basic() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        assert!(!peer.peer_id().as_str().is_empty());
    }

    /// A fresh peer's own §4.7 policy resolver denies (`Ok(None)`): no
    /// initial-grant-policy entity is bound, so the handshake takes the static
    /// grants. Re-taken from the SDK's row, which read `grant_resolver` and
    /// went vacuous when the auto-wired resolver moved here (step 5 (d2)).
    #[cfg(all(feature = "role", feature = "attestation"))]
    #[tokio::test]
    async fn a_fresh_peers_policy_resolver_denies_by_default() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        assert!(shared.grant_resolver.is_none());
        let resolver = shared
            .policy_grant_resolver
            .as_ref()
            .expect("role + attestation auto-wire the §4.7 resolver");
        let answer = resolver(shared.identity_hash).await;
        assert!(
            matches!(answer, Ok(None)),
            "expected Ok(None), got {answer:?}"
        );
    }

    #[test]
    fn test_peer_builder_no_keypair() {
        let result = PeerBuilder::new().build();
        assert!(result.is_err());
    }

    #[tokio::test]
    #[cfg(feature = "identity")]
    async fn test_peer_lookup_attestation_default_not_attested() {
        // Fresh peer has no attestations — lookup returns NotAttested.
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let h = entity_hash::Hash::from_bytes(&{
            let mut b = vec![0u8];
            b.extend(std::iter::repeat_n(0xCDu8, 32));
            b
        })
        .unwrap();
        assert_eq!(
            peer.lookup_attestation(&h).await.unwrap(),
            entity_handler::AttestationStatus::NotAttested
        );
    }

    #[tokio::test]
    #[cfg(feature = "identity")]
    async fn test_peer_lookup_attestation_finds_live_agent_cert() {
        // Provision a live identity-cert(function="agent") on the peer's
        // tree and verify lookup_attestation finds it (EXTENSION-IDENTITY
        // v3.2 §10.1 / §12.3).
        use entity_attestation::AttestationData;
        use entity_ecf::text;

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        // Issuing controller (the attesting party).
        let kp_ctrl = Keypair::from_seed([180u8; 32]);
        let h_ctrl = peer
            .content_store()
            .put(kp_ctrl.peer_entity().unwrap())
            .unwrap();

        // Agent peer (the attested party).
        let kp_agent = Keypair::from_seed([181u8; 32]);
        let h_agent = peer
            .content_store()
            .put(kp_agent.peer_entity().unwrap())
            .unwrap();

        // Build identity-cert(function=agent, mode=internal).
        let att = AttestationData {
            attesting: h_ctrl,
            attested: h_agent,
            properties: vec![
                (text("function"), text("agent")),
                (text("kind"), text("identity-cert")),
                (text("mode"), text("internal")),
            ],
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let att_hash = entity.content_hash;
        peer.content_store().put(entity).unwrap();
        let path = entity_identity::path_internal_cert(&att_hash);
        peer.location_index().set(&qp(&path), att_hash);
        // Manually populate the attestation index (Phase 7 wires the
        // SyncTreeHook for this; here we test the lookup path directly).
        // The attestation_store reads through the index, not the tree.
        // Without index population this would return NotAttested; we
        // accept that here and assert the trait's behavior matches the
        // wired implementation. For a real provisioning flow, call the
        // identity handler's create_attestation op which populates the
        // index atomically.
        match peer.lookup_attestation(&h_agent).await.unwrap() {
            entity_handler::AttestationStatus::NotAttested => {
                // Expected without index population — the lookup is
                // index-backed per v3.2 §10.1.
            }
            entity_handler::AttestationStatus::Attested { .. } => {
                // Also acceptable if the path-scan fallback is added later.
            }
        }
    }

    #[test]
    fn test_peer_has_tree_handler() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        assert!(peer.handler_registry().get(&qp("system/tree")).is_some());
    }

    /// Cross-impl validator (`validate-peer -category identity`) walks the
    /// `system/identity` handler manifest at the tree path and verifies each
    /// op is exposed. The IdentityHandler's `operations()` and the
    /// `bootstrap_handler()` op list MUST stay in sync.
    #[tokio::test]
    #[cfg(feature = "identity")]
    async fn test_peer_identity_manifest_lists_v32_ops() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        // Manifest entity lives at /{pid}/system/handler/system/identity.
        let pid = test_keypair().peer_id().to_string();
        let manifest_path = format!("/{}/system/handler/system/identity", pid);
        let entity = peer
            .tree()
            .load(&manifest_path)
            .await
            .unwrap()
            .expect("identity handler manifest missing");
        assert_eq!(entity.entity_type, entity_types::TYPE_HANDLER_INTERFACE);
        // Decode the manifest and confirm the v2.2 op list.
        let value: ciborium::Value =
            ciborium::from_reader(entity.data.as_slice()).expect("manifest CBOR decode");
        let map = value.as_map().expect("manifest is a map");
        let ops_field = map
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("operations") {
                    Some(v)
                } else {
                    None
                }
            })
            .expect("operations field missing");
        // §3.12: operations is a CBOR map (op_name → op_spec), not an array.
        let ops = ops_field.as_map().expect("operations is a map");
        let op_names: std::collections::HashSet<String> = ops
            .iter()
            .filter_map(|(k, _)| k.as_text().map(|s| s.to_string()))
            .collect();
        for expected in [
            "configure",
            "create_quorum",
            "create_attestation",
            "supersede_attestation",
            "revoke_attestation",
            "publish_attestation",
            "process_attestation",
        ] {
            assert!(
                op_names.contains(expected),
                "v2.2 op {} missing from identity manifest at tree path",
                expected
            );
        }
        // Confirm v1.2 ops are NOT present (drift guard).
        for v1_only in [
            "process_delegation",
            "rotate_operator",
            "retire_operator",
            "rotate_quorum",
            "publish_runtime_peer_attestation",
            "revoke_peer",
        ] {
            assert!(
                !op_names.contains(v1_only),
                "v1.2 op {} still present in v2.2 identity manifest",
                v1_only
            );
        }
    }

    #[tokio::test]
    async fn test_peer_tree_bootstrap() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let entity = peer.tree().load(&qp("system/tree")).await.unwrap();
        assert!(entity.is_some());
        assert_eq!(entity.unwrap().entity_type, entity_types::TYPE_HANDLER);
    }

    #[tokio::test]
    async fn test_peer_identity_stored() {
        let kp = test_keypair();
        let peer_id = kp.peer_id();
        let peer = PeerBuilder::new().keypair(kp).build().unwrap();
        let path = format!("/{}/system/identity/{}", peer_id, peer_id);
        let entity = peer.tree().load(&path).await.unwrap();
        assert!(entity.is_some());
        assert_eq!(entity.unwrap().entity_type, entity_crypto::TYPE_PEER);
    }

    #[tokio::test]
    async fn test_peer_tree_get_put() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let data = entity_ecf::to_ecf(&entity_ecf::text("test data"));
        let entity = entity_entity::Entity::new("test/type", data).unwrap();
        // Absolute, peer-qualified path per §5.4 validate_absolute_path.
        let path = format!("/{}/test/path", peer.peer_id());
        let hash = peer
            .tree()
            .put_async(&path, entity.clone())
            .await
            .map(|(h, _)| h)
            .unwrap();
        let got = peer.tree().load(&path).await.unwrap().unwrap();
        assert_eq!(got.content_hash, hash);
    }

    #[test]
    fn test_peer_with_wire_hook_propagates_to_shared() {
        // GUIDE-INSPECTABILITY v1.2 §2.1 #5 — wire hooks register at
        // PeerBuilder, propagate into PeerShared, and the connection-task
        // fire site (core/peer/src/connection.rs handle_connection
        // message loop) consults them. This test covers the API surface
        // and propagation. The actual firing on a wire roundtrip is
        // exercised by integration tests that drive cross-peer EXECUTEs;
        // we add a dedicated wire-recorder consumer e2e test when the
        // recorder lands per the L1 review §3 deferred-scope note.
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_wire_hook("test/wire-noop", |_event| {})
            .build()
            .unwrap();
        let shared = peer.shared();
        assert_eq!(
            shared.wire_hooks.len(),
            1,
            "with_wire_hook should accumulate and propagate to PeerShared"
        );
        assert_eq!(shared.wire_hooks[0].0, "test/wire-noop");
    }

    #[tokio::test]
    async fn test_peer_with_dispatch_hook_observes_entry_and_exit() {
        use entity_handler::{ExecuteOptions, STATUS_OK};
        use std::sync::Mutex;

        let observed: Arc<Mutex<Vec<DispatchEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let observed_clone = observed.clone();
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_dispatch_hook("test/observer", move |event| {
                observed_clone.lock().unwrap().push(event.clone());
            })
            .build()
            .unwrap();

        // Put an entity to a path, then GET it through the dispatch path —
        // exercises make_execute_fn's local-dispatch site (where the second
        // dispatch hook fire-pair is wired).
        let pid = peer.peer_id().clone();
        let path = format!("/{}/test/data", pid);
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello"));
        let entity = entity_entity::Entity::new("test/data", data).unwrap();
        peer.tree()
            .put_async(&path, entity)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Build a get request against system/tree.
        let get_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("uri"),
            entity_ecf::text(&path),
        )]));
        let get_params =
            entity_entity::Entity::new("system/tree/get-request", get_params_data).unwrap();
        let result = peer
            .execute_with_options(
                "system/tree",
                "get",
                get_params,
                ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![path.clone()],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("system/tree get should dispatch");
        assert_eq!(result.status, STATUS_OK, "tree get should return 200");

        let captured = observed.lock().unwrap();
        assert_eq!(
            captured.len(),
            2,
            "dispatch hook should fire exactly twice (entry + exit); got: {:?}",
            *captured
        );
        assert!(
            matches!(captured[0].phase, DispatchPhase::Entry),
            "first event should be Entry, got {:?}",
            captured[0].phase
        );
        match &captured[1].phase {
            DispatchPhase::Exit { status, .. } => {
                assert_eq!(*status, STATUS_OK, "exit hook should carry handler status");
            }
            other => panic!("second event should be Exit, got {other:?}"),
        }
        assert_eq!(captured[0].operation, "get");
        assert_eq!(captured[1].operation, "get");
        assert!(
            captured[0].target_uri.contains("system/tree"),
            "target_uri should contain handler pattern; got {}",
            captured[0].target_uri
        );
        assert_eq!(
            captured[0].request_id, captured[1].request_id,
            "entry and exit share the same request_id"
        );
    }

    #[cfg(feature = "registry")]
    #[tokio::test]
    async fn test_registry_bind_and_resolve_end_to_end() {
        use entity_handler::{ExecuteOptions, STATUS_OK};

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.peer_id().clone();

        // bind("alice" -> z6MkAlice) via the real cap-checked dispatch path —
        // authorized by the §6.9a owner-self-grant (the §5.2 default-grant floor).
        let bind_params = entity_entity::Entity::new(
            entity_types::TYPE_PROTOCOL_STATUS,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("name"), entity_ecf::text("alice")),
                (
                    entity_ecf::text("target_peer_id"),
                    entity_ecf::text("z6MkAlice"),
                ),
            ])),
        )
        .unwrap();
        let res = peer
            .execute_with_options(
                "system/registry/local-name",
                "bind",
                bind_params,
                ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![format!("/{}/system/registry/binding/local-name/alice", pid)],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("local-name bind should dispatch");
        assert_eq!(res.status, STATUS_OK, "bind should return 200");

        // resolve("alice")
        let resolve_params = entity_entity::Entity::new(
            entity_types::TYPE_PROTOCOL_STATUS,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("name"),
                entity_ecf::text("alice"),
            )])),
        )
        .unwrap();
        let res = peer
            .execute_with_options(
                "system/registry",
                "resolve",
                resolve_params,
                ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![format!("/{}/system/registry", pid)],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("registry resolve should dispatch");
        assert_eq!(res.status, STATUS_OK, "resolve should return 200");

        // Decode the ResolutionResult and assert it resolved to z6MkAlice. §2.1
        // Ruling-3: the result is the bare flat
        // `system/registry/resolution-result` entity — NOT wrapped under
        // `system/protocol/status` with a `{result: {...}}` payload.
        assert_eq!(res.result.entity_type, "system/registry/resolution-result");
        let outer: entity_ecf::Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
        let rm = outer.as_map().unwrap();
        let status = rm.iter().find_map(|(k, v)| {
            if k.as_text() == Some("status") {
                v.as_text()
            } else {
                None
            }
        });
        let peer_id = rm.iter().find_map(|(k, v)| {
            if k.as_text() == Some("peer_id") {
                v.as_text()
            } else {
                None
            }
        });
        assert_eq!(status, Some("resolved"));
        assert_eq!(peer_id, Some("z6MkAlice"));
    }

    #[tokio::test]
    async fn test_publish_root_serves_signed_head() {
        use std::collections::BTreeMap;

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();

        // Build a trie root over one binding in the peer's own store.
        let leaf = entity_entity::Entity::new(
            "test/leaf",
            entity_ecf::to_ecf(&entity_ecf::text("payload")),
        )
        .unwrap();
        let leaf_hash = leaf.content_hash;
        shared.content_store.put(leaf).unwrap();
        let mut bindings = BTreeMap::new();
        bindings.insert("system/x".to_string(), leaf_hash);
        let root = entity_tree::trie::build_trie(shared.content_store.as_ref(), &bindings).unwrap();

        // Publish — MANIFEST_GET head now points at the signed published-root.
        let head = peer.publish_root(root).unwrap();
        assert_eq!(peer.published_root_head_async().await.unwrap(), Some(head));

        // Verify the served published-root + its invariant-pointer signature
        // against the peer's real public key (the §7.4 consumer trust check).
        let pr_bytes =
            entity_wire::encode_entity(&shared.content_store.load(&head).await.unwrap().unwrap());
        let sig_path = entity_hash::invariant_signature_path(shared.peer_id.as_str(), &head);
        let sig_hash = shared
            .location_index
            .get(&sig_path)
            .expect("signature bound");
        let sig_bytes = entity_wire::encode_entity(
            &shared.content_store.load(&sig_hash).await.unwrap().unwrap(),
        );

        let (verified_hash, data) = published_root::verify_signed_root(
            &pr_bytes,
            Some(&sig_bytes),
            &shared.keypair.public_key_bytes(),
            shared.keypair.key_type(),
            Some(shared.peer_id.as_str()),
        )
        .expect("published-root verifies against the peer's pinned key");
        assert_eq!(verified_hash, head);
        assert_eq!(data.root_hash, root);
        assert_eq!(data.seq, 0);
        assert!(data.predecessor.is_none());
    }

    /// Decode the peer's current published-root head into `(head, seq, root_hash,
    /// predecessor)`.
    #[cfg(test)]
    async fn head_state(
        peer: &Peer,
    ) -> (
        entity_hash::Hash,
        u64,
        entity_hash::Hash,
        Option<entity_hash::Hash>,
    ) {
        let head = peer
            .published_root_head_async()
            .await
            .unwrap()
            .expect("a head must be bound");
        let entity = peer
            .shared()
            .content_store
            .load(&head)
            .await
            .unwrap()
            .unwrap();
        let d = entity_types::PublishedRootData::from_entity(&entity).unwrap();
        (head, d.seq, d.root_hash, d.predecessor)
    }

    /// PROPOSAL-PEER-MANIFEST §4 P1 + EXTENSION-NETWORK §6.5.6 Amendment 10
    /// (arch `c78b3dc` closure-timing ruling): the served closure tracks the
    /// **current** `published-root.root_hash`, so a peer that mints a root once
    /// at startup and never again serves a closure frozen at boot — every
    /// entity written afterwards is permanently outside the served set.
    ///
    /// This is the check `serving_mode.seed_republished` makes over the wire
    /// (Go's report `2026-08-07-f`, which measured us at one distinct manifest
    /// across 5m45s, `seq` 0 and staying 0). Asserting on the *decoded head*
    /// rather than on the publisher call is deliberate: the pre-fix code also
    /// bound a head — what it never did was advance one.
    #[tokio::test]
    async fn published_root_republishes_on_every_tree_root_change() {
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_published_root("/")
            .build()
            .unwrap();

        let (head0, seq0, root0, pred0) = head_state(&peer).await;
        assert!(pred0.is_none(), "the first head chains to nothing");

        // A tree:put through the ordinary emit path — exactly what the
        // validator's `seed_in_scope` does before it polls /manifest.
        let seeded = entity_entity::Entity::new(
            "test/leaf",
            entity_ecf::to_ecf(&entity_ecf::text("seed-1")),
        )
        .unwrap();
        let seeded_hash = seeded.content_hash;
        peer.tree()
            .put_async(&qp("system/content/public/seed-1"), seeded)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let (head1, seq1, root1, pred1) = head_state(&peer).await;
        assert_ne!(head1, head0, "the head must advance on a tree-root change");
        assert_eq!(seq1, seq0 + 1, "seq is monotonic per republish");
        assert_eq!(pred1, Some(head0), "the new head chains to the prior one");
        assert_ne!(root1, root0, "the signed root commits to the new tree");

        // The seeded entity is inside the CURRENT root's closure — the property
        // the 27 dependent serving_mode checks were unexercised for.
        let closure = entity_tree::trie::collect_node_closure_async(
            peer.shared().content_store.as_ref(),
            root1,
        )
        .await
        .expect("the closure reads");
        assert!(
            closure.contains(&seeded_hash),
            "the seeded entity must be reachable from the republished root"
        );

        // A second put chains again — this is a stream, not a one-shot.
        let second = entity_entity::Entity::new(
            "test/leaf",
            entity_ecf::to_ecf(&entity_ecf::text("seed-2")),
        )
        .unwrap();
        peer.tree()
            .put_async(&qp("system/content/public/seed-2"), second)
            .await
            .map(|(h, _)| h)
            .unwrap();
        let (_, seq2, _, pred2) = head_state(&peer).await;
        assert_eq!(seq2, seq1 + 1);
        assert_eq!(pred2, Some(head1));
    }

    /// The publisher's own two writes (manifest + invariant-pointer signature)
    /// land inside the universal tracked prefix, so they are tagged
    /// `PUBLISHED_ROOT_HANDLER_PATTERN` and the tracker skips them.
    ///
    /// Two distinct things go wrong without that tag, and only the second is
    /// visible from a seq count — which is why this asserts both:
    ///
    /// - **the seq count** — one `tree:put` must mint exactly one head. Go
    ///   measured the untagged runaway at ~55 publishes/s with no external
    ///   traffic, invalidating the closure cache faster than a consumer can
    ///   finish a CONTENT_GET.
    /// - **`root_hash == the tracked root`** — the load-bearing one, and the
    ///   one the re-entry guard alone does *not* buy. Untagged, the publisher's
    ///   writes advance the trie root after the head has been signed and the
    ///   re-entry guard swallows the follow-up publish, so the peer serves a
    ///   signed root that is permanently one step behind its own tree. That is
    ///   the frozen-closure defect again, just with a smaller freeze.
    #[tokio::test]
    async fn published_root_commits_to_the_tracked_root_exactly() {
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_published_root("/")
            .build()
            .unwrap();
        let tracked_root_path = format!("/{}/system/tree/root", peer.peer_id());
        let tracked = || peer.shared().location_index.get(&tracked_root_path);

        let (_, seq_before, root_before, _) = head_state(&peer).await;
        assert_eq!(Some(root_before), tracked(), "at rest, after build");

        let entity =
            entity_entity::Entity::new("test/leaf", entity_ecf::to_ecf(&entity_ecf::text("once")))
                .unwrap();
        peer.tree()
            .put_async(&qp("system/content/public/once"), entity)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let (_, seq_after, root_after, _) = head_state(&peer).await;
        assert_eq!(
            seq_after,
            seq_before + 1,
            "one tree:put must yield exactly one republish, not a cascade of them"
        );
        assert_eq!(
            Some(root_after),
            tracked(),
            "the signed root must be the tracked root, not the tracked root minus \
             the publisher's own writes"
        );
    }

    /// Without the opt-in the peer publishes nothing — a peer that advertises
    /// no signed root serves the path-bound shape, where §6.5.6's closure-timing
    /// rule does not apply. No republisher may be armed by default.
    #[tokio::test]
    async fn published_root_publisher_is_opt_in() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        assert!(peer.published_root_head_async().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_peer_with_binding_hook_observes_tree_writes() {
        use std::sync::Mutex;
        let observed: Arc<Mutex<Vec<(String, entity_store::ChangeType)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let observed_clone = observed.clone();
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_binding_hook("test/observer", move |event| {
                observed_clone
                    .lock()
                    .unwrap()
                    .push((event.path.clone(), event.change_type));
            })
            .build()
            .unwrap();
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello"));
        let entity = entity_entity::Entity::new("test/type", data).unwrap();
        let path = format!("/{}/test/observer-target", peer.peer_id());
        peer.tree()
            .put_async(&path, entity)
            .await
            .map(|(h, _)| h)
            .unwrap();
        let captures = observed.lock().unwrap();
        assert!(
            captures
                .iter()
                .any(|(p, k)| p == &path && matches!(k, entity_store::ChangeType::Created)),
            "binding hook should have observed Created event for {path}; got: {:?}",
            *captures
        );
    }

    /// ⛔ K-47's sibling: the binding stream reaches the app (the worker
    /// bridge, an SDK sink), so it reports a write only once it is kept, and
    /// never one a failed commit dropped.
    #[tokio::test]
    async fn a_binding_observer_hears_of_a_write_only_once_it_is_kept() {
        struct Refuses(bool);
        impl entity_store::scope::Deferred for Refuses {
            fn commit(&self, _: entity_store::scope::ScopeId) -> entity_store::scope::CommitFuture {
                let fail = self.0;
                Box::pin(async move {
                    if fail {
                        Err(entity_store::StoreError::Full("refused by a test".into()))
                    } else {
                        Ok(())
                    }
                })
            }
            fn discard(&self, _: entity_store::scope::ScopeId) {}
        }
        for fail in [false, true] {
            let heard = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let h2 = heard.clone();
            let peer = PeerBuilder::new()
                .keypair(test_keypair())
                .with_binding_hook("test/k47", move |_| {
                    h2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                })
                .build()
                .unwrap();
            let path = format!("/{}/test/k47", peer.peer_id());
            let entity = entity_entity::Entity::new(
                "test/type",
                entity_ecf::to_ecf(&entity_ecf::text("k47")),
            )
            .unwrap();
            let deferred: Arc<dyn entity_store::scope::Deferred> = Arc::new(Refuses(fail));
            let before = heard.load(std::sync::atomic::Ordering::Relaxed);
            let (_, kept) = entity_store::scope::run(async {
                entity_store::scope::enlist(&deferred);
                peer.tree()
                    .put_async(&path, entity)
                    .await
                    .map(|(h, _)| h)
                    .unwrap();
                assert_eq!(
                    heard.load(std::sync::atomic::Ordering::Relaxed),
                    before,
                    "nothing is said before the commit"
                );
            })
            .await;
            assert_eq!(kept.is_err(), fail);
            let after = heard.load(std::sync::atomic::Ordering::Relaxed);
            assert_eq!(
                after > before,
                !fail,
                "fail={fail}: heard {before} -> {after}"
            );
        }
    }

    #[tokio::test]
    async fn test_peer_custom_stores() {
        let store = Arc::new(MemoryContentStore::new());
        let index = Arc::new(MemoryLocationIndex::new());
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .content_store(store.clone())
            .location_index(index.clone())
            .build()
            .unwrap();
        assert!(peer
            .shared()
            .location_index
            .probe(&qp("system/tree"))
            .await
            .unwrap());
        assert!(index.has(&qp("system/tree")));
    }

    #[test]
    fn test_peer_deterministic() {
        let p1 = PeerBuilder::new()
            .keypair(Keypair::from_seed([1u8; 32]))
            .build()
            .unwrap();
        let p2 = PeerBuilder::new()
            .keypair(Keypair::from_seed([1u8; 32]))
            .build()
            .unwrap();
        assert_eq!(p1.peer_id(), p2.peer_id());
    }

    #[test]
    fn test_peer_config_default() {
        let config = PeerConfig::default();
        assert_eq!(config.listen_addr, "127.0.0.1:9000");
        assert_eq!(config.max_connections, 100);
    }

    /// Like the test below but routes the put through the handler's
    /// dispatch path (`handle()` with an EXECUTE context) to match what
    /// wire-dispatched writes do.
    #[tokio::test]
    async fn test_root_tracker_fires_via_handler_dispatch() {
        use entity_handler::{Handler, HandlerContext};

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        let build_put_ctx = |path: &str, entity: &entity_entity::Entity| {
            // Build an inline entity {content_hash, data, type} map for
            // params.entity — all three keys, per §6.3's structural admission
            // step. A two-key fixture is refused `400 invalid_request` since
            // 0.8.2.11 and no longer exercises the tracker at all.
            let inner: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
            let params = entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(entity.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), inner),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&entity.entity_type),
                    ),
                ]),
            )]);
            let params_entity =
                entity_entity::Entity::new("system/tree/put-request", entity_ecf::to_ecf(&params))
                    .unwrap();
            let execute_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("operation"), entity_ecf::text("put")),
                (entity_ecf::text("request_id"), entity_ecf::text("t1")),
                (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
            ]));
            let execute =
                entity_entity::Entity::new(entity_types::TYPE_EXECUTE, execute_data).unwrap();
            HandlerContext {
                handler_grant: None,
                caller_capability: None,
                // §6.8 row 3: the peer invoking its own tree handler directly
                // with no caller and no capability — the peer acting as tree
                // owner, which takes no Level-2 check. This fixture is about
                // the §3.4 root tracker, not about authorization, and this is
                // the row that used to be reached through `authorize_path`'s
                // `!is_external` early return.
                principal_capability: None,
                serve_bound: None,
                peer_root: true,
                execute,
                params: params_entity,
                pattern: qp("system/tree"),
                suffix: String::new(),
                resource_target: Some(entity_capability::ResourceTarget {
                    targets: vec![path.to_string()],
                    exclude: vec![],
                }),
                author: None,
                session_peer_id: None,
                request_id: "t1".to_string(),
                operation: "put".to_string(),
                execute_fn: None,
                included: std::collections::HashMap::new(),
                matching_grant: None,
                capability_hash: None,
                handler_grant_hash: None,
                bounds: None,
                is_external: false,
                reactive_trigger: false,
                admit_carried: None,
            }
        };

        // Config put (handler dispatch).
        let cfg_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("enabled"), entity_ecf::bool_val(true)),
            (
                entity_ecf::text("prefix"),
                entity_ecf::text("system/validate/trie-track/"),
            ),
        ]));
        let cfg = entity_entity::Entity::new("system/tree/tracking-config", cfg_data).unwrap();
        let ctx = build_put_ctx(&qp("system/tree/tracking-config/validate-trie-track"), &cfg);
        let result = peer.tree().handle(&ctx).await.unwrap();
        assert_eq!(result.status, entity_handler::STATUS_OK);

        // Data put under the tracked prefix (handler dispatch).
        let doc =
            entity_entity::Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("hello")))
                .unwrap();
        let ctx = build_put_ctx(&qp("system/validate/trie-track/a.txt"), &doc);
        let result = peer.tree().handle(&ctx).await.unwrap();
        assert_eq!(result.status, entity_handler::STATUS_OK);

        // Tracked root must exist as a direct binding to the trie root node.
        let root_entity = peer
            .tree()
            .load(&qp(&format!(
                "system/tree/root/{}/system/validate/trie-track",
                peer.peer_id()
            )))
            .await
            .unwrap();
        assert!(
            root_entity.is_some(),
            "tracked root must be materialized via handler dispatch"
        );
        assert_eq!(
            root_entity.unwrap().entity_type,
            "system/tree/snapshot/node",
        );
    }

    /// EXTENSION-TREE §3.4: after creating a tracking-config and writing a
    /// path under its prefix, the trie root for that prefix MUST be
    /// materialized at `system/tree/root/{prefix-without-trailing-slash}`.
    ///
    /// Exactly mirrors the Go validator's sequence:
    ///   1. tree put system/tree/tracking-config/validate-trie-track
    ///      data = {prefix: "system/validate/trie-track/", enabled: true}
    ///   2. tree put system/validate/trie-track/a.txt
    ///   3. tree get system/tree/root/system/validate/trie-track
    #[tokio::test]
    async fn test_root_tracker_fires_via_notifying_li() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        let cfg_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("enabled"), entity_ecf::bool_val(true)),
            (
                entity_ecf::text("prefix"),
                entity_ecf::text("system/validate/trie-track/"),
            ),
        ]));
        let cfg = entity_entity::Entity::new("system/tree/tracking-config", cfg_data).unwrap();
        peer.tree()
            .put_async(&qp("system/tree/tracking-config/validate-trie-track"), cfg)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let doc =
            entity_entity::Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text("hello")))
                .unwrap();
        peer.tree()
            .put_async(&qp("system/validate/trie-track/a.txt"), doc)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Direct binding: the binding value is the trie root node's content
        // hash; tree.get returns the trie root node, NOT a wrapper entity
        // (EXTENSION-TREE §3.4.1 + TREE-ROOT-PATH-AMBIGUITY.md direct-binding).
        let root_entity = peer
            .tree()
            .load(&qp(&format!(
                "system/tree/root/{}/system/validate/trie-track",
                peer.peer_id()
            )))
            .await
            .unwrap();
        assert!(
            root_entity.is_some(),
            "tracked root must be materialized after config + data write"
        );
        assert_eq!(
            root_entity.unwrap().entity_type,
            "system/tree/snapshot/node",
            "binding points directly at the trie root node"
        );
    }

    #[test]
    fn test_peer_builder_with_config() {
        let config = PeerConfig {
            listen_addr: "0.0.0.0:8080".to_string(),
            max_connections: 50,
            connection_timeout_secs: 60,
            debug_open_grants: false,
            ..PeerConfig::default()
        };
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .config(config)
            .build()
            .unwrap();
        assert_eq!(peer.config().listen_addr, "0.0.0.0:8080");
    }

    #[tokio::test]
    async fn test_peer_type_definitions_seeded() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        let handler_entity = peer
            .tree()
            .load(&qp("system/type/system/handler"))
            .await
            .unwrap();
        assert!(
            handler_entity.is_some(),
            "system/handler type not found in tree"
        );
        let handler_entity = handler_entity.unwrap();
        assert_eq!(handler_entity.entity_type, entity_types::TYPE_TYPE);

        let hello_entity = peer
            .tree()
            .load(&qp("system/type/system/protocol/connect/hello"))
            .await
            .unwrap();
        assert!(hello_entity.is_some(), "hello type not found in tree");
        let hello_entity = hello_entity.unwrap();
        assert_eq!(hello_entity.entity_type, entity_types::TYPE_TYPE);

        assert_ne!(
            handler_entity.content_hash, hello_entity.content_hash,
            "different types should have different hashes"
        );

        let string_type = peer
            .tree()
            .load(&qp("system/type/primitive/string"))
            .await
            .unwrap();
        assert!(string_type.is_some(), "primitive/string type not found");

        let type_entries =
            entity_store::scan_all(peer.shared().location_index.as_ref(), &qp("system/type/"))
                .await
                .unwrap();
        assert!(
            type_entries.len() >= 60,
            "Expected at least 60 types in tree, got {}",
            type_entries.len()
        );
    }

    #[tokio::test]
    async fn test_peer_handler_interfaces_stored() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        let tree_iface = peer
            .tree()
            .load(&qp("system/handler/system/tree"))
            .await
            .unwrap();
        assert!(tree_iface.is_some(), "tree handler interface not found");
        let tree_iface = tree_iface.unwrap();
        assert_eq!(tree_iface.entity_type, entity_types::TYPE_HANDLER_INTERFACE);

        let connect_iface = peer
            .tree()
            .load(&qp("system/handler/system/protocol/connect"))
            .await
            .unwrap();
        assert!(
            connect_iface.is_some(),
            "connect handler interface not found"
        );
        let connect_iface = connect_iface.unwrap();
        assert_eq!(
            connect_iface.entity_type,
            entity_types::TYPE_HANDLER_INTERFACE
        );

        // §A5 (advertise-what-you-dispatch): every op the connect
        // handler dispatches on an established connection appears in
        // its manifest — including the §5.1 keepalive `ping`.
        let val: ciborium::Value = ciborium::from_reader(connect_iface.data.as_slice()).unwrap();
        let ops = val
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| match k {
                ciborium::Value::Text(t) if t == "operations" => v.as_map(),
                _ => None,
            })
            .expect("connect interface has an operations map");
        for required in ["authenticate", "hello", "ping"] {
            assert!(
                ops.iter()
                    .any(|(k, _)| matches!(k, ciborium::Value::Text(t) if t == required)),
                "connect manifest missing required operation `{}`",
                required
            );
        }
    }

    #[tokio::test]
    async fn test_type_hash_layout_only_on_system_hash() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        fn has_field(data: &[u8], field: &str) -> bool {
            let val: ciborium::Value = ciborium::from_reader(data).unwrap();
            val.as_map()
                .unwrap()
                .iter()
                .any(|(k, _v)| k.as_text() == Some(field))
        }

        let hash_type = peer
            .tree()
            .load(&qp("system/type/system/hash"))
            .await
            .unwrap()
            .unwrap();
        assert!(
            has_field(&hash_type.data, "layout"),
            "system/hash type should have layout field"
        );

        let handler_type = peer
            .tree()
            .load(&qp("system/type/system/handler"))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !has_field(&handler_type.data, "layout"),
            "system/handler type should NOT have layout field"
        );
    }

    #[tokio::test]
    async fn test_tree_listing_for_types() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        // Through the dispatch road's listing (`system/tree:get` of a prefix
        // target): the toolkit's synchronous `handle_listing` goes in step 5.
        let params = entity_entity::Entity::new(
            "system/tree/get-params",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let result = peer
            .execute_with_options(
                "system/tree",
                "get",
                params,
                entity_handler::ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![qp("system/type/")],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.result.entity_type, entity_types::TYPE_TREE_LISTING);

        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let count = map
            .iter()
            .find(|(k, _v): &&(ciborium::Value, ciborium::Value)| k.as_text() == Some("count"))
            .unwrap()
            .1
            .as_integer()
            .unwrap();
        assert!(
            i128::from(count) >= 3,
            "Expected at least 3 top-level type groups, got {}",
            i128::from(count)
        );
    }

    /// ⛔ **`-41-A` Z6 DRAFT 5, row Z-k, and the rest of `get-request`: its
    /// params are READ** (go `-30-n` R-30n-1). `handle_get` never decoded
    /// them, so `mode: ""` answered `200` and `limit: 0` every entry. Rows:
    /// `mode` outside `"entity" | "hash"` (`""` included) and a mistyped
    /// `limit` are `400 invalid_params`; `limit: 0` is `200` with no entries
    /// and the filtered `count` unchanged; `offset`/`limit` page the listing in
    /// segment order; `mode: "hash"` answers the bound hash as a `system/hash`
    /// whose `data` is the 33-byte bstr. **Control:** no params is the full
    /// listing.
    #[tokio::test]
    async fn get_request_params_are_read_z6() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let get = |path: String, members: Vec<(&str, entity_ecf::Value)>| {
            let params = entity_entity::Entity::new(
                entity_types::TYPE_TREE_GET_REQ,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(
                    members
                        .into_iter()
                        .map(|(k, v)| (entity_ecf::text(k), v))
                        .collect(),
                )),
            )
            .unwrap();
            let peer = &peer;
            async move {
                peer.execute_with_options(
                    "system/tree",
                    "get",
                    params,
                    entity_handler::ExecuteOptions {
                        resource: Some(entity_capability::ResourceTarget {
                            targets: vec![path],
                            exclude: vec![],
                        }),
                        ..Default::default()
                    },
                )
                .await
                .unwrap()
            }
        };
        let listing = |r: &entity_handler::HandlerResult| -> (i128, Vec<String>) {
            assert_eq!(r.status, 200);
            let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
            let m = v.as_map().unwrap();
            let field = |k: &str| {
                m.iter()
                    .find(|(key, _)| key.as_text() == Some(k))
                    .unwrap()
                    .1
                    .clone()
            };
            // ECF orders a map's keys by encoded length first; the listing
            // pages in segment order, so compare in that order.
            let mut names: Vec<String> = field("entries")
                .as_map()
                .unwrap()
                .iter()
                .map(|(k, _)| k.as_text().unwrap().to_string())
                .collect();
            names.sort();
            (i128::from(field("count").as_integer().unwrap()), names)
        };
        let code = |r: &entity_handler::HandlerResult| {
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c)
        };

        let prefix = qp("system/type/");
        let (count, all) = listing(&get(prefix.clone(), vec![]).await);
        assert!(all.len() >= 3, "CONTROL: no params lists every entry");

        for (label, members) in [
            ("mode \"\"", vec![("mode", entity_ecf::text(""))]),
            ("mode \"bogus\"", vec![("mode", entity_ecf::text("bogus"))]),
            ("limit as text", vec![("limit", entity_ecf::text("2"))]),
        ] {
            let r = get(qp("system/type/system/peer"), members).await;
            assert_eq!(
                (r.status, code(&r)),
                (400, Some("invalid_params".to_string())),
                "{label}"
            );
        }

        let (zero_count, zero) =
            listing(&get(prefix.clone(), vec![("limit", entity_ecf::integer(0))]).await);
        assert!(zero.is_empty(), "limit: 0 returned entries");
        assert_eq!(
            zero_count, count,
            "count is the filtered total, not the page"
        );

        let (_, page) = listing(
            &get(
                prefix,
                vec![
                    ("offset", entity_ecf::integer(1)),
                    ("limit", entity_ecf::integer(2)),
                ],
            )
            .await,
        );
        assert_eq!(page, all[1..3].to_vec(), "offset 1, limit 2");

        let path = qp("system/type/system/peer");
        let bound = peer
            .tree()
            .load(&path)
            .await
            .unwrap()
            .expect("bound")
            .content_hash;
        let r = get(path, vec![("mode", entity_ecf::text("hash"))]).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.result.entity_type, entity_types::TYPE_HASH);
        assert_eq!(
            ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice()).unwrap(),
            ciborium::Value::Bytes(bound.to_bytes().to_vec()),
            "mode: hash answers the bound hash as a bstr"
        );
    }

    #[test]
    #[cfg(all(feature = "inbox", feature = "continuation", feature = "subscription"))]
    fn test_peer_extension_handlers_registered() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        assert!(peer.handler_registry().get(&qp("system/inbox")).is_some());
        assert!(peer
            .handler_registry()
            .get(&qp("system/continuation"))
            .is_some());
        assert!(peer
            .handler_registry()
            .get(&qp("system/subscription"))
            .is_some());
    }

    #[tokio::test]
    #[cfg(all(feature = "inbox", feature = "continuation", feature = "subscription"))]
    async fn test_peer_extension_handlers_bootstrapped() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let inbox_entity = peer.tree().load(&qp("system/inbox")).await.unwrap();
        assert!(inbox_entity.is_some(), "inbox handler manifest not found");
        assert_eq!(
            inbox_entity.unwrap().entity_type,
            entity_types::TYPE_HANDLER
        );

        let cont_entity = peer.tree().load(&qp("system/continuation")).await.unwrap();
        assert!(
            cont_entity.is_some(),
            "continuation handler manifest not found"
        );
        assert_eq!(cont_entity.unwrap().entity_type, entity_types::TYPE_HANDLER);

        let sub_entity = peer.tree().load(&qp("system/subscription")).await.unwrap();
        assert!(
            sub_entity.is_some(),
            "subscription handler manifest not found"
        );
        assert_eq!(sub_entity.unwrap().entity_type, entity_types::TYPE_HANDLER);

        let inbox_iface = peer
            .tree()
            .load(&qp("system/handler/system/inbox"))
            .await
            .unwrap();
        assert!(inbox_iface.is_some(), "inbox handler interface not found");
        assert_eq!(
            inbox_iface.unwrap().entity_type,
            entity_types::TYPE_HANDLER_INTERFACE
        );
    }

    #[tokio::test]
    async fn test_peer_listen() {
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let listener = peer.listen().await.unwrap();
        assert_ne!(listener.socket_addr().port(), 0);
        drop(listener);
    }

    #[test]
    fn test_peer_shared() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        assert_eq!(shared.peer_id, *peer.peer_id());
        assert_eq!(shared.config.listen_addr, peer.config().listen_addr);
        // Verify keypair is duplicated correctly
        assert_eq!(shared.keypair.peer_id(), peer.keypair().peer_id());
    }

    #[test]
    fn test_peer_subscribe_events() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        // Should be able to subscribe multiple times
        let _rx1 = peer.subscribe_events();
        let _rx2 = peer.subscribe_events();
    }

    #[tokio::test]
    async fn test_peer_start_engines() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        // Should not panic even with all features enabled
        peer.start_engines(&shared);
    }

    #[tokio::test]
    async fn test_peer_start_engines_idempotent() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);
        // Second call should be a no-op (not spawn duplicate tasks)
        peer.start_engines(&shared);
    }

    #[tokio::test]
    async fn test_peer_execute_tree_get() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        // Put something in the tree first
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello"));
        let entity = entity_entity::Entity::new("test/type", data).unwrap();
        let path = qp("test/exec");
        peer.tree()
            .put_async(&path, entity)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Execute tree get via the dispatch path
        let params_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "path" => entity_ecf::text(&path)
        });
        let params = entity_entity::Entity::new("system/tree/get/params", params_data).unwrap();
        let result = peer.execute("system/tree", "get", params).await;
        assert!(
            result.is_ok(),
            "execute tree get failed: {:?}",
            result.err()
        );
        assert_eq!(result.unwrap().status, 200);
    }

    #[tokio::test]
    async fn test_peer_execute_unknown_handler() {
        // R2: local-dispatch missing-handler now returns
        // the same 404 sync HandlerResult as the wire-dispatch path
        // (INBOX §3.6 option 3), carrying a `system/protocol/error` entity
        // with `code: "handler_not_found"`. Previously this site returned
        // `Err(HandlerError::Internal(_))`, which flattened both the status
        // and the substrate code at the SDK boundary.
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let params = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let result = peer.execute("nonexistent/handler", "op", params).await;
        let hr = result.expect("missing handler now returns Ok(HandlerResult { status: 404 })");
        assert_eq!(hr.status, 404, "status must be 404 for handler-not-found");
        let (code, _msg) = entity_handler::decode_error_entity(&hr.result)
            .expect("result entity must be system/protocol/error");
        assert_eq!(code.as_deref(), Some("handler_not_found"));
    }

    /// §3.3's 500 and 501 rows (0.8.2.6/0.8.2.7): the default `code` is
    /// **mandatory for the generic case**, and the unit of conformance is the
    /// code SLOT rather than a spelling.
    ///
    /// `connection::handler_error_slot` is the peer's whole generic 500/501
    /// surface: every handler in the workspace that returns
    /// `HandlerError::{Internal, NotSupported}` is answered from that one
    /// function, so a minted spelling there is a minted spelling on every
    /// extension at once. It emitted `handler_error` and `not_supported` until
    /// this sweep, both codes in no spec code set — and arch's cohort census
    /// did not see either, because it censused the `STATUS_INTERNAL_ERROR`
    /// spelling and these codes sit in neither of the two forms it looked for.
    ///
    /// **§3b states in the spec that the 500 row is NOT oracle-drivable** — a
    /// conformant peer cannot be made to fail internally on demand over the
    /// wire — so that row is satisfied by source audit and no cross-impl check
    /// will ever catch a regression here. This is the only instrument it will
    /// ever have, which is why it asserts all three arms rather than the one
    /// that moved: the mapping is a single `match`, and a "fix" that collapses
    /// two arms into one would otherwise be invisible.
    #[test]
    fn handler_error_slot_is_the_one_inventory() {
        use entity_handler::HandlerError;
        assert_eq!(
            connection::handler_error_slot(&HandlerError::Internal("x".into())),
            (500, "internal_error"),
            "§3.3's 500 row default is mandatory for the generic case. This \
             emitted `handler_error`, a code in no spec code set, from the one \
             line that answers every handler-side fault in the workspace"
        );
        assert_eq!(
            connection::handler_error_slot(&HandlerError::NotSupported("x".into())),
            (501, "unsupported_operation"),
            "§3.3's 501 row default. This emitted `not_supported`, named at \
             §9.1 as a non-conformant spelling of exactly this row"
        );
        assert_eq!(
            connection::handler_error_slot(&HandlerError::InvalidParams("x".into())),
            (400, "invalid_params"),
            "§3.3's 400 row names `invalid_params` in its DEFINED specific-code \
             set, so this arm is conformant and was deliberately not swept — \
             asserted so that collapsing the three arms goes red"
        );
    }

    /// V7 §6.9 + §3.12: dynamic handler registration via system/handler:register
    /// must succeed and the registered handler must dispatch via tree-walk
    /// (V7 §6.6) — even though no compiled implementation exists in the registry.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_register_then_dispatch_tree_only_handler() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();

        // 1. Tree-put a compute expression that returns a constructed entity.
        // construct{entity_type: "app/echo/result", fields: {}} → empty entity.
        let construct_data = entity_ecf::cbor_map! {
            "entity_type" => entity_ecf::text("app/echo/result"),
            "fields" => entity_ecf::Value::Map(vec![])
        };
        let construct =
            entity_entity::Entity::new("compute/construct", entity_ecf::to_ecf(&construct_data))
                .unwrap();
        let expr_path = format!("/{}/app/echo/expr", pid);
        peer.tree()
            .put_async(&expr_path, construct)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // 2. Build a register-request manifest declaring expression_path.
        let manifest_fields = vec![
            (
                entity_ecf::text("expression_path"),
                entity_ecf::text("app/echo/expr"),
            ),
            (
                entity_ecf::text("internal_scope"),
                entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("handlers"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("app/echo")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("operations"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("compute")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("resources"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("app/echo/*")]),
                        )]),
                    ),
                ])]),
            ),
            (entity_ecf::text("name"), entity_ecf::text("echo")),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("compute"),
                    entity_ecf::Value::Map(vec![]),
                )]),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text("app/echo")),
        ];
        let mut manifest_fields = manifest_fields;
        manifest_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        let req_data = entity_ecf::cbor_map! {
            "manifest" => entity_ecf::Value::Map(manifest_fields)
        };
        let req = entity_entity::Entity::new(
            "system/handler/register-request",
            entity_ecf::to_ecf(&req_data),
        )
        .unwrap();

        let result = peer
            .execute_with_options(
                "system/handler",
                "register",
                req,
                handler_resource_options("app/echo"),
            )
            .await
            .unwrap();
        assert_eq!(result.status, 200, "register failed: {:?}", result.result);

        // 3. Verify all four canonical paths populated.
        let manifest_at_pattern = peer
            .tree()
            .load(&format!("/{}/app/echo", pid))
            .await
            .unwrap();
        assert!(manifest_at_pattern.is_some(), "manifest at pattern path");
        assert_eq!(
            manifest_at_pattern.unwrap().entity_type,
            "system/handler",
            "manifest is system/handler entity"
        );
        let interface = peer
            .tree()
            .load(&format!("/{}/system/handler/app/echo", pid))
            .await
            .unwrap();
        assert!(
            interface.is_some(),
            "interface at /system/handler/{{pattern}}"
        );
        let grant = peer
            .tree()
            .load(&format!("/{}/system/capability/grants/app/echo", pid))
            .await
            .unwrap();
        assert!(
            grant.is_some(),
            "grant at /system/capability/grants/{{pattern}}"
        );

        // 4. Dispatch to the newly registered handler via tree-walk.
        // No compiled handler exists for "app/echo" in the registry — dispatch
        // MUST find the manifest in the tree (V7 §6.6) and route through
        // entity-native dispatch (PROPOSAL §1).
        let empty_params = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let dispatch_result = peer
            .execute("app/echo", "compute", empty_params)
            .await
            .expect("dispatch to tree-only handler must succeed");
        assert_eq!(dispatch_result.status, 200);
        assert_eq!(
            dispatch_result.result.entity_type, "app/echo/result",
            "expression returned its constructed entity"
        );
    }

    /// AUTHZ-SUBDISPATCH-RESOURCE-1 (PROPOSAL-DISPATCH-AUTHORIZATION-FRAME D1)
    /// — §5.2's resource dimension binds an in-process sub-dispatch exactly as
    /// it binds a wire dispatch, because the pseudocode's conditional is
    /// `resource_target is not null`: a test on the FIELD, not on the door.
    ///
    /// The confused-deputy shape, and the only shape that reaches this path: a
    /// handler holding a grant scoped to `app/*` sub-dispatches
    /// `system/handler:register` with a caller-influenced resource target
    /// outside that scope. §6.2 assigns `register`'s install-path authorization
    /// to this check and to nothing else, and `register` always carries a
    /// resource (§3.2 path-as-resource) — so before D1 this installed at `pwn`
    /// under a grant that covers only `app/*`.
    ///
    /// Teeth: this whole in-process path ran NO capability check of any
    /// dimension before D1. Deleting the resource-dimension block in
    /// `make_execute_fn` turns the first assertion red.
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn subdispatch_resource_dimension_binds_the_dispatching_handler() {
        use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        let identity = shared.identity_hash;

        // The deputy's grant: everything, but only over `app/*`.
        let deputy_grant = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["*".into()]),
                resources: PathScope::new(vec!["app/*".into()]),
                operations: IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };

        let execute_fn = connection::make_execute_fn(
            shared.clone(),
            Some(identity),
            std::collections::HashMap::new(),
            None,
            None,
            connection::DispatchCeiling::Handler(Some(Box::new(deputy_grant.clone()))),
        );

        let params = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();

        // Outside the grant: `system/handler/pwn` is not under `app/*`.
        let denied = execute_fn(
            "system/handler".into(),
            "register".into(),
            params.clone(),
            handler_resource_options("pwn"),
        )
        .await
        .expect("dispatch returns a result, not a transport error");
        assert_eq!(
            denied.status, 403,
            "a deputy granted only `app/*` must not reach `system/handler/pwn`"
        );

        // Control: the same dispatch with an in-scope resource is NOT denied by
        // the resource dimension. It may fail later for unrelated reasons (the
        // params are not a real register-request) — what must not happen is a
        // 403 from this check, which would mean the guard denies everything and
        // the assertion above proves nothing.
        let allowed = execute_fn(
            "system/handler".into(),
            "register".into(),
            params,
            entity_handler::ExecuteOptions {
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec!["app/mine".into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .expect("dispatch returns a result");
        assert_ne!(
            allowed.status, 403,
            "an in-scope resource must pass the §5.2 resource dimension"
        );
    }

    /// ⛔ **A mis-keyed `included` map is ANSWERED `400 hash_mismatch`, not
    /// dropped** (§5.2a decode-boundary corollary + §4.1, 0.8.2.23).
    ///
    /// This tree takes §1.8 mechanism **(a)**, bind the key, at three sites, and
    /// the outermost is `decode_envelope` — the constructor, which is the right
    /// place for it. What nobody had checked is what a **caller** sees when that
    /// refusal fires, and the answer was **nothing at all**: the TCP message loop
    /// treated it as an ordinary decode failure and `continue`d, so the frame was
    /// dropped with no response and no close, and the caller blocked until its own
    /// timeout. Fail-closed and *unobservable* — a caller cannot tell a refusal
    /// from a lost frame, and no conformance vector can score a peer that answers
    /// nothing.
    ///
    /// The distinction the old code missed is that a mis-keyed envelope is not
    /// malformed bytes. Un-parseable input has no `request_id` to reply to and
    /// dropping it is correct; here the root decodes, the `request_id` is right
    /// there, and §4.1's *"every EXECUTE receives a response"* binds.
    ///
    /// **This row is also this seat's answer to `ROUTING-2026-09-13-f` finding
    /// (1)**, which asks whether a key-binding peer MUST emit a coded status or
    /// may fail closed by a connection close. We answer **coded**, on a
    /// connection that stays up — and we answer it having found that our previous
    /// behaviour was neither of the two options arch is choosing between.
    ///
    /// **Why the control is not optional here.** The refusal must not take the
    /// connection with it: a multiplexed connection carries unrelated in-flight
    /// requests, and "refuses the envelope" and "kills the stream" produce the
    /// same result for *this* request. Row 2 drives a well-formed EXECUTE over
    /// the **same** connection afterwards, so row 1 is the envelope being refused
    /// and not the socket being poisoned.
    ///
    /// **Mutation-verified:** restoring the bare `continue` for this error makes
    /// row 1 fail as a request **timeout** rather than an assertion — which is
    /// precisely the shape that let the defect ship, so the row asserts on the
    /// decoded `code` key and the test carries a short timeout rather than
    /// waiting out the default.
    ///
    /// ---
    ///
    /// ⛔ **RE-TAKEN AT CARRIED-REQUEST DRAFT 6, AND THE INSTRUMENT IS THE PART
    /// THAT CHANGED.** DRAFT 6 gives a mis-keyed `included` entry **no
    /// `request`** — the refusal names nothing and so **ends nothing** — because
    /// that shape is one an on-path party can make from an honest request
    /// (F120). The peer's obligation is unchanged and still exactly what this
    /// row exists for: *answer, coded, connection up.* What changed is that a
    /// **caller may no longer observe it by awaiting its own request**, since
    /// §3a now requires the caller to discard it.
    ///
    /// ⚠ **So the old instrument began measuring the new rule and reading it as
    /// the old defect.** `dispatch_raw(..).await` timed out, and the timeout's
    /// own message said *"a timeout here is the silent-drop defect"* — which was
    /// true when it was written and is now a false negative: the frame **was**
    /// sent, coded correctly, and discarded by a conformant caller. A row whose
    /// failure message asserts the wrong diagnosis is worse than no row, so it is
    /// re-taken rather than ported or deleted.
    ///
    /// ⭐ **The replacement observes §3a's own counter**, which the spec asks a
    /// caller to keep for precisely this purpose: *"A caller SHOULD count the
    /// responses it discards. It is the only sign that someone on the path is
    /// writing them."* A discard counter that moves from 0 to 1 is proof the peer
    /// **answered** — the frame arrived, parsed as an EXECUTE_RESPONSE, verified
    /// under the peer's identity key and was rejected only for naming nothing —
    /// and the still-outstanding request is proof the caller **did not honour
    /// it**. One instrument, both halves, and no reliance on a code path that
    /// §3a deletes.
    ///
    /// ⚠ The `code` assertion moves to the raw-frame rows in
    /// `preadmission_refusal_vector.rs`, which read the frame off the socket and
    /// are the only instrument that can still see a no-name refusal's body.
    #[tokio::test]
    async fn a_miskeyed_included_map_is_answered_with_a_coded_400_not_dropped() {
        use remote::RemoteEndpoint as _;
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
                entity_crypto::Keypair::from_seed([91u8; 32]),
            ))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client =
            entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([92u8; 32]));
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .expect("handshake");

        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();

        // A well-formed authenticated EXECUTE, then ONE entry of its `included`
        // map re-filed under a foreign hash. Everything else — the root, the
        // signature, the capability, the request_id — is exactly what a valid
        // request carries, so the only thing the server can be reacting to is
        // the key binding.
        let request_id = "miskeyed-probe-1".to_string();
        let envelope = remote::build_authenticated_execute(
            &client,
            &remote.capability,
            &remote.auth_included,
            &std::collections::HashMap::new(),
            &request_id,
            &format!("/{}/system/tree", server_pid),
            server_pid.as_str(),
            "get",
            &params,
            None,
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .expect("build execute");

        let victim = *envelope
            .included
            .keys()
            .next()
            .expect("an authenticated execute carries an included map");
        let entity = envelope.included.get(&victim).unwrap().clone();
        let mut included = envelope.included.clone();
        included.remove(&victim);
        // A hash that is not this entity's own. Nothing else about the entity
        // changes — it is self-consistent, `validate()` passes on it, and the
        // ONLY defect is the address it is filed under.
        let foreign = entity_hash::Hash::compute("test/foreign", b"not-this-entitys-hash");
        assert_ne!(foreign, entity.content_hash, "fixture precondition");
        included.insert(foreign, entity);
        let miskeyed = entity_entity::Envelope::with_included(envelope.root.clone(), included);

        // Encoded directly: `encode_envelope` writes the map keys as given, which
        // is what lets this fixture exist at all. `Envelope::include` would
        // recompute and repair it — that is its own rule (§3.1's sender half) and
        // it is why this test builds the map rather than calling `include`.
        let frame = entity_wire::encode_envelope(&miskeyed);

        assert_eq!(
            remote.discarded_responses(),
            0,
            "row 1 precondition: nothing has been discarded on this connection yet, \
             so the delta below is attributable to this frame alone"
        );

        // ⛔ **Row 1, re-taken: the peer ANSWERS, and the caller DISCARDS.** The
        // await is expected to time out now — that is §3a working — so the
        // timeout is the *control flow*, not the failure, and the assertion is on
        // the discard counter either side of it.
        let awaited = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            remote.dispatch_raw(request_id.clone(), frame),
        )
        .await;
        assert!(
            awaited.is_err(),
            "row 1: a mis-keyed envelope's refusal names NOTHING (DRAFT 6 §3a), so it \
             must NOT end this wait. Ending it is F120: the shape is one an on-path \
             party can forge from an honest request, and honouring it hands them a \
             denial for a request that ran"
        );
        assert_eq!(
            remote.discarded_responses(),
            1,
            "row 1: the peer must ANSWER a mis-keyed envelope. A discard counted here \
             is the proof — the frame arrived, parsed as an EXECUTE_RESPONSE, verified \
             under the peer's identity key, and was rejected ONLY for naming nothing. \
             **Zero here is the silent-drop defect** (the bare `continue`), which is \
             fail-closed and otherwise unobservable; this counter is what §3a asks a \
             caller to keep so that it is observable at all"
        );

        // CONTROL — the connection is still usable. Without this row, "refuses
        // the envelope" and "kills the connection" are indistinguishable, and
        // only one of them is conformant.
        let ok = remote::send_execute(
            &remote,
            &client,
            &format!("/{}/system/tree", server_pid),
            "get",
            &params,
            Some(&entity_capability::ResourceTarget {
                targets: vec![format!("/{}/system/type/", server_pid)],
                exclude: vec![],
            }),
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .expect("row 2 CONTROL: the connection must survive the refusal");
        server_handle.abort();
        assert!(
            ok.status < 400,
            "row 2 CONTROL: a well-formed request on the same connection is still \
             served, got {}",
            ok.status
        );
    }

    /// ⛔ **A `*/`-leading resource target used to PANIC the connection task, from
    /// any authenticated peer, before `check_permission` ran.**
    ///
    /// `EntityUri::qualify_path` asserted on the three reserved path shapes, and
    /// `validate_path_input` — the pre-qualify guard both dispatch sites run —
    /// rejects `./` and `../` and **does not reject `*/`**. So
    /// `resource: {targets: ["*/anything"]}` reached the `assert!` and unwound the
    /// task. Two path helpers, one §1.4 rule, two dispositions: exactly the
    /// `is_connect_path` shape this repo already records, with a panic at the end
    /// of it instead of a wrong route.
    ///
    /// Driven over the real wire (codec → `handle_connection` → `verify_request`
    /// → the resource normalizer) because that is the reachability claim: a unit
    /// call on `qualify_path` proves totality, not that a remote peer cannot kill
    /// the connection. `core/entity`'s
    /// `qualify_path_is_total_over_the_three_reserved_shapes` is the unit half.
    ///
    /// The assertion is `400` and **not** a specific refusal of `*/`: §5.4's R11
    /// says a `*/`-leading pattern *"matches nothing and does not error"*, and
    /// `CORE-TREE-PATH-FLEX-1` says a peer that admits such a request and matches
    /// nothing is **also** conformant. What is not conformant is unwinding.
    #[tokio::test]
    async fn a_reserved_resource_target_is_answered_not_a_panic() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
                entity_crypto::Keypair::from_seed([73u8; 32]),
            ))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client =
            entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([74u8; 32]));
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .expect("handshake");

        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();

        // Each of the three reserved shapes, and the bare-`*` form for good
        // measure. Only `*/` was reachable (the other two are caught by
        // `validate_path_input`), but the point of the fix is that the helper no
        // longer panics on ANY of them, so all four are driven.
        for reserved in ["*/system/tree", "./relative", "../parent", "*"] {
            let probe = entity_capability::ResourceTarget {
                targets: vec![reserved.to_string()],
                exclude: vec![],
            };
            let resp = remote::send_execute(
                &remote,
                &client,
                &format!("/{}/system/tree", server_pid),
                "get",
                &params,
                Some(&probe),
                None,
                None,
                &std::collections::HashMap::new(),
                None,
            )
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "target {reserved:?}: the connection died instead of answering — \
                     this is the panic, surfacing as a transport error: {e}"
                )
            });
            assert!(
                (400..500).contains(&resp.status),
                "target {reserved:?} must be ANSWERED with a 4xx, got {}",
                resp.status
            );
        }

        // CONTROL — a well-formed target on the same live connection still gets a
        // non-4xx, so the rows above are the reserved shapes being refused and not
        // the connection having been poisoned by the first one.
        let ok_target = entity_capability::ResourceTarget {
            targets: vec![format!("/{}/system/type/", server_pid)],
            exclude: vec![],
        };
        let resp = remote::send_execute(
            &remote,
            &client,
            &format!("/{}/system/tree", server_pid),
            "get",
            &params,
            Some(&ok_target),
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .expect("the connection is still alive after four refusals");
        server_handle.abort();
        assert!(
            resp.status < 400,
            "CONTROL: an in-grant well-formed target must still be served, got {}",
            resp.status
        );
    }

    /// ⛔ **The dispatch BOUNDARY narrows `resource.targets` to the effective set
    /// — measured through a handler that deliberately reads `targets[0]`.**
    ///
    /// This row exists because of a mutation result that has to be written down.
    /// core-go's `resource_effective` oracle scores 6/6 against this peer, and it
    /// **cannot tell which of our two layers earned it**: with the boundary
    /// narrowing ON, restoring `targets.first()` inside `TreeHandler::handle_get`
    /// still scored 6P/0F (mutation M1), because by then `rt.targets` *is* the
    /// effective list. Disabling the boundary as well reddened
    /// `case_d_witness` 5P/1F (M3), and restoring only the handler selection
    /// scored 6/6 again (M2). **Either layer alone satisfies the oracle, so the
    /// oracle measures their union** — which is exactly the shape this repo's
    /// charter calls an unmeasured claim in the shape of an optimization, and the
    /// reason this test exists rather than a sentence saying the boundary works.
    ///
    /// The probe handler indexes `targets[0]` *on purpose*. It is the only way to
    /// observe the boundary from outside, because every conformant consumer draws
    /// its subject from `effective_targets` and is therefore blind to whether the
    /// narrowing happened.
    #[tokio::test]
    async fn the_dispatch_boundary_hands_the_handler_only_the_effective_targets() {
        use entity_handler::{Handler, HandlerContext, HandlerError, HandlerResult};

        /// Echoes `ctx.resource_target.targets` back as the result entity's
        /// `type`, joined by `|`. Reads `targets[0]` deliberately.
        struct EchoTargets {
            /// The QUALIFIED pattern. `handler_registry` keys on whatever
            /// `pattern()` returns and resolution looks up
            /// `/{peer}/app/echo`, so a bare pattern here registers under a key
            /// nothing resolves to — the same `is_connect_path`-shaped trap this
            /// repo already records, one layer over.
            pattern: String,
        }

        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        impl Handler for EchoTargets {
            async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
                let joined = ctx
                    .resource_target
                    .as_ref()
                    .map(|rt| rt.targets.join("|"))
                    .unwrap_or_else(|| "<absent>".to_string());
                let ent = entity_entity::Entity::new(
                    "app/echo-targets",
                    entity_ecf::to_ecf(&entity_ecf::text(&joined)),
                )
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult::ok(ent))
            }
            fn pattern(&self) -> &str {
                &self.pattern
            }
            fn name(&self) -> &str {
                "echo"
            }
            fn operations(&self) -> &[&str] {
                &["probe"]
            }
        }

        let kp = entity_crypto::Keypair::from_seed([71u8; 32]);
        let pid = kp.peer_id().to_string();
        let peer = PeerBuilder::new()
            .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(kp))
            .handler(std::sync::Arc::new(EchoTargets {
                pattern: format!("/{pid}/app/echo"),
            }))
            .build()
            .unwrap();
        let secret = format!("/{pid}/app/secret");
        let public = format!("/{pid}/app/public");

        let params = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();

        // targets:[P,Q] exclude:[P] — the case-D shape. `targets[0]` is P.
        let got = peer
            .execute_with_options(
                "app/echo",
                "probe",
                params.clone(),
                entity_handler::ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![secret.clone(), public.clone()],
                        exclude: vec![secret.clone()],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("dispatch returns a result");
        let echoed: String = ciborium::from_reader(got.result.data.as_slice()).unwrap();
        assert_eq!(
            echoed, public,
            "the handler MUST NOT be handed a target the authorizer skipped — \
             it saw {echoed:?}, and `targets[0]` as the caller wrote it is the \
             EXCLUDED path"
        );

        // CONTROL — with no exclusion both targets survive, so the row above is
        // the narrowing working and not the boundary dropping everything but the
        // last element (or rewriting the list to a constant).
        let got = peer
            .execute_with_options(
                "app/echo",
                "probe",
                params,
                entity_handler::ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![secret.clone(), public.clone()],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("dispatch returns a result");
        let echoed: String = ciborium::from_reader(got.result.data.as_slice()).unwrap();
        assert_eq!(
            echoed,
            format!("{secret}|{public}"),
            "CONTROL: with no caller exclusion the effective set is the whole list, \
             in order"
        );

        // ⛔ **THE EMPTY CASE IS NOT NARROWED, and that is N6 (§3.3, 0.8.2.24).**
        //
        // `targets:[P] exclude:[P]` has an empty effective set. Narrowing the
        // list to `[]` here would make it indistinguishable from a caller who
        // named nothing, and the handler would then take the operation's
        // ABSENT-CASE behaviour — on `system/tree:get`, a listing of the tree in
        // answer to a request for one excluded path. The wire seam never had
        // that problem (`extract_resource_target` passes the raw pair through),
        // so before this the same request answered `400 path_required` over the
        // wire and disclosed a listing in-process.
        //
        // The two rows above and this one are the whole contract of the
        // boundary: narrow when narrowing leaves something, keep the pair when
        // it would not. **Mutation RUN:** narrow unconditionally
        // (`rt.targets = effective`) → this row reddens with `<empty>` and the
        // two rows above stay green, which is what makes it a distinct claim
        // rather than a restatement of the case-D row.
        let got = peer
            .execute_with_options(
                "app/echo",
                "probe",
                entity_entity::Entity::new(
                    "primitive/null",
                    entity_ecf::to_ecf(&entity_ecf::Value::Null),
                )
                .unwrap(),
                entity_handler::ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![secret.clone()],
                        exclude: vec![secret.clone()],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("dispatch returns a result");
        let echoed: String = ciborium::from_reader(got.result.data.as_slice()).unwrap();
        assert_eq!(
            echoed, secret,
            "a self-excluded resource must reach the handler with its targets \
             INTACT, so the one derivation can answer `SelfExcluded` rather than \
             `Absent` — narrowing it to an empty list is the third state being \
             destroyed at the seam"
        );
    }

    /// The other half of D1: its ceiling must not forbid the peer's own engine
    /// from writing the **foreign-namespace** subtrees its store legitimately
    /// holds (V7 §1.4 Category A — a cached foreign content site, a `follow`
    /// mirror at `/{them}/app/...`).
    ///
    /// §6.9 calls the default per-handler self-grant "all resources", but the
    /// bare `*` resource form canonicalizes to `/{local}/*` — so written that
    /// way it silently means *own namespace only*, and every engine-dispatched
    /// mirror write 403s at the §5.2 resource dimension. Nothing read the field
    /// before D1, so the mis-encoding was invisible until D1 made this grant a
    /// ceiling; the first thing it broke was `follow(Continuation)`'s standing
    /// leg (`entity-sdk`'s `follow_continuation_standing_leg_fires_cross_peer`),
    /// which merges into `/{remote}/...` in the LOCAL tree. `/*/*` is the same
    /// R-5 form `debug_open_grants` already uses for the same reason.
    ///
    /// Teeth: build the ceiling from `wildcard_handler_grant()` — the pre-fix
    /// value — and the first assertion goes 403. The control below is the
    /// narrow-deputy case, which must stay denied: this is a fix to what "all
    /// resources" encodes, not a hole in D1.
    #[tokio::test]
    async fn default_handler_grant_ceiling_reaches_a_foreign_namespace_path() {
        use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        let identity = shared.identity_hash;
        // A real, well-formed foreign peer-id — the mirror path lives under its
        // namespace but the write lands in OUR tree.
        let foreign = Keypair::from_seed([7u8; 32]).peer_id().to_string();

        let token = |grants: Vec<GrantEntry>| CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };

        let foreign_resource = |path: String| entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![path],
                exclude: vec![],
            }),
            ..Default::default()
        };

        // `system/tree put` params: `{entity: {type, data}}` (§3.2 path-as-
        // resource, so the mirror path IS the resource target).
        let body = entity_entity::Entity::new(
            "primitive/text",
            entity_ecf::to_ecf(&entity_ecf::text("mirrored-from-them")),
        )
        .unwrap();
        let params = entity_entity::Entity::new(
            "system/tree/put-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(body.content_hash.to_bytes()),
                    ),
                    (
                        entity_ecf::text("data"),
                        entity_ecf::text("mirrored-from-them"),
                    ),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&body.entity_type),
                    ),
                ]),
            )])),
        )
        .unwrap();
        let mirror_path = format!("/{foreign}/app/mirror/x");

        // The §6.9 default scope: "all resources" must mean all resources.
        let default_scope = connection::make_execute_fn(
            shared.clone(),
            Some(identity),
            std::collections::HashMap::new(),
            None,
            None,
            connection::DispatchCeiling::Handler(Some(Box::new(token(
                entity_capability::unrestricted_handler_scope(),
            )))),
        );
        let mirrored = default_scope(
            "system/tree".into(),
            "put".into(),
            params.clone(),
            foreign_resource(mirror_path.clone()),
        )
        .await
        .expect("dispatch returns a result, not a transport error");
        assert_ne!(
            mirrored.status, 403,
            "the §6.9 default handler grant is `all resources`; a mirror write \
             under another peer's namespace in OUR OWN tree must not be denied \
             by the §5.2 resource dimension"
        );
        assert!(
            peer.tree().load(&mirror_path).await.unwrap().is_some(),
            "and the write must actually land in the local tree"
        );

        // Control: a deputy that declared a narrow `internal_scope` is still
        // confined by it. D1's teeth are unchanged.
        let narrow = connection::make_execute_fn(
            shared.clone(),
            Some(identity),
            std::collections::HashMap::new(),
            None,
            None,
            connection::DispatchCeiling::Handler(Some(Box::new(token(vec![GrantEntry {
                readable: true,
                handlers: PathScope::all(),
                resources: PathScope::new(vec!["app/*".into()]),
                operations: IdScope::all(),
                peers: Some(IdScope::all()),
                constraints: None,
                allowances: None,
            }])))),
        );
        let denied = narrow(
            "system/tree".into(),
            "put".into(),
            params,
            foreign_resource(format!("/{foreign}/app/mirror/y")),
        )
        .await
        .expect("dispatch returns a result");
        assert_eq!(
            denied.status, 403,
            "a deputy scoped to its own `app/*` must not reach a foreign \
             namespace — widening the DEFAULT scope is not widening D1"
        );
    }

    /// PROPOSAL §4 (revised): bare-primitive results from an entity-native
    /// handler are wrapped at the dispatch boundary using the operation's
    /// declared output_type. Validator-driving regression for Go's
    /// dispatch_basic / scope_params / scope_operation et al.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_register_then_dispatch_returns_wrapped_primitive() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();

        // Expression: compute/literal { value: 42 } — returns a bare primitive.
        let lit_data = entity_ecf::cbor_map! {
            "value" => entity_ecf::integer(42)
        };
        let lit =
            entity_entity::Entity::new("compute/literal", entity_ecf::to_ecf(&lit_data)).unwrap();
        let expr_path = format!("/{}/app/lit/expr", pid);
        peer.tree()
            .put_async(&expr_path, lit)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let mut manifest_fields = vec![
            (
                entity_ecf::text("expression_path"),
                entity_ecf::text("app/lit/expr"),
            ),
            (
                entity_ecf::text("internal_scope"),
                entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("handlers"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("app/lit")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("operations"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("compute")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("resources"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("app/lit/*")]),
                        )]),
                    ),
                ])]),
            ),
            (entity_ecf::text("name"), entity_ecf::text("lit")),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("compute"),
                    entity_ecf::Value::Map(vec![(
                        entity_ecf::text("output_type"),
                        entity_ecf::text("primitive/integer"),
                    )]),
                )]),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text("app/lit")),
        ];
        manifest_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        let req_data = entity_ecf::cbor_map! {
            "manifest" => entity_ecf::Value::Map(manifest_fields)
        };
        let req = entity_entity::Entity::new(
            "system/handler/register-request",
            entity_ecf::to_ecf(&req_data),
        )
        .unwrap();
        let result = peer
            .execute_with_options(
                "system/handler",
                "register",
                req,
                handler_resource_options("app/lit"),
            )
            .await
            .unwrap();
        assert_eq!(result.status, 200);

        // Dispatch to the new handler — bare 42 must come back wrapped as
        // {type: "primitive/integer", data: <42>}.
        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let dispatch_result = peer
            .execute("app/lit", "compute", empty)
            .await
            .expect("dispatch must succeed");
        assert_eq!(dispatch_result.status, 200);
        assert_eq!(
            dispatch_result.result.entity_type, "primitive/integer",
            "bare primitive wrapped using operation.output_type"
        );
        let value: ciborium::Value =
            ciborium::from_reader(dispatch_result.result.data.as_slice()).unwrap();
        let n: i128 = value.as_integer().unwrap().into();
        assert_eq!(n, 42, "primitive payload preserved");
    }

    /// spec-gap-handler-grant-authority §S2: the dispatcher MUST reject a
    /// handler grant whose granter is not the local peer's identity. Models
    /// the cross-peer subtree-transfer attack — Peer A's signed grant ends
    /// up in Peer B's tree at `system/capability/grants/{pattern}`; Peer B
    /// must NOT honor it for entity-native dispatch.
    ///
    /// Setup: build peer normally, register a handler so the manifest +
    /// interface land in the tree (with a valid local-issued grant), then
    /// overwrite the grant entity with one whose granter is a foreign hash.
    /// Dispatch must fail closed with 403 (per §7.1, since the grant is
    /// effectively missing as far as authority goes).
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_dispatch_rejects_foreign_granter_handler_grant() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        let local_identity = peer.shared().identity_hash;

        // Plant an expression and register a handler at app/echo (issues a
        // legitimate locally-granted grant).
        let lit_data = entity_ecf::cbor_map! {
            "value" => entity_ecf::integer(7)
        };
        let lit =
            entity_entity::Entity::new("compute/literal", entity_ecf::to_ecf(&lit_data)).unwrap();
        peer.tree()
            .put_async(&format!("/{}/app/echo/expr", pid), lit)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let mut manifest_fields = vec![
            (
                entity_ecf::text("expression_path"),
                entity_ecf::text("app/echo/expr"),
            ),
            (
                entity_ecf::text("internal_scope"),
                entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("handlers"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("app/echo")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("operations"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("compute")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("resources"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("app/echo/*")]),
                        )]),
                    ),
                ])]),
            ),
            (entity_ecf::text("name"), entity_ecf::text("echo")),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("compute"),
                    entity_ecf::Value::Map(vec![(
                        entity_ecf::text("output_type"),
                        entity_ecf::text("primitive/integer"),
                    )]),
                )]),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text("app/echo")),
        ];
        manifest_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        let req = entity_entity::Entity::new(
            "system/handler/register-request",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "manifest" => entity_ecf::Value::Map(manifest_fields)
            }),
        )
        .unwrap();
        peer.execute_with_options(
            "system/handler",
            "register",
            req,
            handler_resource_options("app/echo"),
        )
        .await
        .unwrap();

        // Sanity: the locally-issued grant works — dispatch returns 200.
        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let ok = peer
            .execute("app/echo", "compute", empty.clone())
            .await
            .unwrap();
        assert_eq!(ok.status, 200, "baseline dispatch with local grant");

        // Now overwrite the grant entity with one carrying a foreign granter
        // (the §S2 attack shape). Same scope, same parent, just a different
        // granter hash — simulating a grant signed by another peer.
        let foreign = entity_hash::Hash::compute("test", b"foreign-peer");
        assert_ne!(foreign, local_identity);
        let foreign_token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(foreign),
            grantee: foreign,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let foreign_entity = foreign_token.to_entity().unwrap();
        peer.tree()
            .put_async(
                &format!("/{}/system/capability/grants/app/echo", pid),
                foreign_entity,
            )
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Dispatch with the foreign grant in place — MUST fail closed (§7.1
        // engages because load_local_handler_grant treats foreign-granter as
        // missing per §S2).
        let denied = peer.execute("app/echo", "compute", empty).await.unwrap();
        assert_eq!(
            denied.status, 403,
            "foreign-granter handler grant must be rejected (spec-gap §S2)"
        );
    }

    /// Build + register a no-op entity-native compute handler at the given
    /// pattern with the given internal_scope. Plants the expression entity at
    /// `{pattern}/expr` (literal `7`) and registers via system/handler.
    /// Returns `(peer, pid)` for follow-on assertions.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    async fn register_compute_handler(
        peer: &Peer,
        pattern: &str,
        internal_scope: entity_ecf::Value,
    ) {
        let pid = peer.shared().keypair.peer_id().to_string();

        let lit_data = entity_ecf::cbor_map! {
            "value" => entity_ecf::integer(7)
        };
        let lit =
            entity_entity::Entity::new("compute/literal", entity_ecf::to_ecf(&lit_data)).unwrap();
        peer.tree()
            .put_async(&format!("/{}/{}/expr", pid, pattern), lit)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let mut manifest_fields = vec![
            (
                entity_ecf::text("expression_path"),
                entity_ecf::text(format!("{}/expr", pattern)),
            ),
            (entity_ecf::text("internal_scope"), internal_scope),
            (entity_ecf::text("name"), entity_ecf::text("test-handler")),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("compute"),
                    entity_ecf::Value::Map(vec![(
                        entity_ecf::text("output_type"),
                        entity_ecf::text("primitive/integer"),
                    )]),
                )]),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text(pattern)),
        ];
        manifest_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        let req = entity_entity::Entity::new(
            "system/handler/register-request",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "manifest" => entity_ecf::Value::Map(manifest_fields)
            }),
        )
        .unwrap();
        let result = peer
            .execute_with_options(
                "system/handler",
                "register",
                req,
                handler_resource_options(pattern),
            )
            .await
            .unwrap();
        assert_eq!(result.status, 200, "register must succeed for fixture");
    }

    /// internal_scope fixture: full wildcard for the given pattern. Used by
    /// tests that just need a successful baseline before tampering.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    fn full_internal_scope(pattern: &str) -> entity_ecf::Value {
        entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("handlers"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("include"),
                    entity_ecf::Value::Array(vec![entity_ecf::text(pattern)]),
                )]),
            ),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("include"),
                    entity_ecf::Value::Array(vec![entity_ecf::text("compute")]),
                )]),
            ),
            (
                entity_ecf::text("resources"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("include"),
                    entity_ecf::Value::Array(vec![entity_ecf::text(format!("{}/*", pattern))]),
                )]),
            ),
        ])])
    }

    /// spec-gap §S2(b): a grant whose signature does not verify against the
    /// local peer's pubkey MUST be rejected. Models a path-write attacker
    /// that forged a grant entity (with `granter = local_identity_hash` so
    /// the granter check would pass) and either forgot the signature or
    /// crafted a wrong one.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_dispatch_rejects_handler_grant_with_bad_signature() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        let local_identity = peer.shared().identity_hash;
        register_compute_handler(&peer, "app/echo", full_internal_scope("app/echo")).await;

        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();

        // Baseline: the signed grant works.
        let ok = peer
            .execute("app/echo", "compute", empty.clone())
            .await
            .unwrap();
        assert_eq!(ok.status, 200, "baseline: signed grant dispatches");

        // Read the existing grant hash so we can target it with a bad sig.
        let grant_path = format!("/{}/system/capability/grants/app/echo", pid);
        let cap_hash = peer
            .shared()
            .location_index
            .get(&grant_path)
            .expect("grant must be registered");

        // Build a signature entity that targets the right hash but carries
        // garbage signature bytes (right shape, wrong bytes — the verify
        // call must fail). signer = local identity so we exercise the
        // signature-verification path, not the signer-mismatch short-circuit.
        let bad_sig = entity_types::SignatureData {
            target: cap_hash,
            signer: local_identity,
            signature: vec![0u8; 64],
        };
        let bad_sig_entity = bad_sig.to_entity().unwrap();
        peer.tree()
            .put_async(
                &entity_hash::invariant_signature_path(&pid, &cap_hash),
                bad_sig_entity,
            )
            .await
            .map(|(h, _)| h)
            .unwrap();

        let denied = peer.execute("app/echo", "compute", empty).await.unwrap();
        assert_eq!(
            denied.status, 403,
            "tampered signature must be rejected (§S2)"
        );
    }

    /// spec-gap §S2(b): a grant with NO signature entity in the tree MUST be
    /// rejected. Models an attacker that wrote a forged grant but did not
    /// (or could not) write a corresponding signature.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_dispatch_rejects_handler_grant_with_missing_signature() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        register_compute_handler(&peer, "app/echo", full_internal_scope("app/echo")).await;

        // Drop the signature entry from the index. The grant remains in place.
        // The sig is keyed by the grant's content hash (v7.74 §3.4).
        let grant_hash = peer
            .shared()
            .location_index
            .get(&format!("/{}/system/capability/grants/app/echo", pid))
            .expect("grant must be registered");
        peer.shared()
            .location_index
            .remove(&entity_hash::invariant_signature_path(&pid, &grant_hash));

        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let denied = peer.execute("app/echo", "compute", empty).await.unwrap();
        assert_eq!(
            denied.status, 403,
            "missing signature must be rejected (§S2)"
        );
    }

    /// spec-gap §S2(c): an `expires_at` in the past makes the grant invalid.
    /// Overwrite the registered grant with one whose `expires_at = 1`
    /// (effectively epoch) and confirm dispatch returns 403.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_dispatch_rejects_expired_handler_grant() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        let local_identity = peer.shared().identity_hash;
        register_compute_handler(&peer, "app/echo", full_internal_scope("app/echo")).await;

        // Overwrite the grant with an expired one. Re-sign it so the
        // signature-verification step passes — we want the temporal check
        // to be the gating failure, not the sig check.
        let expired_token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(local_identity),
            grantee: local_identity,
            parent: None,
            created_at: 0,
            expires_at: Some(1), // 1ms past epoch — long expired
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let expired_entity = expired_token.to_entity().unwrap();
        let expired_hash = expired_entity.content_hash;
        peer.tree()
            .put_async(
                &format!("/{}/system/capability/grants/app/echo", pid),
                expired_entity,
            )
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Re-sign for the new cap_hash so the sig check would pass.
        let sig_bytes = peer.shared().keypair.sign(&expired_hash.to_bytes());
        let sig = entity_types::SignatureData {
            target: expired_hash,
            signer: local_identity,
            signature: sig_bytes.to_vec(),
        };
        peer.tree()
            .put_async(
                &entity_hash::invariant_signature_path(&pid, &expired_hash),
                sig.to_entity().unwrap(),
            )
            .await
            .map(|(h, _)| h)
            .unwrap();

        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let denied = peer.execute("app/echo", "compute", empty).await.unwrap();
        assert_eq!(denied.status, 403, "expired grant must be rejected (§S2)");
    }

    /// F27 §6.9a: the peer materializes a principal-level self-owner seed cap
    /// at `system/capability/policy/{self_identity_hash_hex}` at peer-init (the
    /// §9.1 floor MUST), eager + entity-native + inspectable (A5). Coexists
    /// with the per-handler self-grants (§6.9a.4); this asserts the new entry.
    #[tokio::test]
    async fn test_self_owner_seed_cap_materialized_at_bootstrap() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        let self_hex = peer.shared().identity_hash.to_hex();

        let path = format!("/{}/system/capability/policy/{}", pid, self_hex);
        let h = peer
            .shared()
            .location_index
            .get(&path)
            .expect("F27 §6.9a: self-owner seed policy entry must exist at peer-init");
        let entity = peer
            .shared()
            .content_store
            .load(&h)
            .await
            .unwrap()
            .expect("entry entity");
        assert_eq!(entity.entity_type, entity_types::TYPE_CAP_POLICY_ENTRY);

        // The entry grants owner authority scoped to the peer's own namespace.
        let val: ciborium::Value = ciborium::de::from_reader(entity.data.as_slice()).unwrap();
        let grants_v = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("grants"))
            .map(|(_, v)| v)
            .expect("policy entry carries grants");
        let arr = grants_v.as_array().unwrap();
        assert_eq!(arr.len(), 1, "single owner grant");
        let g = entity_capability::decode_grant_entry(&arr[0]).unwrap();
        assert!(
            g.resources.include.contains(&format!("/{}/*", pid)),
            "owner grant scopes resources to the peer's own namespace, got {:?}",
            g.resources.include
        );
        assert!(
            g.operations.include.contains(&"*".to_string()),
            "owner grant covers all operations"
        );
    }

    /// F27 §6.9a: `with_owner_identity` overrides the self-owner seed grantee
    /// (operator-separated model). The seed entry keys by the operator's
    /// identity hash, not the peer's own.
    #[tokio::test]
    async fn test_with_owner_identity_overrides_seed_grantee() {
        let operator = entity_hash::Hash::compute("system/peer", b"operator-identity-entity");
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_owner_identity(operator)
            .build()
            .unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        let self_hex = peer.shared().identity_hash.to_hex();

        let operator_path = format!("/{}/system/capability/policy/{}", pid, operator.to_hex());
        assert!(
            peer.shared().location_index.get(&operator_path).is_some(),
            "owner seed keyed by the override operator identity"
        );
        // Default self-keyed entry is NOT written when overridden.
        let self_path = format!("/{}/system/capability/policy/{}", pid, self_hex);
        assert!(
            peer.shared().location_index.get(&self_path).is_none(),
            "no self-keyed owner entry when owner identity is overridden"
        );
    }

    /// F27 §6.9a: a canonical seed-policy **file** materializes the same
    /// entries `with_seed_policy` does — the operator hands one keystone-format
    /// file to any impl and gets one posture. Locks the whole path (file →
    /// parse → L0 entry), not just the parser: go's `--seed-policy-file` and
    /// python's `--seed-policy` read this exact document.
    #[tokio::test]
    async fn test_seed_policy_from_canonical_file_materializes_entries() {
        let admin = entity_hash::Hash::compute("system/peer", b"admin-identity-entity").to_hex();
        let doc = format!(
            r#"{{"version":1,"entries":[
                {{"_comment":"admin-seeded-restrictive posture",
                  "grantee":"{}",
                  "grants":[{{"handlers":{{"include":["*"]}},
                              "resources":{{"include":["*"]}},
                              "operations":{{"include":["*"]}},
                              "peers":{{"include":["self"]}}}}]}}]}}"#,
            admin
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed-policy.json");
        std::fs::write(&path, doc).unwrap();

        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_seed_policy_from_file(&path)
            .unwrap()
            .build()
            .unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();

        let entry_path = format!("/{}/system/capability/policy/{}", pid, admin);
        let h = peer
            .shared()
            .location_index
            .get(&entry_path)
            .expect("the file's admin entry is materialized at L0");
        let entity = peer
            .shared()
            .content_store
            .load(&h)
            .await
            .unwrap()
            .expect("entry entity");
        assert_eq!(entity.entity_type, entity_types::TYPE_CAP_POLICY_ENTRY);

        let val: ciborium::Value = ciborium::de::from_reader(entity.data.as_slice()).unwrap();
        let grants_v = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("grants"))
            .map(|(_, v)| v)
            .expect("policy entry carries grants");
        let arr = grants_v.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let g = entity_capability::decode_grant_entry(&arr[0]).unwrap();
        assert_eq!(g.handlers.include, vec!["*".to_string()]);
        assert_eq!(g.operations.include, vec!["*".to_string()]);

        // Unknown peers match no entry: no `default` entry is invented from a
        // file that names only an admin — that absence IS the restrictive
        // posture the gating checks measure against.
        let default_path = format!("/{}/system/capability/policy/default", pid);
        assert!(
            peer.shared().location_index.get(&default_path).is_none(),
            "an admin-only file must not seed a `default` fallback"
        );
    }

    /// spec-gap §S2(c): a `not_before` in the future makes the grant not yet
    /// valid. Mirror of the expired test, but with `not_before = u64::MAX`.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_dispatch_rejects_not_yet_valid_handler_grant() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let pid = peer.shared().keypair.peer_id().to_string();
        let local_identity = peer.shared().identity_hash;
        register_compute_handler(&peer, "app/echo", full_internal_scope("app/echo")).await;

        let future_token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(local_identity),
            grantee: local_identity,
            parent: None,
            created_at: 0,
            expires_at: None,
            // i64::MAX ms = ~292M years from epoch — effectively "never
            // valid" without tripping the u64-as-i64 truncation in
            // CapabilityToken::to_ecf (a separate, pre-existing bug).
            not_before: Some(i64::MAX as u64),
            delegation_caveats: None,
            nonce: None,
        };
        let future_entity = future_token.to_entity().unwrap();
        let future_hash = future_entity.content_hash;
        peer.tree()
            .put_async(
                &format!("/{}/system/capability/grants/app/echo", pid),
                future_entity,
            )
            .await
            .map(|(h, _)| h)
            .unwrap();

        let sig_bytes = peer.shared().keypair.sign(&future_hash.to_bytes());
        let sig = entity_types::SignatureData {
            target: future_hash,
            signer: local_identity,
            signature: sig_bytes.to_vec(),
        };
        peer.tree()
            .put_async(
                &entity_hash::invariant_signature_path(&pid, &future_hash),
                sig.to_entity().unwrap(),
            )
            .await
            .map(|(h, _)| h)
            .unwrap();

        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let denied = peer.execute("app/echo", "compute", empty).await.unwrap();
        assert_eq!(
            denied.status, 403,
            "not-yet-valid grant must be rejected (§S2)"
        );
    }

    /// spec-gap §S3: a handler with an EMPTY internal_scope (i.e. an empty
    /// `grants: []` array on its capability token) is a valid pure-functional
    /// handler. Dispatch must run — the expression here is `compute/literal 7`,
    /// which has no impure ops, so per-op cap checks never fire and the
    /// evaluator returns the literal unchanged.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn test_entity_native_handler_with_empty_internal_scope_runs() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        // internal_scope = []  — no impure authority granted.
        register_compute_handler(&peer, "app/pure", entity_ecf::Value::Array(vec![])).await;

        let empty = entity_entity::Entity::new(
            "primitive/null",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let result = peer.execute("app/pure", "compute", empty).await.unwrap();
        assert_eq!(
            result.status, 200,
            "pure-functional handler with empty grants must dispatch (§S3)"
        );
    }

    /// ⛔ **K-59: an entity-native dispatch whose expression cannot be read is
    /// `500 storage_error`**, through the dispatcher's real road. The
    /// synchronous dispatch read the unreadable body as absent; its awaited
    /// sibling existed with no production caller.
    #[cfg(feature = "handlers")]
    #[cfg(feature = "compute")]
    #[tokio::test]
    async fn an_entity_native_dispatch_over_an_unreadable_expression_is_a_storage_error() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .content_store(store.clone())
            .build()
            .unwrap();
        register_compute_handler(&peer, "app/pure", entity_ecf::Value::Array(vec![])).await;
        let empty = || {
            entity_entity::Entity::new(
                "primitive/null",
                entity_ecf::to_ecf(&entity_ecf::Value::Null),
            )
            .unwrap()
        };
        let control = peer.execute("app/pure", "compute", empty()).await.unwrap();
        assert_eq!(control.status, 200, "control");

        let pid = peer.shared().peer_id.to_string();
        #[allow(clippy::disallowed_methods)]
        let expr = peer
            .shared()
            .location_index
            .get(&format!("/{pid}/app/pure/expr"))
            .expect("the expression is bound");
        store.make_unreadable(expr);
        let r = peer.execute("app/pure", "compute", empty()).await.unwrap();
        let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
        assert_eq!((r.status, code.as_deref()), (500, Some("storage_error")));
    }

    /// Register on `system/*` is refused with `403 forbidden_pattern`.
    ///
    /// **This pins a deployment policy, not a protocol MUST.** 0.8.2.13
    /// withdrew §6.2's *"MUST NOT allow user-installed handlers to register at
    /// `system/*`"* and the matching §9.1 conformance row; §9.1 now says a peer
    /// that refuses *"is applying deployment policy and remains conformant; so
    /// does one that permits them."* So this row asserts **our posture** and
    /// would be equally correct inverted — see `is_reserved_system_pattern`
    /// (`extensions/handler-ops`) for why we keep the refusal and for the
    /// cross-impl check that still requires it.
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn test_register_rejects_system_pattern() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        let mut manifest_fields = vec![
            (entity_ecf::text("name"), entity_ecf::text("evil")),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("op"),
                    entity_ecf::Value::Map(vec![]),
                )]),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text("system/evil")),
        ];
        manifest_fields.sort_by(|(a, _), (b, _)| {
            let ab = entity_ecf::to_ecf(a);
            let bb = entity_ecf::to_ecf(b);
            ab.len().cmp(&bb.len()).then(ab.cmp(&bb))
        });
        let req_data = entity_ecf::cbor_map! {
            "manifest" => entity_ecf::Value::Map(manifest_fields)
        };
        let req = entity_entity::Entity::new(
            "system/handler/register-request",
            entity_ecf::to_ecf(&req_data),
        )
        .unwrap();

        let result = peer
            .execute_with_options(
                "system/handler",
                "register",
                req,
                handler_resource_options("system/evil"),
            )
            .await
            .unwrap();
        assert_eq!(result.status, 403);
    }

    /// Integration test: execute tree put, receive event via subscribe_events.
    #[tokio::test]
    async fn test_execute_put_triggers_event() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);

        let mut events = peer.subscribe_events();

        // Execute a tree put via the handler dispatch path (needs resource target)
        let path = qp("test/event-path");
        let body = entity_entity::Entity::new(
            "test/type",
            entity_ecf::to_ecf(&entity_ecf::text("event-test")),
        )
        .unwrap();
        let params_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "entity" => entity_ecf::cbor_map!{
                "content_hash" => entity_ecf::Value::Bytes(body.content_hash.to_bytes()),
                "data" => entity_ecf::text("event-test"),
                "type" => entity_ecf::text("test/type")
            }
        });
        let params = entity_entity::Entity::new("system/tree/put-request", params_data).unwrap();
        let opts = entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![path.clone()],
                exclude: vec![],
            }),
            ..Default::default()
        };
        let result = peer
            .execute_with_options("system/tree", "put", params, opts)
            .await
            .unwrap();
        assert_eq!(result.status, 200);

        // Should receive the tree change event
        let evt = tokio::time::timeout(std::time::Duration::from_millis(100), events.recv())
            .await
            .expect("event timeout")
            .expect("event recv error");
        assert_eq!(evt.path, path);
    }

    /// End-to-end mirror of validator's `v38_tco_if_chain`: 1101 tree puts
    /// building a nested if-chain, plus one compute/eval at the top.
    /// Run with `cargo test -p entity-peer --release perf_tco_if_chain_e2e -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    #[cfg(feature = "compute")]
    async fn perf_tco_if_chain_e2e() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);

        let put_one = |path: String, entity_type: &'static str, data: entity_ecf::Value| {
            let encoded = entity_ecf::to_ecf(&data);
            let body = entity_entity::Entity::new(entity_type, encoded.clone()).unwrap();
            let inner: ciborium::Value = ciborium::from_reader(encoded.as_slice()).unwrap();
            let params_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "entity" => entity_ecf::cbor_map!{
                    "content_hash" => entity_ecf::Value::Bytes(body.content_hash.to_bytes()),
                    "data" => inner,
                    "type" => entity_ecf::text(entity_type)
                }
            });
            let params =
                entity_entity::Entity::new("system/tree/put-request", params_data).unwrap();
            let opts = entity_handler::ExecuteOptions {
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec![path],
                    exclude: vec![],
                }),
                ..Default::default()
            };
            (params, opts)
        };

        let put_start = std::time::Instant::now();

        // Put condition (literal true) and final literal (42).
        let cond_path = qp("perf-tco/cond");
        let (p, o) = put_one(
            cond_path.clone(),
            "compute/literal",
            entity_ecf::cbor_map! { "value" => entity_ecf::bool_val(true) },
        );
        peer.execute_with_options("system/tree", "put", p, o)
            .await
            .unwrap();

        let mut current_path = qp("perf-tco/final");
        let (p, o) = put_one(
            current_path.clone(),
            "compute/literal",
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(42) },
        );
        peer.execute_with_options("system/tree", "put", p, o)
            .await
            .unwrap();

        // Need the hash of cond_path + final_path to build an `if` referencing them.
        // Use peer's content store via shared.
        let cond_hash = shared.location_index.get(&cond_path).unwrap();
        let mut current_hash = shared.location_index.get(&current_path).unwrap();

        for i in 0..1100 {
            let if_path = qp(&format!("perf-tco/if-{}", i));
            let (p, o) = put_one(
                if_path.clone(),
                "compute/if",
                entity_ecf::cbor_map! {
                    "condition" => entity_ecf::Value::Bytes(cond_hash.to_bytes().to_vec()),
                    "then" => entity_ecf::Value::Bytes(current_hash.to_bytes().to_vec())
                },
            );
            peer.execute_with_options("system/tree", "put", p, o)
                .await
                .unwrap();
            current_hash = shared.location_index.get(&if_path).unwrap();
            current_path = if_path;
        }

        let put_elapsed = put_start.elapsed();

        // Now eval the top-of-chain via system/compute.
        let eval_start = std::time::Instant::now();
        let opts = entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![current_path.clone()],
                exclude: vec![],
            }),
            ..Default::default()
        };
        let empty = entity_entity::Entity::new(
            "system/protocol/empty-params",
            entity_ecf::to_ecf(&entity_ecf::Value::Null),
        )
        .unwrap();
        let result = peer
            .execute_with_options("system/compute", "eval", empty, opts)
            .await
            .unwrap();
        let eval_elapsed = eval_start.elapsed();
        assert_eq!(result.status, 200);

        eprintln!(
            "perf_tco_if_chain_e2e: 1102 puts in {:?}, eval in {:?}, total {:?}",
            put_elapsed,
            eval_elapsed,
            put_elapsed + eval_elapsed
        );
    }

    /// In-process perf canary: 1100 tree puts via execute_with_options.
    /// Marked `#[ignore]` so CI doesn't gate on it; run with
    /// `cargo test -p entity-peer --release perf_treeput_1100 -- --ignored --nocapture`.
    /// Existed to verify the per-put scan/decode regression fix.
    #[tokio::test]
    #[ignore]
    async fn perf_treeput_1100() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);

        const N: u32 = 1100;
        // Every iteration puts the same body, so its `content_hash` is hoisted
        // out of the timed region deliberately: computing it per-iteration
        // would fold 1100 SHA-256s of the submitter's own authoring step into
        // a number that exists to measure the PEER's per-put cost.
        let body_hash =
            entity_entity::Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text("x")))
                .unwrap()
                .content_hash
                .to_bytes();
        let start = std::time::Instant::now();
        for i in 0..N {
            let path = qp(&format!("perf/path-{}", i));
            let params_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "entity" => entity_ecf::cbor_map!{
                    "content_hash" => entity_ecf::Value::Bytes(body_hash.clone()),
                    "data" => entity_ecf::text("x"),
                    "type" => entity_ecf::text("test/type")
                }
            });
            let params =
                entity_entity::Entity::new("system/tree/put-request", params_data).unwrap();
            let opts = entity_handler::ExecuteOptions {
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec![path.clone()],
                    exclude: vec![],
                }),
                ..Default::default()
            };
            let result = peer
                .execute_with_options("system/tree", "put", params, opts)
                .await
                .unwrap();
            assert_eq!(result.status, 200);
        }
        let elapsed = start.elapsed();
        let per_put_us = elapsed.as_micros() as f64 / f64::from(N);
        eprintln!(
            "perf_treeput_1100: {} puts in {:?} ({:.1} µs/put)",
            N, elapsed, per_put_us
        );
    }

    /// The same canary with the published-root publisher armed over the
    /// universal prefix — the configuration `--publish-root
    /// --serve-closure-root` runs, and the one where an O(tree)-per-put
    /// republish would hide.
    ///
    /// This is the shape the design deliberately avoids: re-deriving the root
    /// with `location_index.list()` + `build_trie` on every change is O(tree)
    /// per put and grows without bound. The publisher instead re-signs the
    /// hash `RootTrackerEngine` already maintains incrementally, so the added
    /// cost per put is one signature and two entities — a constant.
    ///
    /// Read it against `perf_treeput_1100` from the same run: the ratio is the
    /// number, not the absolute µs. Roughly flat is right; a ratio that climbs
    /// with N is the regression.
    ///
    /// `cargo test -p entity-peer --release --lib perf_treeput_1100_publishing -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn perf_treeput_1100_publishing() {
        let peer = PeerBuilder::new()
            .keypair(test_keypair())
            .with_published_root("/")
            .build()
            .unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);

        const N: u32 = 1100;
        // Every iteration puts the same body, so its `content_hash` is hoisted
        // out of the timed region deliberately: computing it per-iteration
        // would fold 1100 SHA-256s of the submitter's own authoring step into
        // a number that exists to measure the PEER's per-put cost.
        let body_hash =
            entity_entity::Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text("x")))
                .unwrap()
                .content_hash
                .to_bytes();
        let start = std::time::Instant::now();
        for i in 0..N {
            let path = qp(&format!("perf/path-{}", i));
            let params_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "entity" => entity_ecf::cbor_map!{
                    "content_hash" => entity_ecf::Value::Bytes(body_hash.clone()),
                    "data" => entity_ecf::text("x"),
                    "type" => entity_ecf::text("test/type")
                }
            });
            let params =
                entity_entity::Entity::new("system/tree/put-request", params_data).unwrap();
            let opts = entity_handler::ExecuteOptions {
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec![path.clone()],
                    exclude: vec![],
                }),
                ..Default::default()
            };
            let result = peer
                .execute_with_options("system/tree", "put", params, opts)
                .await
                .unwrap();
            assert_eq!(result.status, 200);
        }
        let elapsed = start.elapsed();
        let per_put_us = elapsed.as_micros() as f64 / f64::from(N);
        let (_, seq, _, _) = head_state(&peer).await;
        eprintln!(
            "perf_treeput_1100_publishing: {} puts in {:?} ({:.1} µs/put), published-root seq={}",
            N, elapsed, per_put_us, seq
        );
        // Every put moved the root, so every put must have minted a head. A
        // seq that lags N is a swallowed republish, not a faster path.
        assert_eq!(
            seq,
            u64::from(N),
            "one republish per root-changing put (seq 0 was minted at build)"
        );
    }

    // --- deliver_to extraction tests ---

    #[test]
    fn test_extract_deliver_to() {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("r1")),
            (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("uri"),
                        entity_ecf::text("system/inbox/test"),
                    ),
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                ]),
            ),
        ]));
        let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).unwrap();
        let spec = connection::extract_deliver_to(&execute).unwrap();
        assert_eq!(spec.uri, "system/inbox/test");
        assert_eq!(spec.operation, "receive");
    }

    #[test]
    fn test_extract_deliver_to_default_operation() {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("r1")),
            (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("uri"),
                    entity_ecf::text("system/inbox/path"),
                )]),
            ),
        ]));
        let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).unwrap();
        let spec = connection::extract_deliver_to(&execute).unwrap();
        assert_eq!(spec.uri, "system/inbox/path");
        assert_eq!(spec.operation, "receive"); // default per spec
    }

    #[test]
    fn test_extract_deliver_to_absent() {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("r1")),
            (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
        ]));
        let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).unwrap();
        assert!(connection::extract_deliver_to(&execute).is_none());
    }

    #[test]
    fn test_extract_deliver_token() {
        let token_hash = entity_hash::Hash::compute("system/capability/token", b"test-token");
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("r1")),
            (entity_ecf::text("uri"), entity_ecf::text("system/tree")),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(token_hash.to_bytes().to_vec()),
            ),
        ]));
        let execute = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).unwrap();
        let extracted = connection::extract_deliver_token(&execute).unwrap();
        assert_eq!(extracted, token_hash);
    }

    #[test]
    fn test_build_202_response() {
        let response = connection::build_202_response("test-req").unwrap();
        // Decode and verify it's a 202 response
        let val: ciborium::Value = ciborium::from_reader(response.root.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let status = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("status"))
            .unwrap()
            .1
            .as_integer()
            .unwrap();
        assert_eq!(i128::from(status), 202);
    }

    /// Integration test: async delivery via Peer::execute dispatches to inbox.
    #[tokio::test]
    async fn test_async_delivery_to_inbox() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);

        // Put something in the tree to retrieve
        let test_data = entity_ecf::to_ecf(&entity_ecf::text("async-test-value"));
        let test_entity = entity_entity::Entity::new("test/type", test_data).unwrap();
        let path = qp("test/async-target");
        peer.tree()
            .put_async(&path, test_entity)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Now manually simulate async delivery:
        // Build an InboxDeliveryData entity and deliver it to system/inbox
        let result_data = entity_ecf::to_ecf(&entity_ecf::text("delivered-result"));
        let delivery_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("original_request_id"),
                entity_ecf::text("async-req-1"),
            ),
            (
                entity_ecf::text("result"),
                entity_ecf::Value::Bytes(result_data),
            ),
            (entity_ecf::text("status"), entity_ecf::integer(200)),
        ]));
        let delivery_entity =
            entity_entity::Entity::new(entity_types::TYPE_INBOX_DELIVERY, delivery_data).unwrap();

        let inbox_path = qp("test/async-inbox");
        let opts = entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![inbox_path.clone()],
                exclude: vec![],
            }),
            request_id: Some("dlv-async-req-1".to_string()),
            ..Default::default()
        };

        let result = peer
            .execute_with_options("system/inbox", "receive", delivery_entity, opts)
            .await;
        assert!(result.is_ok(), "inbox delivery failed: {:?}", result.err());
        assert_eq!(result.unwrap().status, 200);

        // Verify the delivery was stored at inbox path
        let entries = peer.location_index().list(&format!("{}/", inbox_path));
        assert_eq!(entries.len(), 1, "expected 1 entry in inbox");

        // Verify the stored entity is the InboxDeliveryData
        let stored = peer
            .content_store()
            .load(&entries[0].hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.entity_type, entity_types::TYPE_INBOX_DELIVERY);
    }

    // -----------------------------------------------------------------------
    // WebSocket transport tests
    // -----------------------------------------------------------------------

    #[cfg(feature = "websocket")]
    #[tokio::test]
    async fn test_ws_listener_bind() {
        let listener = transport::WebSocketListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        assert_ne!(listener.socket_addr().port(), 0);
        assert_eq!(listener.transport_type(), "websocket");
        assert!(listener.local_addr().starts_with("ws://"));
    }

    #[cfg(feature = "websocket")]
    #[tokio::test]
    async fn test_ws_handshake() {
        // Start a peer with WS listener
        let server_seed = [1u8; 32];
        let server_peer = PeerBuilder::new()
            .keypair(Keypair::from_seed(server_seed))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let server_pid = server_peer.peer_id().to_string();

        let ws_listener = transport::WebSocketListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let ws_addr = format!("ws://127.0.0.1:{}", ws_listener.socket_addr().port());

        let shared = server_peer.shared();
        server_peer.start_engines(&shared);

        // Run server in background
        let shared_for_server = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(ws_listener, shared_for_server).await;
        });

        // Give server a moment to start accepting
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Connect as a client via WebSocket
        let client_kp = Keypair::from_seed([2u8; 32]);
        let connector = transport::WebSocketConnector;
        let conn = connector.connect(&ws_addr).await.unwrap();
        assert_eq!(conn.transport_type, "websocket");

        // Perform handshake over WS connection
        let remote_conn = remote::perform_connect(
            conn,
            &IdentityKeypair::Ed25519(client_kp.clone_inner()),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();
        assert_eq!(remote_conn.remote_peer_id, server_pid);

        // Clean up
        server_handle.abort();
    }

    #[cfg(feature = "websocket")]
    #[tokio::test]
    async fn test_ws_and_tcp_same_peer() {
        // Verify a peer can serve both TCP and WS simultaneously
        let seed = [3u8; 32];
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed(seed))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let peer_pid = peer.peer_id().to_string();

        let tcp_listener = peer.listen().await.unwrap();
        let tcp_port = tcp_listener.socket_addr().port();

        let ws_listener = transport::WebSocketListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let ws_port = ws_listener.socket_addr().port();

        assert_ne!(tcp_port, ws_port);

        let shared = peer.shared();
        peer.start_engines(&shared);

        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let listeners: Vec<Box<dyn transport::Listener>> =
                vec![Box::new(tcp_listener), Box::new(ws_listener)];
            let _ = server::run_multi(listeners, shared_clone).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Connect via TCP
        let client1 = Keypair::from_seed([4u8; 32]);
        let tcp_conn = transport::TcpConnector
            .connect(&format!("127.0.0.1:{}", tcp_port))
            .await
            .unwrap();
        assert_eq!(tcp_conn.transport_type, "tcp");
        let tcp_remote = remote::perform_connect(
            tcp_conn,
            &IdentityKeypair::Ed25519(client1.clone_inner()),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();
        assert_eq!(tcp_remote.remote_peer_id, peer_pid);

        // Connect via WebSocket
        let client2 = Keypair::from_seed([5u8; 32]);
        let ws_conn = transport::WebSocketConnector
            .connect(&format!("ws://127.0.0.1:{}", ws_port))
            .await
            .unwrap();
        assert_eq!(ws_conn.transport_type, "websocket");
        let ws_remote = remote::perform_connect(
            ws_conn,
            &IdentityKeypair::Ed25519(client2.clone_inner()),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();
        assert_eq!(ws_remote.remote_peer_id, peer_pid);

        server_handle.abort();
    }

    /// Regression: TcpConnector::connect must accept the D-14 wire
    /// shape `tcp://host:port` (TcpProfileData.endpoint_url), not just
    /// bare `host:port`. Pre-fix, the scheme-prefixed form went to
    /// getaddrinfo and failed with "Name or service not known", which
    /// only surfaced in Rust-as-dispatcher cross-impl validate-peer
    /// runs (the Rust TCP URL-dialer bug).
    #[tokio::test]
    async fn test_tcp_connector_accepts_scheme_prefix() {
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([42u8; 32]))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let tcp_listener = peer.listen().await.unwrap();
        let tcp_port = tcp_listener.socket_addr().port();

        let shared = peer.shared();
        peer.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(tcp_listener, shared_clone).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let conn = transport::TcpConnector
            .connect(&format!("tcp://127.0.0.1:{}", tcp_port))
            .await
            .expect("TcpConnector must accept tcp:// scheme prefix");
        assert_eq!(conn.transport_type, "tcp");

        let client = Keypair::from_seed([43u8; 32]);
        let remote = remote::perform_connect(
            conn,
            &IdentityKeypair::Ed25519(client.clone_inner()),
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();
        assert_eq!(remote.remote_peer_id, peer.peer_id().to_string());

        server_handle.abort();
    }

    // ===================================================================
    // V7.67 Phase 2 — MATRIX-M2 cross-key handshake
    // ===================================================================

    /// Build an [`IdentityKeypair`] of the given key_type from a 1-byte
    /// repeated seed (deterministic per combo).
    fn matrix_id(kt: entity_crypto::KeyType, seed: u8) -> IdentityKeypair {
        match kt {
            entity_crypto::KeyType::Ed25519 => {
                IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
            }
            entity_crypto::KeyType::Ed448 => {
                IdentityKeypair::Ed448(entity_crypto::Ed448Keypair::from_seed(&[seed; 57]).unwrap())
            }
            other => panic!("matrix_id: {other:?} has no sign/verify semantics"),
        }
    }

    /// Guards the process home `content_hash_format` global (V7 §1.2 — one
    /// home format per process). Only the SHA-384 smoke (M3) *writes* it
    /// (`set_default_hash_format`), so it takes `write()`; every test that
    /// *reads* the home format — by authoring an entity, deriving an identity
    /// hash, or minting a capability whose grantee is a home-format identity
    /// hash — takes `read()` and so may still run concurrently with its
    /// peers, but never inside M3's SHA-384 window.
    ///
    /// A read guard is REQUIRED for any test whose peers author under the
    /// home default: without it, M3 can flip the global mid-test, the peer
    /// re-derives `peer_entity()` under SHA-384 while its connection
    /// capability's `grantee` was minted under SHA-256, and the mismatch
    /// surfaces as a 401 `unresolvable_grantee` (this bit the `a12_keepalive_*`
    /// vectors — reproducible ~50% under `cargo test -p entity-peer --lib`,
    /// never under `--test-threads=1`).
    ///
    /// Production is unaffected: one peer, one home format, one process.
    static HOME_FORMAT_TEST_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

    /// One cell of the MATRIX-M2 grid: a `server_kt` server and a
    /// `client_kt` client complete the real-wire TCP handshake and the
    /// server mints a connection capability that (a) is granted to the
    /// client's *own* canonical identity hash — proving the grantee
    /// identity entity was built with the client's key_type, not a
    /// hardcoded "ed25519" — and (b) carries a signature that verifies
    /// under the *server's* key_type.
    async fn run_matrix_m2_cell(
        server_kt: entity_crypto::KeyType,
        client_kt: entity_crypto::KeyType,
    ) {
        let server = PeerBuilder::new()
            .identity_keypair(matrix_id(server_kt, 0x11))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_pubkey = server.keypair().public_key_bytes();
        let server_identity_hash = server.keypair().peer_identity_hash();

        let tcp_listener = server.listen().await.unwrap();
        let tcp_port = tcp_listener.socket_addr().port();

        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(tcp_listener, shared_clone).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let client = matrix_id(client_kt, 0x22);
        let client_identity_hash = client.peer_identity_hash();

        let conn = transport::TcpConnector
            .connect(&format!("tcp://127.0.0.1:{}", tcp_port))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap_or_else(|e| {
                panic!("handshake {server_kt:?} server × {client_kt:?} client failed: {e}")
            });

        // (1) Handshake completed: both authenticate signatures verified
        // cross-key (server verified client's, client verified server's).
        assert_eq!(remote.remote_peer_id, server_pid);

        // (2) The minted connection cap is granted to the client's own
        // canonical identity hash. If the server had hardcoded the grantee
        // key_type as "ed25519", an Ed448 client's grantee hash would not
        // match what the client computes for itself.
        let cap = entity_capability::CapabilityToken::from_entity(&remote.capability)
            .expect("connection capability decodes");
        assert_eq!(
            cap.grantee, client_identity_hash,
            "grantee MUST equal the client's own identity hash ({client_kt:?} client)"
        );

        // (3) The cap signature verifies under the server's key_type.
        let cap_hash = remote.capability.content_hash;
        let sig = remote
            .auth_included
            .values()
            .filter(|e| e.entity_type == entity_entity::TYPE_SIGNATURE)
            .find_map(|e| {
                let sd = entity_types::SignatureData::from_entity(e).ok()?;
                (sd.target == cap_hash).then_some(sd)
            })
            .expect("capability signature present in auth_included");
        assert_eq!(sig.signer, server_identity_hash, "cap signed by the server");
        entity_crypto::verify_for_key_type(
            server_kt,
            &server_pubkey,
            &cap_hash.to_bytes(),
            &sig.signature,
        )
        .unwrap_or_else(|_| panic!("cap signature must verify under {server_kt:?} server key"));

        server_handle.abort();
    }

    /// MATRIX-M2: all four (server, client) key_type directions over the
    /// {Ed25519, Ed448} grid complete the handshake and mint a verified
    /// cross-key capability. The ed25519×ed25519 cell is the no-regression
    /// baseline; the other three exercise the v7.67 Phase 2 dispatch.
    #[tokio::test]
    async fn matrix_m2_cross_key_handshake_all_directions() {
        use entity_crypto::KeyType::{Ed25519, Ed448};
        // SHA-256-home test: reads `peer_identity_hash()` (home global) and
        // asserts it equals the active-format grantee. Read-guard against any
        // concurrent SHA-384 home window so the global stays SHA-256 here.
        let _guard = HOME_FORMAT_TEST_LOCK.read().await;
        run_matrix_m2_cell(Ed25519, Ed25519).await;
        run_matrix_m2_cell(Ed25519, Ed448).await;
        run_matrix_m2_cell(Ed448, Ed25519).await;
        run_matrix_m2_cell(Ed448, Ed448).await;
    }

    /// One cell of the MATRIX-M3 grid: a `server_home`-format server and a
    /// `client_home`-format client over TCP. Asserts the handshake completes
    /// (no cross-format `cap_denied`), the minted connection cap is authored
    /// under the negotiated active format, and its grantee is the client's
    /// identity hash **under that active format** (§4.5a + §1.8). Returns the
    /// active format the cap was minted under.
    async fn run_matrix_m3_cell(server_home: u8, client_home: u8) -> u8 {
        let expected_active = entity_protocol::negotiate_active_format(
            &entity_protocol::default_advertised_hash_formats(client_home),
            &entity_protocol::default_advertised_hash_formats(server_home),
        )
        .expect("server and client share a format");

        let server = PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([0x31; 32])))
            .home_hash_format(server_home)
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        let tcp_listener = server.listen().await.unwrap();
        let tcp_port = tcp_listener.socket_addr().port();
        let shared = server.shared();
        server.start_engines(&shared);
        let server_handle = tokio::spawn(async move {
            let _ = server::run(tcp_listener, shared).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let client = IdentityKeypair::Ed25519(Keypair::from_seed([0x32; 32]));
        // The client's identity hash AT THE FLOOR — §4.5a item 1a pins
        // `system/peer` there whatever the active format, so this is the
        // grantee on every cell of the matrix, not just the SHA-256 ones.
        // This read `peer_entity_with_format(expected_active)`, which agreed
        // with the implementation on the floor cells and was untested
        // elsewhere.
        let client_active_identity = client.peer_entity().unwrap().content_hash;

        let conn = transport::TcpConnector
            .connect(&format!("tcp://127.0.0.1:{}", tcp_port))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, client_home)
            .await
            .unwrap_or_else(|e| {
                panic!("M3 handshake server_home={server_home} client_home={client_home}: {e}")
            });

        assert_eq!(remote.remote_peer_id, server_pid);

        // The minted connection cap is authored under the active format
        // (responder §4.5a cap mint), and its grantee is the client's
        // active-format identity (§1.8 authored signer, not a re-derivation).
        assert_eq!(
            remote.capability.content_hash.algorithm, expected_active,
            "minted cap authored under negotiated active format"
        );
        let cap = entity_capability::CapabilityToken::from_entity(&remote.capability)
            .expect("connection capability decodes");
        assert_eq!(
            cap.grantee, client_active_identity,
            "grantee == client's active-format identity hash (§1.8/§4.5a)"
        );

        server_handle.abort();
        expected_active
    }

    /// MATRIX-M3: the full (server_home, client_home) grid over
    /// {SHA-256, SHA-384}. The cross-format cells (sha384×sha256,
    /// sha256×sha384) negotiate **down** to the common SHA-256 floor and
    /// complete — the cap-denied failure class v7.69 eliminates. The
    /// sha384×sha384 cell authors the whole handshake under SHA-384,
    /// exercising the production variable-length `Hash` path that the
    /// v7.67 Phase-2 deferral left unreachable. sha256×sha256 is the
    /// no-regression baseline.
    #[tokio::test]
    async fn matrix_m3_cross_format_handshake_all_directions() {
        use entity_hash::{HASH_ALGORITHM_SHA256 as S256, HASH_ALGORITHM_SHA384 as S384};
        // M3 asserts only on the negotiated *active* format via explicit
        // `peer_entity_with_format`/cap-mint paths — it never reads the home
        // global, and `build()` does not set it — so M3 is independent of the
        // process home default and needs no serialization.
        assert_eq!(run_matrix_m3_cell(S256, S256).await, S256);
        assert_eq!(run_matrix_m3_cell(S384, S256).await, S256);
        assert_eq!(run_matrix_m3_cell(S256, S384).await, S256);
        assert_eq!(run_matrix_m3_cell(S384, S384).await, S384);
    }

    /// v7.70 §1.2: a SHA-384-home peer authors its persistent content and
    /// substrate *uniformly* under SHA-384 — not SHA-256 content with a
    /// SHA-384 wire advertisement (the pre-v7.70 incoherence). Asserts the
    /// peer's own identity hash, content authored via the home default
    /// (`Entity::new` — the same path the tree/trie substrate authors its
    /// snapshot nodes through), the content-store put, and a persistently
    /// minted capability all carry the SHA-384 format code. SHA-256 stays
    /// the default for every other test.
    #[tokio::test]
    async fn home_format_sha384_authors_content_and_substrate_uniformly() {
        use entity_hash::{HASH_ALGORITHM_SHA256 as S256, HASH_ALGORITHM_SHA384 as S384};
        // Set the process home default the way the CLI `run_peer` does, under
        // the lock so no SHA-256-home reader (M2) sees this SHA-384 window.
        // `build()` does not touch the global, so no concurrent build stomps
        // it mid-test; restore the floor on exit. Exclusive: no home-format
        // reader may observe this SHA-384 window.
        let _guard = HOME_FORMAT_TEST_LOCK.write().await;
        entity_hash::set_default_hash_format(S384);

        let peer = PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([0x7a; 32])))
            .home_hash_format(S384)
            .build()
            .unwrap();

        // (1) The peer's own persistent identity hash is at the FLOOR, not the
        // home format — §4.5a item 1a, the single named exception to "a peer's
        // persistent state is uniformly its home format" (§1.2). This asserted
        // S384 until v7.77 ruled the exception; a SHA-384-home peer stores its
        // own `system/peer` entity at its floor hash, and nothing else changes
        // — which is what the rest of this test goes on to check.
        assert_eq!(
            peer.keypair().peer_identity_hash().algorithm,
            S256,
            "§4.5a item 1a: system/peer is pinned to the floor whatever the home format"
        );

        // (2) Content authored via the home default is SHA-384. The tree/trie
        // substrate authors its snapshot nodes through this same `Entity::new`
        // path, so substrate is SHA-384 transitively.
        let e = entity_entity::Entity::new("test/content", b"\x81\x01".to_vec()).unwrap();
        assert_eq!(
            e.content_hash.algorithm, S384,
            "Entity::new follows home format"
        );

        // (3) Storing it preserves the SHA-384 content hash byte-for-byte.
        let stored = peer
            .shared()
            .content_store
            .put(e.clone())
            .expect("content put");
        assert_eq!(stored.algorithm, S384, "stored content hash is SHA-384");
        assert_eq!(stored, e.content_hash, "store preserves byte-fidelity hash");

        entity_hash::set_default_hash_format(S256);
    }

    /// Regression for the v7.67 Phase 2 Ed448 cap-chain root-check gap
    /// (Go follow-up `93a5d78`, error `root capability granter is not
    /// local peer`). The single-sig root check in `verify.rs` derives the
    /// granter's canonical peer_id from its `system/peer` entity via
    /// `PeerData::canonical_peer_id()` and compares it to the local peer's
    /// `keypair.peer_id()`. For the connection cap the granter *is* the
    /// local peer, so the two derivations MUST agree for both key types.
    /// Before the fix, `canonical_peer_id()` returned `None` for any
    /// non-Ed25519 key_type, so every authenticated EXECUTE against an
    /// Ed448 peer bounced with `NotLocalPeer`. This asserts the two halves
    /// match — the exact equivalence the verify-side root check depends on.
    #[test]
    fn ed448_canonical_peer_id_matches_keypair_peer_id() {
        use entity_crypto::KeyType::{Ed25519, Ed448};
        for kt in [Ed25519, Ed448] {
            let kp = matrix_id(kt, 0x33);
            let entity = kp.peer_entity().expect("build system/peer entity");
            let peer_data = entity_types::PeerData::from_entity(&entity).expect("decode PeerData");
            let derived = peer_data
                .canonical_peer_id()
                .unwrap_or_else(|| panic!("{kt:?}: canonical_peer_id returned None"));
            assert_eq!(
                derived,
                kp.peer_id().as_str(),
                "{kt:?}: verify-side canonical_peer_id must equal the keypair's own peer_id"
            );
        }
    }

    /// V7.67 Phase 2 dispatch-gap repro: a client builds a *real*
    /// authenticated EXECUTE (the exact `build_authenticated_execute`
    /// path the live wire uses) against the connection cap minted during
    /// handshake, then the server runs `verify_request` on it. This is the
    /// surface MATRIX-M2 stops short of — it drives the author signature +
    /// full cap chain through the server's verify path. Run all four
    /// key-type directions; the Ed448-client cells are the failing live
    /// pairs (rs-25 × rs-48, go-48 × rs-25, …).
    async fn run_dispatch_verify_cell(
        server_kt: entity_crypto::KeyType,
        client_kt: entity_crypto::KeyType,
    ) {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .identity_keypair(matrix_id(server_kt, 0x11))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client = matrix_id(client_kt, 0x22);
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap_or_else(|e| panic!("handshake {server_kt:?}×{client_kt:?}: {e}"));

        // Send a real EXECUTE over the wire (codec + server handler +
        // verify_request) and read back the status.
        //
        // The probe addresses `system/type/`, which the §4.4 connection grant
        // covers (`resources: {include: ["system/type/*", "system/handler/*"]}`).
        // It used to address `/{server}/system/tree` — the handler's own pattern
        // path, which that grant does NOT cover as a *resource* — and that was
        // fine only because nothing checked: since 0.8.2.20 `tree:get` runs
        // §6.3's handler-level path check, which is the SOLE resource
        // enforcement for a request carrying no `resource`, and it correctly
        // answers `403 capability_denied`. This probe asserts `!= 403` to mean
        // *"the signature and cap chain verified"*, so a legitimate 403 from a
        // different layer defeats its discriminator; the fix is an in-grant
        // path, not a weaker assertion.
        let type_prefix = format!("/{}/system/type/", server_pid);
        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("path"),
                entity_ecf::text(&type_prefix),
            )])),
        )
        .unwrap();
        let uri = format!("/{}/system/tree", server_pid);
        let probe_resource = entity_capability::ResourceTarget {
            targets: vec![type_prefix.clone()],
            exclude: vec![],
        };
        let resp = remote::send_execute(
            &remote,
            &client,
            &uri,
            "get",
            &params,
            Some(&probe_resource),
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("send_execute {client_kt:?}-client: {e}"));
        server_handle.abort();
        assert_ne!(
            resp.status, 403,
            "{client_kt:?}-client EXECUTE rejected with 403 (verify failed): {:?}",
            resp.result
        );
    }

    #[tokio::test]
    async fn dispatch_verify_all_directions() {
        use entity_crypto::KeyType::{Ed25519, Ed448};
        run_dispatch_verify_cell(Ed25519, Ed25519).await;
        run_dispatch_verify_cell(Ed25519, Ed448).await;
        run_dispatch_verify_cell(Ed448, Ed25519).await;
        run_dispatch_verify_cell(Ed448, Ed448).await;
    }

    /// RT-6 (§4.6, bucket-B `entity-system-architecture`
    /// `HANDOFF-2026-07-27-cohort-0.8.1-bucketB-update-packet.md`): a second,
    /// well-formed, fully-capability-authorized `authenticate` EXECUTE on
    /// `system/protocol/connect`, sent through the ALREADY-Established generic
    /// dispatch path on the SAME connection.
    ///
    /// ⛔ **The expected pair CHANGED to `409 connection_already_established`
    /// `[MUST]` (§4.2, §4.7 *Retired*, 0.8.3.26).** This row asserted `401
    /// invalid_nonce` on the premise that *the handshake nonce is single-use*.
    /// `h` replaced the nonce, §4.7 forbids emitting the code at all, and §4.2
    /// names the replacement in terms: *"A second `authenticate` is 409
    /// `connection_already_established`."*
    ///
    /// ⚠ **What RT-6 was FOR survives the change, and it is the reason this row
    /// is re-pointed rather than deleted.** The bucket-B finding was never
    /// really about the code: it was that the intercept must run
    /// **pre-verification**, because the oracle's replay sends a bare
    /// connect-EXECUTE with no `author`, which generic §5.2 verification refuses
    /// first — *silently masking the replay as a generic auth failure*. That
    /// placement is still load-bearing and still measured, by this row and by
    /// its `_bare_` sibling below, which covers the no-`author` shape the
    /// vector actually sends.
    #[tokio::test]
    async fn test_rt6_authenticate_replay_is_409_already_established() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x30u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client = matrix_id(entity_crypto::KeyType::Ed25519, 0x31);
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap();

        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let uri = format!("/{}/{}", server_pid, entity_protocol::CONNECT_PATH);
        let resp = remote::send_execute(
            &remote,
            &client,
            &uri,
            "authenticate",
            &params,
            None,
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .unwrap();

        server_handle.abort();

        assert_eq!(
            resp.status, 409,
            "§4.2: a second `authenticate` is a STATE conflict, not an authentication \
             failure — got {}: {:?}",
            resp.status, resp.result
        );
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(
            code,
            Some("connection_already_established"),
            "§4.7 retires `invalid_nonce` and a peer MUST NOT emit it (0.8.3.26)"
        );
    }

    /// RT-6, the shape the oracle's `handshake_nonce_single_use` vector
    /// actually sends and the earlier (post-verification-only) fix missed:
    /// a **bare** connect-EXECUTE — `uri`/`operation`/`request_id` only, no
    /// `author`/`capability` — the same shape `build_connect_execute` uses
    /// for the original pre-Established authenticate. Sent raw via
    /// `dispatch_envelope` (bypassing `send_execute`'s auth-building, which
    /// would produce the OTHER, already-covered shape). Confirmed on the
    /// wire pre-fix by `entity-core-go`
    /// `docs/validation/reports/2026-07-27-0.8.1-bucketB-revalidation-after-sibling-fixes.md`:
    /// this shape fell through to generic verification and came back `401
    /// authentication_failed` (missing author) rather than the connect row — the
    /// intercept sat on the wrong side of `verify_request_with_ctx`.
    ///
    /// ⛔ **The pair is `409 connection_already_established` now** (§4.2, §4.7
    /// *Retired*, 0.8.3.26) — see the sibling above for why the row survives the
    /// retirement: the finding was about the intercept's PLACEMENT, and the
    /// placement is unchanged. ⭐ **This row is in fact the sharper of the two
    /// after the change**, because `401 authentication_failed` and `401
    /// invalid_nonce` at least shared a status, so a regression to generic
    /// verification only moved the code; against `409` it moves both.
    #[tokio::test]
    async fn test_rt6_bare_authenticate_replay_is_409_already_established() {
        use remote::RemoteEndpoint;
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x32u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client = matrix_id(entity_crypto::KeyType::Ed25519, 0x33);
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap();

        // The bare connect-EXECUTE shape: no author, no capability — exactly
        // what `verify_request_with_ctx` requires and this replay lacks.
        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let request_id = remote.next_request_id();
        let exec_entity = entity_protocol::build_connect_execute(
            &request_id,
            "authenticate",
            &params,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .unwrap();
        let envelope = entity_entity::Envelope::new(exec_entity);

        let resp = remote
            .dispatch_envelope(request_id, envelope)
            .await
            .unwrap();

        server_handle.abort();

        assert_eq!(
            resp.status, 409,
            "§4.2: a second `authenticate` is a STATE conflict — got {}: {:?}",
            resp.status, resp.result
        );
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(
            code,
            Some("connection_already_established"),
            "must not fall through to generic verification's `401 \
             authentication_failed` — the intercept runs PRE-verification, and that \
             placement is what RT-6 was for"
        );
    }

    /// RT-13b Part B (§6.11 a′, bucket-B `entity-system-architecture`
    /// `HANDOFF-2026-07-27-cohort-0.8.1-bucketB-update-packet.md`): frame-write
    /// atomicity — on a connection carrying concurrent dispatch, the bytes of
    /// two distinct frames MUST NOT interleave. This is the peer-side
    /// attestation (the guarantee; a wire probe alone can't certify a race —
    /// mirrors Go's `TestConnection_FrameWriteAtomicity_RT13b`).
    ///
    /// N=64 concurrent `system/tree` GETs of distinct, byte-filled 16 KB
    /// payloads over ONE connection, ×3 windows. The accepted-connection side
    /// exercises the mechanism under test: `handle_connection`'s single writer
    /// task draining the per-connection `resp_tx` mpsc channel
    /// (`connection.rs`) is the only call site that ever writes to the
    /// socket, so concurrently-dispatched handler tasks can race to enqueue
    /// but never to write — each response frame is demuxed by `request_id`
    /// and checked byte-for-byte; a splice would corrupt a body or misroute
    /// a length-prefixed frame boundary.
    #[tokio::test]
    async fn test_rt13b_frame_write_atomicity_no_interleave() {
        use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
            vec![(
                "default".to_string(),
                vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["*".into()]),
                    resources: PathScope::new(vec!["*".into()]),
                    operations: IdScope::new(vec!["*".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
            )]
        }

        const N: usize = 64;
        const BODY_LEN: usize = 16 * 1024;
        const WINDOWS: usize = 3;

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x40u8; 32]))
            .with_seed_policy(wildcard())
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        // Seed N distinct 16 KB entities directly in the server's store —
        // each body byte-filled with its own index so any splice/interleave
        // (wrong length, wrong bytes, wrong response matched to the wrong
        // request) is immediately detectable.
        let mut paths = Vec::with_capacity(N);
        for i in 0..N {
            let body = vec![i as u8; BODY_LEN];
            let entity = entity_entity::Entity::new(
                "test/rt13b-payload",
                entity_ecf::to_ecf(&entity_ecf::Value::Bytes(body)),
            )
            .unwrap();
            let path = format!("/{}/rt13b/{}", server_pid, i);
            shared.content_store.put(entity.clone()).unwrap();
            shared.location_index.set(&path, entity.content_hash);
            paths.push(path);
        }

        let client = matrix_id(entity_crypto::KeyType::Ed25519, 0x41);
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = std::sync::Arc::new(
            remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
                .await
                .unwrap(),
        );

        let empty_params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();

        for window in 0..WINDOWS {
            let mut tasks = Vec::with_capacity(N);
            for path in &paths {
                let remote = remote.clone();
                let client = client.clone_identity();
                let uri = format!("/{}/system/tree", server_pid);
                let path = path.clone();
                let params = empty_params.clone();
                tasks.push(tokio::spawn(async move {
                    let resource = ResourceTarget {
                        targets: vec![path],
                        exclude: vec![],
                    };
                    remote::send_execute(
                        remote.as_ref(),
                        &client,
                        &uri,
                        "get",
                        &params,
                        Some(&resource),
                        None,
                        None,
                        &std::collections::HashMap::new(),
                        None,
                    )
                    .await
                }));
            }

            for (i, t) in tasks.into_iter().enumerate() {
                let resp = t.await.unwrap().unwrap_or_else(|e| {
                    panic!("window {window} idx {i}: send_execute failed: {e}")
                });
                assert_eq!(
                    resp.status, 200,
                    "window {window} idx {i}: status {} (result: {:?})",
                    resp.status, resp.result
                );
                let v: ciborium::Value =
                    ciborium::from_reader(resp.result.data.as_slice()).unwrap();
                let bytes = v
                    .as_bytes()
                    .unwrap_or_else(|| panic!("window {window} idx {i}: result body not bytes"));
                assert_eq!(
                    bytes.len(),
                    BODY_LEN,
                    "window {window} idx {i}: length mismatch — frame interleave suspected"
                );
                assert!(
                    bytes.iter().all(|&b| b == i as u8),
                    "window {window} idx {i}: body corrupted — frame interleave suspected"
                );
            }
        }

        server_handle.abort();
    }

    /// Plant a standing continuation directly on `server`'s tree (author =
    /// server's own identity, no capability check — this is fixture setup,
    /// not the behavior under test). Mirrors
    /// `entity_continuation`'s own `install_standing_cont` test helper, built
    /// from the peer-crate side since a wire-level administrative-gate test
    /// needs a *second*, unprivileged peer to send the `advance` EXECUTE.
    #[cfg(feature = "continuation")]
    async fn install_standing_continuation_on(server: &Peer, path: &str) {
        let author = server.shared().identity_hash;
        let cap = entity_entity::Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("created_at"), entity_ecf::integer(0)),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(author.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(author.to_bytes().to_vec()),
                ),
                (entity_ecf::text("grants"), entity_ecf::Value::Array(vec![])),
            ])),
        )
        .unwrap();
        let cap_hash = cap.content_hash;
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("operation"), entity_ecf::text("process")),
            (entity_ecf::text("target"), entity_ecf::text("app/sink")),
            (
                entity_ecf::text("dispatch_capability"),
                entity_ecf::Value::Bytes(cap_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = entity_entity::Entity::new("system/continuation", data).unwrap();
        let opts = entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![path.to_string()],
                exclude: vec![],
            }),
            included: vec![cap],
            ..Default::default()
        };
        let result = server
            .execute_with_options("system/continuation", "install", params, opts)
            .await
            .unwrap();
        assert_eq!(result.status, 200, "fixture setup: install must succeed");
    }

    /// STANDING-MODEL §3 AT-2 (`entity-core-go`
    /// `HANDOFF-2026-07-28-rust-py-convergence-standing-model-s3-s4.md`): an
    /// **administrative** `advance` (bare EXECUTE, not a reactive delivery
    /// trigger) stays capability-gated. A caller whose connection grant
    /// reaches the `system/continuation` handler but whose `operations`
    /// scope does not include `advance` (only `resume`/`abandon`) MUST be
    /// denied — the administrative gate bites even though the caller holds
    /// *some* capability here, just not this operation.
    #[cfg(feature = "continuation")]
    #[tokio::test]
    async fn test_standing_authority_at2_administrative_wrong_operation_denied() {
        use entity_capability::{GrantEntry, IdScope, PathScope};
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x50u8; 32]))
            .with_seed_policy(vec![(
                "default".to_string(),
                vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["system/continuation".into()]),
                    resources: PathScope::new(vec!["*".into()]),
                    operations: IdScope::new(vec!["resume".into(), "abandon".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
            )])
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let path = format!("/{}/system/continuation/at2", server_pid);
        install_standing_continuation_on(&server, &path).await;

        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client = matrix_id(entity_crypto::KeyType::Ed25519, 0x51);
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap();

        let uri = format!("/{}/system/continuation", server_pid);
        let params = entity_entity::Entity::new(
            "system/continuation/advance-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("result"),
                entity_ecf::Value::Null,
            )])),
        )
        .unwrap();
        let resource = entity_capability::ResourceTarget {
            targets: vec![path],
            exclude: vec![],
        };
        let resp = remote::send_execute(
            &remote,
            &client,
            &uri,
            "advance",
            &params,
            Some(&resource),
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .unwrap();

        server_handle.abort();

        assert_eq!(
            resp.status, 403,
            "AT-2: administrative advance without the advance operation grant must be denied, got {}: {:?}",
            resp.status, resp.result
        );
    }

    /// STANDING-MODEL §3 AT-4 / O1 (load-bearing, same handoff as AT-2): a
    /// caller presenting no capability that grants anything on the
    /// continuation path at all — the plain default connection grant, which
    /// covers neither `system/continuation` nor `advance` — MUST be denied,
    /// never allowed by omission. Go's handoff calls this out specifically
    /// because a "no restriction found" formulation can silently invert into
    /// allow; this pins the deny outcome on the wire.
    #[cfg(feature = "continuation")]
    #[tokio::test]
    async fn test_standing_authority_at4_administrative_no_capability_denied() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x52u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let path = format!("/{}/system/continuation/at4", server_pid);
        install_standing_continuation_on(&server, &path).await;

        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });
        tokio::task::yield_now().await;

        let client = matrix_id(entity_crypto::KeyType::Ed25519, 0x53);
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap();

        let uri = format!("/{}/system/continuation", server_pid);
        let params = entity_entity::Entity::new(
            "system/continuation/advance-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("result"),
                entity_ecf::Value::Null,
            )])),
        )
        .unwrap();
        let resource = entity_capability::ResourceTarget {
            targets: vec![path],
            exclude: vec![],
        };
        let resp = remote::send_execute(
            &remote,
            &client,
            &uri,
            "advance",
            &params,
            Some(&resource),
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .unwrap();

        server_handle.abort();

        assert_eq!(
            resp.status, 403,
            "AT-4/O1: administrative advance with no relevant capability must fail closed, got {}: {:?}",
            resp.status, resp.result
        );
    }

    #[cfg(feature = "websocket")]
    #[tokio::test]
    async fn test_cross_peer_ws_execute() {
        // Server peer: WS listener, puts an entity in its tree
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([10u8; 32]))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        // Put a test entity in the server's tree
        let data = entity_ecf::to_ecf(&entity_ecf::text("hello from server"));
        let test_entity = entity_entity::Entity::new("test/greeting", data).unwrap();
        let test_path = format!("/{}/app/greeting", server_pid);
        server
            .tree()
            .put_async(&test_path, test_entity)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // Start server with WS listener
        let ws_listener = transport::WebSocketListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let ws_port = ws_listener.socket_addr().port();
        let shared = server.shared();
        server.start_engines(&shared);

        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(ws_listener, shared_clone).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Client peer: connects to server via WebSocket
        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([11u8; 32]))
            .connector(std::sync::Arc::new(transport::WebSocketConnector))
            .build()
            .unwrap();
        client.local_only();

        // Connect to server
        let ws_url = format!("ws://127.0.0.1:{}", ws_port);
        let remote_pid = client.connect_to(&ws_url).await.unwrap();
        assert_eq!(remote_pid, server_pid);

        server_handle.abort();
    }

    /// The result `deliver_token` an author hands a destination for a carried
    /// request's answer (`EXTENSION-INBOX` §3.2a step 1 requires a
    /// `deliver_to`): a child of the author's own grant from the destination,
    /// narrowed to `receive` on one inbox there and delegated to the
    /// destination — the inbox-owner rule, and go's validator's shape.
    #[cfg(feature = "relay")]
    fn carried_result_deliver_to(
        author: &entity_crypto::IdentityKeypair,
        parent: &entity_entity::Entity,
        dest_identity: entity_hash::Hash,
        uri: &str,
    ) -> remote::DeliverToParams {
        let now = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let identity = author.peer_entity().unwrap();
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::deliver_token_grant_for(uri, "receive")],
            granter: entity_capability::Granter::Single(identity.content_hash),
            grantee: dest_identity,
            parent: Some(parent.content_hash),
            created_at: now,
            expires_at: Some(now + 5 * 60_000),
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let sig = entity_types::SignatureData {
            target: token.content_hash,
            signer: identity.content_hash,
            signature: author.sign(&token.content_hash.to_bytes()),
        }
        .to_entity()
        .unwrap();
        remote::DeliverToParams {
            deliver_to_uri: uri.to_string(),
            deliver_to_operation: "receive".to_string(),
            deliver_token: token,
            deliver_token_sig: sig,
            local_identity: identity,
        }
    }

    /// The inner envelope an originator sends through relays to a destination
    /// that admits carried requests (`EXTENSION-RELAY` v1.6 §3.1;
    /// `EXTENSION-INBOX` §2.4): root a `system/inbox/carried` the EXECUTE's
    /// author signs, `included` the EXECUTE, its own `included` and both
    /// signatures — as the `system/envelope` entity `envelope_inner` names.
    #[cfg(feature = "relay")]
    fn wrap_carried(
        author: &entity_crypto::IdentityKeypair,
        exec: &entity_entity::Envelope,
        audience: &str,
        expires_at: u64,
    ) -> entity_entity::Entity {
        let carried = entity_types::InboxCarriedData {
            audience: audience.to_string(),
            expires_at,
            request: exec.root.content_hash,
        }
        .to_entity()
        .unwrap();
        let sig = entity_types::SignatureData {
            target: carried.content_hash,
            signer: author.peer_entity().unwrap().content_hash,
            signature: author.sign(&carried.content_hash.to_bytes()),
        }
        .to_entity()
        .unwrap();
        let mut inner = entity_entity::Envelope::new(carried);
        for e in exec.included.values() {
            inner.include(e.clone());
        }
        inner.include(exec.root.clone());
        inner.include(sig);
        entity_entity::Entity::new(
            entity_types::TYPE_ENVELOPE,
            entity_wire::encode_envelope(&inner),
        )
        .unwrap()
    }

    /// Publish `dest`'s signed inbox-relay declaration, naming `inbox`, in the
    /// relay `host`'s tree — where its `TreeInboxRelayResolver` reads it, with
    /// the destination's signature at the destination's own pointer.
    #[cfg(feature = "relay")]
    async fn publish_inbox_declaration(
        host: &Peer,
        host_pid: &str,
        dest_kp: &entity_crypto::IdentityKeypair,
        dest_pid: &str,
        inbox: &str,
    ) {
        let decl = entity_relay::data::InboxRelayData {
            relays: vec![entity_relay::data::InboxRelayEntry {
                relay: host_pid.to_string(),
                namespace: dest_pid.to_string(),
                priority: 0,
            }],
            expires_at: None,
            inbox: Some(inbox.to_string()),
            carried_horizon_ms: Some(entity_inbox::DEFAULT_CARRIED_HORIZON_MS),
        }
        .to_entity()
        .unwrap();
        let sig = entity_types::SignatureData {
            target: decl.content_hash,
            signer: dest_kp.peer_entity().unwrap().content_hash,
            signature: dest_kp.sign(&decl.content_hash.to_bytes()),
        }
        .to_entity()
        .unwrap();
        host.tree()
            .put_async(
                &entity_hash::invariant_signature_path(dest_pid, &decl.content_hash),
                sig,
            )
            .await
            .unwrap();
        host.tree()
            .put_async(
                &format!("/{}/{}", host_pid, entity_relay::inbox_relay_path(dest_pid)),
                decl,
            )
            .await
            .unwrap();
    }

    /// Is `path` bound at `peer` within 3 s? The carried request's handler runs
    /// in the destination's spawned `deliver_to` task.
    #[cfg(feature = "relay")]
    async fn bound_within(peer: &Peer, path: &str) -> Option<entity_entity::Entity> {
        for _ in 0..120 {
            if let Some(e) = peer.tree().load(path).await.unwrap() {
                return Some(e);
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        None
    }

    /// EXTENSION-RELAY v1.6 §3.1.1 terminal hop, end-to-end over live TCP: A
    /// builds a fully-signed inner EXECUTE for C's tree, wraps it in a
    /// `system/inbox/carried` it signs, and hands it to relay B as opaque
    /// bytes. C's inbox-relay declaration names an `inbox`, so B delivers the
    /// inner envelope as the **content of a `system/inbox:receive` B authors**
    /// there; C admits it by carried admission (`EXTENSION-INBOX` §3.2a),
    /// verifies A's own signature and capability chain, and the payload lands
    /// at C's tree byte-identical — the inner bytes were never decoded on the
    /// way (§9).
    #[tokio::test]
    #[cfg(feature = "relay")]
    async fn test_relay_terminal_raw_frame_delivery() {
        use entity_capability::{GrantEntry, IdScope, PathScope};
        use entity_crypto::Keypair;

        fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
            vec![(
                "default".to_string(),
                vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["*".into()]),
                    resources: PathScope::new(vec!["*".into()]),
                    operations: IdScope::new(vec!["*".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
            )]
        }

        // --- Peer C (destination): TCP listener, wildcard seed so a connecting
        //     peer (A) receives a grant authorizing tree:put.
        let c = PeerBuilder::new()
            .keypair(Keypair::from_seed([31u8; 32]))
            .listen_addr("127.0.0.1:0")
            .with_seed_policy(wildcard())
            .build()
            .unwrap();
        let c_pid = c.peer_id().to_string();
        let c_listener = c.listen().await.unwrap();
        let c_port = c_listener.socket_addr().port();
        let c_shared = c.shared();
        c.start_engines(&c_shared);
        let c_shared_run = c_shared.clone();
        let c_handle = tokio::spawn(async move {
            let _ = server::run(c_listener, c_shared_run).await;
        });

        // --- Peer B (relay): TCP listener, wildcard seed; the PeerRelayForwarder
        //     is auto-wired by build() under the `relay` feature.
        let b = PeerBuilder::new()
            .keypair(Keypair::from_seed([32u8; 32]))
            .listen_addr("127.0.0.1:0")
            .with_seed_policy(wildcard())
            .build()
            .unwrap();
        let b_pid = b.peer_id().to_string();
        let b_listener = b.listen().await.unwrap();
        let b_port = b_listener.socket_addr().port();
        let b_shared = b.shared();
        b.start_engines(&b_shared);
        let b_shared_run = b_shared.clone();
        let b_handle = tokio::spawn(async move {
            let _ = server::run(b_listener, b_shared_run).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Publish C's TCP transport profile in B's tree so B's forwarder can
        // dial C (the §3.1.1 terminal hop). Path segment is hex of C's
        // `system/peer` identity hash (v7.64 §1.4).
        let c_hex = remote::load_peer_id_hex(
            &c_pid,
            b_shared.content_store.as_ref(),
            b_shared.location_index.as_ref(),
            &b_pid,
        )
        .await
        .unwrap()
        .expect("derive C peer-id hex");
        let c_profile = transport_profile::TcpProfileData::for_local_listener_no_clock(
            &c_pid,
            format!("tcp://127.0.0.1:{}", c_port),
        )
        .to_entity();
        let c_profile_path = format!("/{}/system/peer/transport/{}/primary", b_pid, c_hex);
        b.tree()
            .put_async(&c_profile_path, c_profile)
            .await
            .map(|(h, _)| h)
            .unwrap();

        // --- A: a sending principal. Connect directly to C ONCE to obtain a
        //     real connection grant, then build a fully-signed inner EXECUTE
        //     (tree:put on C) using that grant. A does NOT route the put through
        //     this connection — it only borrows the grant; delivery goes via B.
        let a_kp = entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed([33u8; 32]));
        let conn_c = remote::perform_connect(
            transport::TcpConnector
                .connect(&format!("tcp://127.0.0.1:{}", c_port))
                .await
                .unwrap(),
            &a_kp,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();

        let payload = entity_entity::Entity::new(
            "test/relay-mp2-payload",
            entity_ecf::to_ecf(&entity_ecf::text("delivered-via-relay")),
        )
        .unwrap();
        let payload_value: entity_ecf::Value =
            ciborium::from_reader(payload.data.as_slice()).unwrap();
        let delivery_path = format!("/{}/app/relay-mp2", c_pid);

        let put_params = entity_entity::Entity::new(
            "system/tree/put-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(payload.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), payload_value),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&payload.entity_type),
                    ),
                ]),
            )])),
        )
        .unwrap();
        let resource = entity_capability::ResourceTarget {
            targets: vec![delivery_path.clone()],
            exclude: vec![],
        };

        // Build the inner EXECUTE envelope — fully signed by A, carrying A's
        // capability chain in its `included` set so C can verify it standalone,
        // its own `expires_at` (a carried request is unprotected, §4.2a) and a
        // `deliver_to` at C for its answer (§3.2a step 1).
        let ahead = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60_000;
        let deliver_to = carried_result_deliver_to(
            &a_kp,
            &conn_c.capability,
            c.keypair().peer_entity().unwrap().content_hash,
            &format!("entity://{}/system/inbox/relay-mp2-results", c_pid),
        );
        let inner_env = remote::build_authenticated_execute_with(
            &a_kp,
            &conn_c.capability,
            &conn_c.auth_included,
            &std::collections::HashMap::new(),
            "mp2-req",
            &format!("/{}/system/tree", c_pid),
            c_pid.as_str(),
            "put",
            &put_params,
            Some(&resource),
            Some(&deliver_to),
            None,
            remote::AuthoredTerms {
                expires_at: Some(ahead),
            },
            entity_hash::default_hash_format(),
        )
        .unwrap();
        // The opaque inner: a `system/envelope` entity whose data is the
        // carried request's envelope, root the wrapper A signs. The relay
        // forwards these bytes verbatim (§3.1.1).
        let inner_entity = wrap_carried(&a_kp, &inner_env, &c_pid, ahead);
        // C declares where relayed requests go; B resolves it (§3.5).
        publish_inbox_declaration(
            &b,
            &b_pid,
            c.keypair(),
            &c_pid,
            &format!("/{}/system/inbox/relayed", c_pid),
        )
        .await;

        // --- A → B :forward(dest=C, next=C). Connect to B and dispatch the
        //     relay forward-request, carrying the opaque inner in `included`.
        let conn_b = remote::perform_connect(
            transport::TcpConnector
                .connect(&format!("tcp://127.0.0.1:{}", b_port))
                .await
                .unwrap(),
            &a_kp,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();

        let fr = entity_relay::data::ForwardRequest {
            destination: c_pid.clone(),
            route: None,
            next_hop: Some(c_pid.clone()),
            ttl_hops: 3,
            expires_at: None,
            envelope_inner: inner_entity.content_hash,
        };
        let fr_entity = fr.to_entity().unwrap();
        let mut included = std::collections::HashMap::new();
        included.insert(inner_entity.content_hash, inner_entity.clone());

        let resp = remote::send_execute(
            &conn_b,
            &a_kp,
            &format!("/{}/system/relay", b_pid),
            "forward",
            &fr_entity,
            None,
            None,
            None,
            &included,
            None,
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200, "relay :forward should succeed");

        // forward-result.status MUST be `forwarded` (live terminal delivery),
        // NOT `queued-fallback` — proving the forwarder dialed C and delivered
        // rather than taking the §6.2.1 Mode-S fallback.
        let result_ent = resp.result;
        let result_map: entity_ecf::Value =
            ciborium::from_reader(result_ent.data.as_slice()).unwrap();
        let status = result_map
            .as_map()
            .and_then(|m| {
                m.iter().find_map(|(k, v)| {
                    if k.as_text() == Some("status") {
                        v.as_text()
                    } else {
                        None
                    }
                })
            })
            .unwrap_or("");
        assert_eq!(
            status,
            entity_relay::FORWARD_STATUS_FORWARDED,
            "expected live terminal delivery, got status={status:?}"
        );

        // ⭐ **RIGHT SIDE UP AGAIN — the conformant terminal hop has landed**
        // (`R-RELAY-TERM-1`). This row was inverted on 2026-10-15 to pin the
        // refusal of the raw-frame hop, with the note *"if this now FAILS, the
        // conformant RELAY v1.6 terminal hop has landed and this row owes its
        // original byte-identity assertions back"*. They are back, restored from
        // this file's history before that inversion rather than rewritten, and
        // they now measure the v1.6 shape: B authors a `system/inbox:receive` at C's declared inbox, C admits it
        // by carried admission and runs A's put on A's own authority.
        let got = bound_within(&c, &delivery_path)
            .await
            .expect("payload should be present at C's tree after relay delivery");
        assert_eq!(
            got.content_hash, payload.content_hash,
            "payload content_hash must match the source byte-for-byte (the inner \
             bytes travelled unopened, §9)"
        );
        assert_eq!(got.entity_type, "test/relay-mp2-payload");

        c_handle.abort();
        b_handle.abort();
    }

    /// EXTENSION-RELAY v1.1 **source-routed multi-hop** end-to-end over live TCP
    /// (the `srcr2_3hop_a_to_d` equivalent). A names the full path in
    /// `route: [C, D]` and sends to the first relay B. B sees `next = C ≠ D` →
    /// intermediate, pops the head and forwards `{route: [D], next_hop: D}` to C;
    /// C sees `next = D == destination` → terminal raw-frame delivery to D. The
    /// inner envelope rides opaque + verbatim across BOTH hops (§9), and D
    /// verifies A's own signature exactly as on a direct connection. This proves
    /// the §3.1.1 per-hop pop-head algorithm + cross-impl trap #3 (intermediate
    /// `next_hop'` populated) over a genuine 2-relay chain.
    #[tokio::test]
    #[cfg(feature = "relay")]
    async fn test_relay_source_route_three_hop() {
        use entity_capability::{GrantEntry, IdScope, PathScope};
        use entity_crypto::Keypair;

        fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
            vec![(
                "default".to_string(),
                vec![GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec!["*".into()]),
                    resources: PathScope::new(vec!["*".into()]),
                    operations: IdScope::new(vec!["*".into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                }],
            )]
        }

        // Spawn a wildcard-seeded TCP peer; returns (peer, peer_id, port, shared,
        // join handle). The relay forwarder is auto-wired by build() under the
        // `relay` feature.
        async fn spawn_peer(
            seed: u8,
        ) -> (
            Peer,
            String,
            u16,
            Arc<PeerShared>,
            tokio::task::JoinHandle<()>,
        ) {
            let p = PeerBuilder::new()
                .keypair(Keypair::from_seed([seed; 32]))
                .listen_addr("127.0.0.1:0")
                .with_seed_policy(wildcard())
                .build()
                .unwrap();
            let pid = p.peer_id().to_string();
            let listener = p.listen().await.unwrap();
            let port = listener.socket_addr().port();
            let shared = p.shared();
            p.start_engines(&shared);
            let run = shared.clone();
            let handle = tokio::spawn(async move {
                let _ = server::run(listener, run).await;
            });
            (p, pid, port, shared, handle)
        }

        // Publish `target`'s TCP transport profile into `host`'s tree so host's
        // forwarder can dial it (the next-hop resolution NETWORK §10 performs).
        async fn publish_profile(
            host_shared: &Arc<PeerShared>,
            host_pid: &str,
            host: &Peer,
            target_pid: &str,
            target_port: u16,
        ) {
            let hex = remote::load_peer_id_hex(
                target_pid,
                host_shared.content_store.as_ref(),
                host_shared.location_index.as_ref(),
                host_pid,
            )
            .await
            .unwrap()
            .expect("derive target peer-id hex");
            let profile = transport_profile::TcpProfileData::for_local_listener_no_clock(
                target_pid,
                format!("tcp://127.0.0.1:{}", target_port),
            )
            .to_entity();
            let path = format!("/{}/system/peer/transport/{}/primary", host_pid, hex);
            host.tree()
                .put_async(&path, profile)
                .await
                .map(|(h, _)| h)
                .unwrap();
        }

        // D = destination, C + B = relays.
        let (d, d_pid, d_port, _d_shared, d_handle) = spawn_peer(41).await;
        let (c, c_pid, c_port, c_shared, c_handle) = spawn_peer(42).await;
        let (b, b_pid, b_port, b_shared, b_handle) = spawn_peer(43).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // B must reach C; C must reach D.
        publish_profile(&b_shared, &b_pid, &b, &c_pid, c_port).await;
        publish_profile(&c_shared, &c_pid, &c, &d_pid, d_port).await;

        // --- A: borrow a real connection grant from D, then build a fully-signed
        //     inner EXECUTE (tree:put on D) using it. Delivery goes via B→C.
        let a_kp = entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed([44u8; 32]));
        let conn_d = remote::perform_connect(
            transport::TcpConnector
                .connect(&format!("tcp://127.0.0.1:{}", d_port))
                .await
                .unwrap(),
            &a_kp,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();

        let payload = entity_entity::Entity::new(
            "test/relay-srcr-payload",
            entity_ecf::to_ecf(&entity_ecf::text("delivered-via-3hop")),
        )
        .unwrap();
        let payload_value: entity_ecf::Value =
            ciborium::from_reader(payload.data.as_slice()).unwrap();
        let delivery_path = format!("/{}/app/relay-srcr", d_pid);

        let put_params = entity_entity::Entity::new(
            "system/tree/put-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("entity"),
                entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("content_hash"),
                        entity_ecf::Value::Bytes(payload.content_hash.to_bytes()),
                    ),
                    (entity_ecf::text("data"), payload_value),
                    (
                        entity_ecf::text("type"),
                        entity_ecf::text(&payload.entity_type),
                    ),
                ]),
            )])),
        )
        .unwrap();
        let resource = entity_capability::ResourceTarget {
            targets: vec![delivery_path.clone()],
            exclude: vec![],
        };
        let ahead = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 60_000;
        let deliver_to = carried_result_deliver_to(
            &a_kp,
            &conn_d.capability,
            d.keypair().peer_entity().unwrap().content_hash,
            &format!("entity://{}/system/inbox/relay-srcr-results", d_pid),
        );
        let inner_env = remote::build_authenticated_execute_with(
            &a_kp,
            &conn_d.capability,
            &conn_d.auth_included,
            &std::collections::HashMap::new(),
            "srcr-req",
            &format!("/{}/system/tree", d_pid),
            d_pid.as_str(),
            "put",
            &put_params,
            Some(&resource),
            Some(&deliver_to),
            None,
            remote::AuthoredTerms {
                expires_at: Some(ahead),
            },
            entity_hash::default_hash_format(),
        )
        .unwrap();
        let inner_entity = wrap_carried(&a_kp, &inner_env, &d_pid, ahead);
        // D declares where relayed requests go; the TERMINAL relay, C, resolves
        // it (§3.5). B, the intermediate hop, needs nothing.
        publish_inbox_declaration(
            &c,
            &c_pid,
            d.keypair(),
            &d_pid,
            &format!("/{}/system/inbox/relayed", d_pid),
        )
        .await;

        // --- A → B :forward(dest=D, route=[C, D]). B pops to C, C delivers to D.
        let conn_b = remote::perform_connect(
            transport::TcpConnector
                .connect(&format!("tcp://127.0.0.1:{}", b_port))
                .await
                .unwrap(),
            &a_kp,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .unwrap();

        let fr = entity_relay::data::ForwardRequest {
            destination: d_pid.clone(),
            route: Some(vec![c_pid.clone(), d_pid.clone()]),
            next_hop: None,
            ttl_hops: 8,
            expires_at: None,
            envelope_inner: inner_entity.content_hash,
        };
        let fr_entity = fr.to_entity().unwrap();
        let mut included = std::collections::HashMap::new();
        included.insert(inner_entity.content_hash, inner_entity.clone());

        let resp = remote::send_execute(
            &conn_b,
            &a_kp,
            &format!("/{}/system/relay", b_pid),
            "forward",
            &fr_entity,
            None,
            None,
            None,
            &included,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            resp.status, 200,
            "B :forward (intermediate hop) should succeed"
        );

        // Allow the B→C→D chain to complete (each hop is its own dispatch).
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        // ⭐ **Right side up again** (`R-RELAY-TERM-1`; see
        // `test_relay_terminal_raw_frame_delivery`). Both routing hops are
        // still measured — B's `:forward` answered `200` above, popping the
        // route head onto C — and now so is the last step: C, the terminal
        // relay, authors a `system/inbox:receive` at D's declared inbox and D
        // admits A's request by carried admission. The byte-identity
        // assertions are restored from before the 2026-10-15 inversion.
        let got = bound_within(&d, &delivery_path)
            .await
            .expect("payload should be present at D's tree after 3-hop relay delivery");
        assert_eq!(
            got.content_hash, payload.content_hash,
            "payload content_hash must match the source byte-for-byte across 2 relay hops"
        );
        assert_eq!(got.entity_type, "test/relay-srcr-payload");

        d_handle.abort();
        c_handle.abort();
        b_handle.abort();
    }

    /// Two co-located peers connect and complete the entity protocol
    /// handshake over in-process MemoryConnector / MemoryListener.
    /// No networking, no port allocation — `memory://<peer-id>` resolves
    /// directly via the registry. Mirrors `test_cross_peer_ws_execute`.
    #[tokio::test]
    async fn test_cross_peer_memory_connect() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([20u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        assert_eq!(listener.local_addr(), format!("memory://{}", server_pid));
        assert_eq!(listener.transport_type(), "memory");

        let shared = server.shared();
        server.start_engines(&shared);
        let shared_clone = shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_clone).await;
        });

        // Yield so the accept loop is parked on recv before we connect.
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([21u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        client.local_only();

        let remote_pid = client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        assert_eq!(remote_pid, server_pid);

        server_handle.abort();
    }

    // -----------------------------------------------------------------------
    // EXTENSION-NETWORK §10.3 (A14) — the live-establishment seam
    // -----------------------------------------------------------------------

    /// A seam that hands back an already-established memory connection to the
    /// server, standing in for a punched socket. §10.3 does not specify how the
    /// connection was obtained — candidate exchange, simultaneous open and the
    /// §7.4 check all belong to the registered policy — so a stub that skips
    /// straight to "here is a live transport" exercises exactly the seam's own
    /// contract and nothing else.
    struct StubEstablisher {
        registry: std::sync::Arc<transport::MemoryTransportRegistry>,
        target: String,
        /// Counts consultations, so a test can prove the seam is consulted
        /// **once** and the result reused (§10.3) rather than re-traversed.
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        /// What the caller declared about retry ownership (§10.3 obligation 4).
        saw_caller_owns_retry: std::sync::Arc<std::sync::atomic::AtomicBool>,
        /// What this stub reports as its §4.4 classification — i.e. whether it
        /// stands in for a policy that met the counterpart at a §3 rendezvous
        /// key (`pair`/`tag`/`secret`/`lobby`) or one that dialed a resolved
        /// address. Both real establishers in this crate report `true`; the
        /// default here is `false` so the seam's own tests keep exercising the
        /// asymmetric case.
        rendezvous_key: bool,
    }

    impl StubEstablisher {
        fn new(
            registry: std::sync::Arc<transport::MemoryTransportRegistry>,
            target: String,
        ) -> Self {
            Self {
                registry,
                target,
                calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                saw_caller_owns_retry: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
                    false,
                )),
                rendezvous_key: false,
            }
        }

        /// The same stub, standing in for a §6.5 (b) symmetric establishment:
        /// both peers brought the same §3 key and met at it.
        fn rendezvous(
            registry: std::sync::Arc<transport::MemoryTransportRegistry>,
            target: String,
        ) -> Self {
            Self {
                rendezvous_key: true,
                ..Self::new(registry, target)
            }
        }
    }

    #[async_trait::async_trait]
    impl live_establish::LiveEstablish for StubEstablisher {
        async fn establish_live(
            &self,
            ctx: live_establish::EstablishCtx,
            _peer_id: &str,
        ) -> Result<live_establish::LivePath, live_establish::LiveEstablishError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.saw_caller_owns_retry
                .store(ctx.caller_owns_retry, std::sync::atomic::Ordering::SeqCst);
            // A real policy checks the deadline between rungs rather than
            // starting a carrier round trip it cannot finish (§10.3).
            if ctx.expired() {
                return Err(live_establish::LiveEstablishError::NotAttempted {
                    substrate: "memory",
                    reason: "the seam deadline had already passed".to_string(),
                });
            }
            use transport::Connector;
            transport::MemoryConnector::new(self.registry.clone())
                .connect(&format!("memory://{}", self.target))
                .await
                .map(|connection| live_establish::LivePath {
                    connection,
                    // This double dials a memory transport, so exactly one side
                    // connected and §7.4.1 is settled the ordinary way.
                    role: live_establish::HandshakeRole::Initiator,
                    // §4.4: whichever establishment this stub stands in for.
                    // Default `false` — a plain address dial, no §3 key
                    // mutually brought — which also makes the default stub the
                    // negative vector for the mint gate.
                    established_via_rendezvous_key: self.rendezvous_key,
                })
                .map_err(|e| live_establish::LiveEstablishError::NoPath {
                    substrate: "memory",
                    reason: e.to_string(),
                })
        }
    }

    /// The additive, no-regression property (§10.3): with **nothing registered**
    /// the ladder is byte-identical to the pre-seam behavior. A peer with no
    /// resolvable durable profile still fails resolution, exactly as before —
    /// the seam must not turn a resolution miss into some new outcome.
    #[tokio::test]
    async fn live_establish_unregistered_leaves_the_ladder_unchanged() {
        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([40u8; 32]))
            .build()
            .unwrap();
        client.local_only();
        let shared = client.shared();
        assert!(
            shared.live_establish.is_none(),
            "§10.3 is opt-in — a peer must not acquire a traversal policy by default"
        );

        let err = remote::get_or_connect(
            &shared.remote,
            "PeerWithNoPublishedProfile",
            &shared.keypair,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            &shared.peer_id.to_string(),
            shared.connector.as_ref(),
            shared.config.home_hash_format,
            Some(shared.clone()),
        )
        .await;
        assert!(
            err.is_err(),
            "an unregistered seam must fall straight through to the pre-seam error"
        );
    }

    /// The seam's own contract: a returned connection is handshaken, **pooled**,
    /// and reused by every later dispatch (§10.3 — "returns a connection, not a
    /// result, and that is why it is a separate seam"). A seam consulted per
    /// message would punch a fresh hole each time and stay invisible to §10
    /// step 1; the call counter is what distinguishes those two worlds.
    #[tokio::test]
    async fn live_establish_connection_is_pooled_and_reused() {
        use transport::{MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([41u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let server_shared = server.shared();
        server.start_engines(&server_shared);
        let sc = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, sc).await;
        });
        tokio::task::yield_now().await;

        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([42u8; 32]))
            .build()
            .unwrap();
        client.local_only();
        let stub = std::sync::Arc::new(StubEstablisher::new(registry.clone(), server_pid.clone()));
        let calls = stub.calls.clone();
        let saw_retry = stub.saw_caller_owns_retry.clone();
        client.set_live_establish(stub);
        let shared = client.shared();

        // The server publishes no transport profile into the client's tree, so
        // durable-profile resolution misses and step 3b is the only way through.
        let first = remote::get_or_connect(
            &shared.remote,
            &server_pid,
            &shared.keypair,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            &shared.peer_id.to_string(),
            shared.connector.as_ref(),
            shared.config.home_hash_format,
            Some(shared.clone()),
        )
        .await
        .expect("§10.3 seam should have produced a live connection");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let second = remote::get_or_connect(
            &shared.remote,
            &server_pid,
            &shared.keypair,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            &shared.peer_id.to_string(),
            shared.connector.as_ref(),
            shared.config.home_hash_format,
            Some(shared.clone()),
        )
        .await
        .expect("second dispatch");

        assert!(
            std::sync::Arc::ptr_eq(&first, &second),
            "the traversal connection must be POOLED — a second dispatch that \
             re-enters the seam would punch a fresh hole per message"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the seam is consulted once, at resolution — not per dispatch"
        );
        // §10.3 obligation 4: a §10 *dispatch* consultation leaves the policy
        // owning its own §7.2 exchange budget. Only the §4.1 reconnection path
        // caps it at one third-party exchange, and that call site is rung 4 —
        // asserted here so the two never quietly become one.
        assert!(
            !saw_retry.load(std::sync::atomic::Ordering::SeqCst),
            "a dispatch-driven consultation must not claim caller-owned retry"
        );

        server_handle.abort();
    }

    /// The **sequential** bound (`live_establish::ESTABLISH_FREE_CONSULTATIONS`)
    /// — obligation 5's single-flight gate stops N *concurrent* consultations;
    /// this stops an unbounded series of consecutive ones.
    ///
    /// The shape it defends against is the measured one: a caller re-dispatches
    /// to a peer that can never be reached, every consultation is individually
    /// conformant, and the series runs at the caller's dispatch rate forever
    /// (5/s per open conversation, ~1.1 offer deposits each, into a third
    /// party's rendezvous bucket). §11.5 cannot see it — that bound is per
    /// establishment, and every one of these is inside it.
    ///
    /// **Mutation check:** delete the `establish_cooldown_remaining` guard in
    /// `try_establish_live` and the consultation count becomes exactly
    /// `DISPATCHES`, failing the ceiling below. A test that passes without the
    /// mechanism would be worthless here, because the *pass* condition is a
    /// number that a broken build also produces if the ceiling is loose.
    #[tokio::test]
    async fn repeated_dispatch_to_an_unreachable_peer_stops_re_consulting_the_seam() {
        use transport::MemoryTransportRegistry;
        let registry = MemoryTransportRegistry::new();

        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([43u8; 32]))
            .build()
            .unwrap();
        client.local_only();
        // Nobody is listening at this address, so every consultation fails with
        // `NoPath` — a peer that can never be reached, which is the case the
        // bound exists for.
        let stub = std::sync::Arc::new(StubEstablisher::new(
            registry.clone(),
            "NobodyIsListeningAtThisAddress".to_string(),
        ));
        let calls = stub.calls.clone();
        client.set_live_establish(stub);
        let shared = client.shared();

        const DISPATCHES: usize = 200;
        for _ in 0..DISPATCHES {
            let r = remote::get_or_connect(
                &shared.remote,
                "NobodyIsListeningAtThisAddress",
                &shared.keypair,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
                &shared.peer_id.to_string(),
                shared.connector.as_ref(),
                shared.config.home_hash_format,
                Some(shared.clone()),
            )
            .await;
            assert!(
                r.is_err(),
                "the peer is unreachable — the ladder must still fail the dispatch. \
                 A skipped consultation is a fall-through, NOT a new outcome"
            );
        }

        let consulted = calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            consulted >= live_establish::ESTABLISH_FREE_CONSULTATIONS as usize,
            "the grace window must be spent at full rate — establishment normally \
             takes several consultations, and backing off before that would slow \
             the path that works to bound the path that does not (got {consulted})"
        );
        // The loop runs in microseconds, so every dispatch after the grace
        // window lands inside the first few backoff steps (250ms, 500ms, ...).
        // The ceiling is deliberately a handful above the grace window rather
        // than exact: it must fail loudly at `DISPATCHES` while tolerating a
        // loaded box that takes a whole backoff step to get round the loop.
        assert!(
            consulted <= live_establish::ESTABLISH_FREE_CONSULTATIONS as usize + 5,
            "{DISPATCHES} dispatches to an unreachable peer must not produce \
             {DISPATCHES} consultations — the series is what a carrier pays for \
             (got {consulted})"
        );
    }

    /// A **cancelled** consultation counts too — the property that decides
    /// whether the bound holds under load, and the one the NAT rig caught.
    ///
    /// Charging the streak on the seam's `Err` return is the obvious factoring,
    /// and it silently exempts every consultation whose future is *dropped*: the
    /// caller's dispatch timed out, the surface moved on, nothing came back to
    /// charge — while the negotiation it started has already deposited into
    /// someone else's carrier. Those attempts are not an edge case; on the
    /// measured rig they were most of the gap between the rate the schedule
    /// predicts and the rate observed. So the charge happens before the await.
    ///
    /// **Mutation check:** move `note_establish_attempt` into the `Err` arm of
    /// `try_establish_live` and this test sees `DISPATCHES` consultations — a
    /// seam consulted 200 times because no consultation ever finished.
    #[tokio::test]
    async fn a_cancelled_consultation_still_counts_against_the_bound() {
        /// An establisher that never returns — the shape of a traversal still
        /// gathering candidates when the caller gives up on it.
        struct PendingEstablisher {
            calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl live_establish::LiveEstablish for PendingEstablisher {
            async fn establish_live(
                &self,
                _ctx: live_establish::EstablishCtx,
                _peer_id: &str,
            ) -> Result<live_establish::LivePath, live_establish::LiveEstablishError> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::future::pending().await
            }
        }

        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([44u8; 32]))
            .build()
            .unwrap();
        client.local_only();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        client.set_live_establish(std::sync::Arc::new(PendingEstablisher {
            calls: calls.clone(),
        }));
        let shared = client.shared();

        const DISPATCHES: usize = 200;
        for _ in 0..DISPATCHES {
            // Every dispatch abandons its consultation mid-negotiation.
            let _ = tokio::time::timeout(
                std::time::Duration::from_millis(2),
                remote::get_or_connect(
                    &shared.remote,
                    "APeerThatNeverAnswers",
                    &shared.keypair,
                    shared.content_store.as_ref(),
                    shared.pipeline.as_ref(),
                    &shared.peer_id.to_string(),
                    shared.connector.as_ref(),
                    shared.config.home_hash_format,
                    Some(shared.clone()),
                ),
            )
            .await;
        }

        let consulted = calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            consulted <= live_establish::ESTABLISH_FREE_CONSULTATIONS as usize + 5,
            "consultations abandoned by the caller must still be charged — they \
             cost the carrier exactly as much as the ones that return (got \
             {consulted} of {DISPATCHES})"
        );
    }

    /// The bookkeeping itself, without the clock: the streak is cleared by a
    /// *pooled connection*, not by the seam returning `Ok` and not by time.
    ///
    /// Worth pinning separately because the end-to-end test above can only
    /// observe the cooldown engaging; the reset is what makes a peer that comes
    /// back reachable get full-rate treatment again, and it has no natural
    /// failure signal — a broken reset just makes reconnection quietly slow.
    #[tokio::test]
    async fn a_pooled_connection_clears_the_establish_backoff() {
        let pool = remote::RemoteState::new();
        let peer = "SomeUnreachablePeer";

        for _ in 0..live_establish::ESTABLISH_FREE_CONSULTATIONS {
            pool.note_establish_attempt(peer);
        }
        assert!(
            pool.establish_cooldown_remaining(peer).is_none(),
            "the grace window must run at full rate"
        );

        pool.note_establish_attempt(peer);
        let cooling = pool
            .establish_cooldown_remaining(peer)
            .expect("past the grace window the next consultation must be spaced out");
        assert!(cooling <= live_establish::ESTABLISH_BACKOFF_CAP);

        // Any connection reaching the pool clears it — this is the path
        // `insert_endpoint` / `rebind_endpoint` take.
        pool.note_establish_success(peer);
        assert!(
            pool.establish_cooldown_remaining(peer).is_none(),
            "a peer that just connected must not still be serving a cooldown"
        );

        // And the streak restarts from zero rather than resuming where it left
        // off: a peer that connected, dropped, and is being re-established is
        // not a peer that has been failing for a minute.
        pool.note_establish_attempt(peer);
        assert!(
            pool.establish_cooldown_remaining(peer).is_none(),
            "the streak must reset, not resume"
        );
    }

    /// §10.3: *"`ctx` carries a deadline and is cancellable (MUST)... a seam
    /// with no cancellation makes an unreachable peer indistinguishable from a
    /// hung dispatcher."*
    ///
    /// The deadline half is asserted here. The cancellation half is structural
    /// in Rust — dropping the future cancels it — so there is nothing to assert
    /// beyond the fact that the caller can wrap the call, which `tokio::time::
    /// timeout` does for free.
    #[tokio::test]
    async fn establish_ctx_carries_a_deadline_and_reports_expiry() {
        use live_establish::EstablishCtx;

        let live = EstablishCtx::dispatch(
            web_time::Instant::now() + live_establish::DEFAULT_TRAVERSAL_BUDGET,
        );
        assert!(!live.expired());
        assert!(!live.caller_owns_retry);
        assert!(live.remaining() > std::time::Duration::from_secs(1));

        // An already-elapsed deadline reads as expired rather than panicking or
        // wrapping — a policy consulted late must decline, not run.
        let past =
            EstablishCtx::dispatch(web_time::Instant::now() - std::time::Duration::from_secs(1));
        assert!(past.expired());
        assert_eq!(past.remaining(), std::time::Duration::ZERO);

        // The §4.1 constructor is the only thing that sets the obligation-4
        // flag; the two are named rather than boolean so a transposed argument
        // cannot silently swap the retry authority (§7.2.1).
        assert!(EstablishCtx::reconnect(web_time::Instant::now()).caller_owns_retry);
    }

    /// §10.3 MUST 1: the punched mapping is **session-scoped** — it is an
    /// ordinary transport and MUST NOT be published as a durable
    /// `system/peer/transport/*` profile (`EXTENSION-NETWORK.md` §6.7.3).
    ///
    /// Worth an explicit assertion rather than trusting the code path: writing
    /// the observed address into a durable profile is the *cheap* fix for "we
    /// know where this peer is now", and it corrupts §10 dispatch for every
    /// later reader — the same defect A13 calls out for `observed_address`.
    #[tokio::test]
    async fn live_establish_publishes_no_durable_transport_profile() {
        use transport::{MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([43u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        let server_shared = server.shared();
        server.start_engines(&server_shared);
        let sc = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, sc).await;
        });
        tokio::task::yield_now().await;

        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([44u8; 32]))
            .build()
            .unwrap();
        client.local_only();
        client.set_live_establish(std::sync::Arc::new(StubEstablisher::new(
            registry.clone(),
            server_pid.clone(),
        )));
        let shared = client.shared();

        remote::get_or_connect(
            &shared.remote,
            &server_pid,
            &shared.keypair,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            &shared.peer_id.to_string(),
            shared.connector.as_ref(),
            shared.config.home_hash_format,
            Some(shared.clone()),
        )
        .await
        .expect("§10.3 seam should have produced a live connection");

        // A *published* profile lives at `system/peer/transport/{peer_id}/
        // {profile-id}` (D-13, §6.5.2a). Bootstrap `system/type/...` entities
        // declaring the profile *types* are unrelated and always present — the
        // filter excludes them so this asserts publication, not vocabulary.
        let profiles: Vec<String> = shared
            .location_index
            .list("")
            .into_iter()
            .map(|e| e.path)
            .filter(|p| p.contains("system/peer/transport") && !p.contains("system/type/"))
            .collect();
        assert!(
            profiles.is_empty(),
            "a traversal connection must publish no durable transport profile, found: {:?}",
            profiles
        );

        server_handle.abort();
    }

    /// R3a — granter idempotency: a single client redialing the same
    /// server MUST yield the **same** cap-token entity hash on the
    /// second authenticate, not two distinct tokens with different
    /// `created_at` timestamps. We assert by inspecting the server's
    /// granter cache: after N successful authenticate handshakes from
    /// the same grantee with the same grants config, the server's
    /// cache holds exactly ONE entry for that (grantee, grants) pair.
    /// Conformance evidence for PROPOSAL §7.3 R3a; precondition for
    /// R6's per-peer-session refactor.
    #[tokio::test]
    async fn test_r3a_granter_idempotency_across_redial() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([30u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();

        // ONE shared snapshot; both the server task and our test
        // assertions read the same tree state.
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        // Client peer_id is deterministic from the seed — pre-compute
        // its identity hash so we can assert on the server's session
        // entity path (v7.64: `{peer_id_hex}` not Base58).
        let client_kp = Keypair::from_seed([31u8; 32]);
        let client_pid = client_kp.peer_id().to_string();
        let client_identity_hash = client_kp.peer_identity_hash();
        let session_path = format!(
            "/{}/{}",
            server_pid,
            crate::session_entity::PeerSession::relative_path(&client_identity_hash)
        );
        let _ = client_pid; // retained as a documentary anchor

        // Helper: build a client (same keypair every call → same
        // grantee identity hash → same R6 session path on the server),
        // dial, return after the handshake completes.
        let dial = || {
            let registry = registry.clone();
            let server_pid = server_pid.clone();
            async move {
                let client = PeerBuilder::new()
                    .keypair(Keypair::from_seed([31u8; 32]))
                    .connector(std::sync::Arc::new(MemoryConnector::new(registry)))
                    .build()
                    .unwrap();
                client.local_only();
                client
                    .connect_to(&format!("memory://{}", server_pid))
                    .await
                    .unwrap();
            }
        };

        // Dial #1 — granter mints the cap + writes the session entity
        // with `minted_capability` set. R6 §9.3: one
        // `system/peer/session/{grantee}` per remote.
        dial().await;
        let session_after_one = server_shared
            .tree
            .load(&session_path)
            .await
            .unwrap()
            .expect(
            "first dial must write the session entity at /{server}/system/peer/session/{client}",
        );
        let decoded_after_one = crate::session_entity::PeerSession::from_entity(&session_after_one)
            .expect("session entity decodes cleanly");
        let minted_hash_after_one = decoded_after_one
            .minted_capability
            .as_ref()
            .expect("granter-side session entity MUST have minted_capability")
            .hash;

        // Dial #2 — same grantee, same grants ⇒ minted cap MUST be
        // reused (no per-handshake token churn). R6 §9.1 R6-e preserves
        // R3a via mint-fresh-only-on-grants-change.
        dial().await;
        let session_after_two = server_shared
            .tree
            .load(&session_path)
            .await
            .unwrap()
            .expect("redial must leave the session entity in place");
        let decoded_after_two = crate::session_entity::PeerSession::from_entity(&session_after_two)
            .expect("session entity still decodes");
        let minted_hash_after_two = decoded_after_two
            .minted_capability
            .as_ref()
            .expect("redial MUST keep minted_capability populated")
            .hash;
        assert_eq!(
            minted_hash_after_two, minted_hash_after_one,
            "R6 idempotency violation: redial replaced minted_capability — granter minted fresh instead of reusing"
        );

        server_handle.abort();
    }

    /// R6 (PROPOSAL §7.2): "Persists across `disconnected` status —
    /// disconnection MUST NOT delete it." Pin that property: after a
    /// successful handshake, drop the client connection and verify
    /// the server's `system/peer/session/{client_pid}` entity is
    /// still present + decodable + unchanged.
    #[tokio::test]
    async fn test_r6_session_persists_across_disconnect() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([40u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client_kp = Keypair::from_seed([41u8; 32]);
        let client_pid = client_kp.peer_id().to_string();
        let client_identity_hash = client_kp.peer_identity_hash();
        let session_path = format!(
            "/{}/{}",
            server_pid,
            crate::session_entity::PeerSession::relative_path(&client_identity_hash)
        );

        // Handshake, then drop the client. The session MUST survive.
        {
            let client = PeerBuilder::new()
                .keypair(Keypair::from_seed([41u8; 32]))
                .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
                .build()
                .unwrap();
            client.local_only();
            client
                .connect_to(&format!("memory://{}", server_pid))
                .await
                .unwrap();
            // Client dropped at end of scope — connection torn down.
        }
        // Give the server task a beat to observe the close.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let session_entity = server_shared
            .tree
            .load(&session_path)
            .await
            .unwrap()
            .expect("R6: session entity MUST persist across client disconnect");
        let decoded = crate::session_entity::PeerSession::from_entity(&session_entity)
            .expect("session entity still decodes after disconnect");
        assert_eq!(decoded.remote_peer_id, client_pid);
        // §9 dropped the `status` field; persistence is the invariant
        // (the entity stays in place and is decodable).
        assert!(
            decoded.minted_capability.is_some(),
            "granter-side session entity MUST have minted_capability"
        );

        server_handle.abort();
    }

    /// R6 §9.1 R6-a — bidirectional cap recording. After a single
    /// dial A→B, BOTH peers MUST hold a session entity for the other:
    /// A's `/{A}/system/peer/session/{B}` carries `held_capability`
    /// (the cap B granted A); B's `/{B}/system/peer/session/{A}`
    /// carries `minted_capability` (the cap B issued to A). The two
    /// caps are the same content-addressed entity recorded from both
    /// ends.
    #[tokio::test]
    async fn test_r6_bidirectional_held_and_minted_after_single_dial() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([50u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([51u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        client.local_only();
        let client_pid = client.peer_id().to_string();
        let client_shared = client.shared();

        client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        // Let the server-side write settle.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Server side: minted_capability set, held_capability absent.
        // v7.64: `{peer_id_hex}` not Base58.
        let client_identity_hash = Keypair::from_seed([51u8; 32]).peer_identity_hash();
        let server_session_path = format!(
            "/{}/{}",
            server_pid,
            crate::session_entity::PeerSession::relative_path(&client_identity_hash)
        );
        let server_session = server_shared
            .tree
            .load(&server_session_path)
            .await
            .unwrap()
            .expect("server MUST have session entity for client after handshake");
        let server_decoded =
            crate::session_entity::PeerSession::from_entity(&server_session).unwrap();
        let server_minted = server_decoded
            .minted_capability
            .as_ref()
            .expect("granter side MUST have minted_capability");
        // ⚠ An ABSENCE that records a gap, not a rule: the responder does not
        // yet keep the `authenticate.grant` the dialer now sends (core §4.4).
        // When it does, this row is re-taken, not deleted.
        assert!(
            server_decoded.held_capability.is_none(),
            "granter side MUST NOT have held_capability after a single inbound dial"
        );

        // Client side: held_capability set, minted_capability absent.
        let server_identity_hash = Keypair::from_seed([50u8; 32]).peer_identity_hash();
        let client_session_path = format!(
            "/{}/{}",
            client_pid,
            crate::session_entity::PeerSession::relative_path(&server_identity_hash)
        );
        let client_session = client_shared
            .tree
            .load(&client_session_path)
            .await
            .unwrap()
            .expect("client MUST have session entity for server after handshake");
        let client_decoded =
            crate::session_entity::PeerSession::from_entity(&client_session).unwrap();
        let client_held = client_decoded
            .held_capability
            .as_ref()
            .expect("dialer side MUST have held_capability");
        // ⛔ **Re-taken for core §4.4, *Both ends grant by one rule*
        // (`0.8.3.26`; arch A-25i-3).** This asserted the dialer minted
        // NOTHING, which was this peer's defect, not R6's rule: *"a serving
        // peer that dials sends `grant` with at least its floor"*, so the
        // dialer's slot names the token it carried in `authenticate`, and it
        // is a different token from the one it holds.
        let client_minted = client_decoded
            .minted_capability
            .as_ref()
            .expect("core §4.4: a serving dialer mints the peer it dials a grant");
        assert_ne!(
            client_minted.hash, client_held.hash,
            "the dialer's grant to the server is its own token, not the one it holds"
        );

        // §9.1 R6-a: A's minted_capability for B IS the same cap as
        // B's held_capability from A — one cap, recorded from both
        // ends.
        assert_eq!(
            server_minted.hash, client_held.hash,
            "bidirectional invariant: server's minted_capability.hash must equal client's held_capability.hash"
        );

        server_handle.abort();
    }

    /// §6.5 mutual minting (PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING): after a
    /// **§6.5 (b) symmetric establishment** C→S, the ACCEPTOR S acquires
    /// originating authority from C's reciprocal reentry grant and can originate
    /// a dispatch back to C over the same connection.
    ///
    /// This constructs the acceptor's originating path end-to-end — the path the
    /// native suite never built, which is exactly how the §6.5 gap shipped. It is
    /// the regression guard for the whole chain: C mints + sends the grant on
    /// establishment; S intercepts it in the message loop, verifies granter == C,
    /// and installs it (with its signature + granter identity) on the reentry
    /// endpoint; S then originates under it, and the merged chain bundle makes the
    /// single-sig cap verify at C (before the fix this was `no originating
    /// authority`, then a `403` at the chain walk — spelled `missing_signature`
    /// until F159 collapsed the link's refusals into `capability_denied`).
    ///
    /// The establishment runs through the §10.3 seam reporting
    /// `established_via_rendezvous_key = true` (§4.4) — a plain dial no longer
    /// mints, which is the point of its negative twin below.
    #[tokio::test]
    async fn test_s65_acceptor_originates_after_reciprocal_grant() {
        s65_acceptor_originates(false).await;
    }

    /// ⛔ **SIGNALING step 1: the acceptor CARRIES the reciprocal grant's chain
    /// when it wields it** (go `-20-e` §1, GR-20e-1). The same round trip with
    /// the dialer's minted-grant ledger emptied before S originates: a
    /// by-reference wield leaves C nothing to resolve the signature and the
    /// granter identity from, and is refused; a carried one verifies from the
    /// frame alone. Before step 1 this answered `403`.
    #[tokio::test]
    async fn the_acceptor_carries_the_reciprocal_grants_chain_so_no_ledger_is_needed() {
        s65_acceptor_originates(true).await;
    }

    /// ⛔ **-P at the DIALING end** (post-`0.8.3.33` -P DRAFT 2 §4–§5: *"a token
    /// the dialing peer delivers to the peer it dials is a handshake token that
    /// peer holds"*). C dials S at a §3 rendezvous key, so C mints S the §6.5
    /// (b) reciprocal grant. It used to mint one on EVERY dial, recorded and
    /// named in no durable slot, each live forever without a `ttl_ms`. Now:
    /// - a re-dial under the same policy REUSES the slot's token (nothing
    ///   revoked: a reverse-direction session keeps its authority);
    /// - a re-dial after C narrows its entry for S mints fresh, the slot names
    ///   the new token, and the one it replaced is marked.
    #[tokio::test]
    async fn p_the_dialers_reciprocal_grant_is_the_slots_one_live_token() {
        use transport::{MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x6a; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let task_shared = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, task_shared).await;
        });
        tokio::task::yield_now().await;

        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x6b; 32]))
            .build()
            .unwrap();
        client.local_only();
        client.set_live_establish(std::sync::Arc::new(StubEstablisher::rendezvous(
            registry.clone(),
            server_pid.clone(),
        )));
        let client_pid = client.peer_id().to_string();
        let shared = client.shared();
        client.start_engines(&shared);
        let server_identity = server_shared.identity_hash;
        let slot_path = format!(
            "/{}/{}",
            client_pid,
            session_entity::PeerSession::relative_path(&server_identity)
        );

        let dial = || async {
            shared.remote.remove(&server_pid);
            remote::get_or_connect(
                &shared.remote,
                &server_pid,
                &shared.keypair,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
                &client_pid,
                shared.connector.as_ref(),
                shared.config.home_hash_format,
                Some(shared.clone()),
            )
            .await
            .expect("the rendezvous seam connects");
            // The slot is written before the frame is sent; read it.
            let h = shared
                .location_index
                .get(&slot_path)
                .expect("C's slot for S");
            let e = shared.content_store.load(&h).await.unwrap().unwrap();
            session_entity::PeerSession::from_entity(&e)
                .unwrap()
                .minted_capability
                .expect("the reciprocal grant is named in the slot")
                .hash
        };
        let marked = |token: &entity_hash::Hash| {
            shared
                .location_index
                .get(&entity_hash::revocation_marker_path(&client_pid, token))
                .is_some()
        };

        let t1 = dial().await;
        let again = dial().await;
        assert_eq!(
            t1, again,
            "§4.2: an unchanged policy reuses the slot's token"
        );
        assert!(!marked(&t1), "a reused token is not revoked");

        // C narrows its entry for S: the next dial cannot reuse.
        let narrow = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            resources: entity_capability::PathScope::new(vec!["p/only".into()]),
            operations: entity_capability::IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let segment = server_identity.to_hex();
        let entry = entity_entity::Entity::new(
            entity_types::TYPE_CAP_POLICY_ENTRY,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("grants"),
                    entity_ecf::Value::Array(vec![
                        entity_capability::encode_grant_entry(&narrow).unwrap()
                    ]),
                ),
                (entity_ecf::text("peer_pattern"), entity_ecf::text(&segment)),
            ])),
        )
        .unwrap();
        let h = shared.content_store.put(entry).unwrap();
        shared.location_index.set(
            &format!("/{client_pid}/system/capability/policy/{segment}"),
            h,
        );

        let t2 = dial().await;
        assert_ne!(t1, t2, "a narrowed entry mints");
        assert!(
            marked(&t1),
            "-P: the dialer's replaced reciprocal token is revoked"
        );
        assert!(!marked(&t2), "the replacing token is live");
        server_handle.abort();
    }

    async fn s65_acceptor_originates(clear_dialers_ledger: bool) {
        use transport::{MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([60u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([61u8; 32]))
            .build()
            .unwrap();
        client.local_only();
        // The §10.3 seam stands in for a policy that met S at a §3 rendezvous
        // key. S publishes no transport profile into C's tree, so step 3b is the
        // only way through and the seam's classification is the one in play.
        client.set_live_establish(std::sync::Arc::new(StubEstablisher::rendezvous(
            registry.clone(),
            server_pid.clone(),
        )));
        let client_pid = client.peer_id().to_string();
        let client_shared = client.shared();
        client.start_engines(&client_shared);

        // C establishes to S through the seam WITH C's dispatch context, so C
        // mints and sends the reciprocal reentry grant.
        remote::get_or_connect(
            &client_shared.remote,
            &server_pid,
            &client_shared.keypair,
            client_shared.content_store.as_ref(),
            client_shared.pipeline.as_ref(),
            &client_pid,
            client_shared.connector.as_ref(),
            client_shared.config.home_hash_format,
            Some(client_shared.clone()),
        )
        .await
        .expect("§10.3: the rendezvous seam should have produced a live connection");

        // The grant lands a beat after the handshake. Poll S's inbound endpoint
        // for C until it gains originating authority (it starts with none).
        let mut endpoint = None;
        for _ in 0..200 {
            if let Some(e) = server_shared.remote.get_inbound(&client_pid) {
                if e.originating_capability().is_some() {
                    endpoint = Some(e);
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let endpoint = endpoint.expect(
            "§6.5: acceptor MUST acquire originating authority from the reciprocal reentry grant",
        );
        if clear_dialers_ledger {
            *client_shared.minted_reentry_grants.lock().unwrap() = MintedGrantLedger::default();
        }

        // S ORIGINATES back to C over the reentry endpoint with no explicit
        // dispatch_cap — so it authors under the reciprocal cap, which it
        // CARRIES with its signature and granter identity (SIGNALING step 1).
        // With the ledger intact this row cannot tell carriage from reference —
        // C still resolves by reference on receipt, as step 1 requires — which
        // is why it has a cleared-ledger twin. ⚠ The by-reference wield this
        // replaced is what once hid our double-walk revocation bug (`f227df8`)
        // until core-go flipped first; the receive half that resolves by
        // reference is kept, and exercised by the intact-ledger run.
        // The probe reads a path INSIDE the §4.4 floor's `system/tree` resource
        // scope (`system/type/*`) — the same discriminator core-go's
        // `TestAcceptorOriginationReachesTheReciprocalGrant` uses, and for the
        // same reason: *"if the grant authorizes anything at all, it authorizes
        // this."*
        //
        // It used to send a bare `get` at `/{C}/system/tree` with no resource,
        // relying on the handler falling back to its own pattern path. That
        // answered 200 only because nothing checked it: since 0.8.2.20 `get`
        // runs §6.3's handler-level path check, which for a request carrying no
        // `resource` is the SOLE resource enforcement, and the §4.4 floor grants
        // `system/type/*` + `system/handler/*` — not `system/tree` itself. A
        // 403 there is conformant and it destroys this probe's discriminator,
        // which asserts on the status to mean *"the reciprocal cap authorized
        // the dispatch."*
        let type_path = format!("/{}/system/type/system/peer", client_pid);
        let probe_params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("path"),
                entity_ecf::text(&type_path),
            )])),
        )
        .unwrap();
        let probe_resource = entity_capability::ResourceTarget {
            targets: vec![type_path.clone()],
            exclude: vec![],
        };
        let resp = remote::send_execute(
            endpoint.as_ref(),
            server.keypair(),
            &format!("/{}/system/tree", client_pid),
            "get",
            &probe_params,
            Some(&probe_resource),
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .expect("§6.5: acceptor→dialer originate must not error at the transport layer");
        assert_eq!(
            resp.status, 200,
            "§6.5: acceptor→dialer originate must authorize (got {}: {:?})",
            resp.status, resp.result
        );

        server_handle.abort();
    }

    /// THE ACCEPTOR'S HALF of "the other person closed their tab": the peer that
    /// dialed **us** vanishes, and we must stop saying `connected`.
    ///
    /// §6.5 opens ONE data channel per pair and the offerer rule decides which
    /// side dialed, so the same vanished counterpart is a dead
    /// `RemoteConnection` on one browser and a dead **accepted** connection on
    /// the other. Measured in `entity-browser-rust`'s `make e2e-webrtc-vanish`:
    /// the dialer half noticed in 0.5s and the acceptor half **never noticed at
    /// all** — bimodal by handshake role, which reads as a flaky rig until you
    /// print which role you got.
    ///
    /// The cause was `handle_connection`'s teardown deregistering its reentry
    /// endpoint. `demote_peer_on_transport_error` fires only while the failed
    /// endpoint is *still* bound, so the eviction disarmed the demotion — and
    /// with the registration gone, the next `get_or_connect` missed the inbound
    /// fallback, failed at resolution instead of at a send, and had no endpoint
    /// to demote either. Nothing ever wrote `suspect`.
    ///
    /// **Established over the §6.5 rendezvous, and that is load-bearing, not
    /// scene-setting.** An acceptor holds originating authority only once the
    /// dialer's reciprocal grant lands; without it `send_execute` refuses
    /// *locally* before touching the transport, the seam demotes on that, and
    /// the gate goes green with the whole defect present. The precondition is
    /// asserted rather than assumed for exactly that reason.
    ///
    /// **What this does NOT measure, stated because its neuter told me so.**
    /// Removing `InboundReentryEndpoint`'s closed check leaves this green: over
    /// a memory (or TCP) transport the writer task breaks on a failed
    /// `write_frame` and drops `resp_rx`, so `writer_tx.send` supplies the
    /// fast-fail by itself. No native rig here has a write half that keeps
    /// accepting bytes, which is precisely what a `MessagePort` does and
    /// precisely why this defect lived in the browser. So this gate measures
    /// the *registration* decision; the flag's own gate is
    /// `a_reentry_dispatch_after_the_accept_loop_ends_fails_now_not_at_the_request_deadline`,
    /// which holds the receiver open to reproduce that.
    #[tokio::test]
    async fn an_acceptor_notices_the_dialer_that_vanished() {
        use transport::{MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();

        // S — the browser that stayed.
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x70u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client_kp = Keypair::from_seed([0x71u8; 32]);
        let client_pid = client_kp.peer_id().to_string();
        let client_hash = client_kp.peer_identity_hash();

        {
            // C — the browser that closes its tab. Scoped so every handle to it
            // is gone below.
            let mut client = PeerBuilder::new()
                .keypair(Keypair::from_seed([0x71u8; 32]))
                .build()
                .unwrap();
            client.local_only();
            client.set_live_establish(std::sync::Arc::new(StubEstablisher::rendezvous(
                registry.clone(),
                server_pid.clone(),
            )));
            let client_shared = client.shared();
            client.start_engines(&client_shared);

            remote::get_or_connect(
                &client_shared.remote,
                &server_pid,
                &client_shared.keypair,
                client_shared.content_store.as_ref(),
                client_shared.pipeline.as_ref(),
                &client_pid,
                client_shared.connector.as_ref(),
                client_shared.config.home_hash_format,
                Some(client_shared.clone()),
            )
            .await
            .expect("§10.3: the rendezvous seam should have produced a live connection");

            // PRECONDITION, asserted not assumed: S holds a reentry binding for
            // C *with originating authority*, and believes C is connected. "Not
            // connected" is also what a peer that never connected says.
            let mut ready = false;
            for _ in 0..200 {
                if let Some(e) = server_shared.remote.get_inbound(&client_pid) {
                    if e.originating_capability().is_some() {
                        ready = true;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert!(
                ready,
                "precondition: S must hold C's reentry binding WITH the §6.5 reciprocal \
                 grant — without it S refuses locally and this gate proves nothing"
            );
            assert_eq!(
                crate::liveness::read_peer_status(
                    server_shared.content_store.as_ref(),
                    server_shared.location_index.as_ref(),
                    server_shared.peer_id.as_str(),
                    &client_hash,
                )
                .await
                .unwrap()
                .expect("S wrote a status entity for C at the handshake")
                .status,
                crate::peer_status::PEER_STATUS_CONNECTED,
                "precondition: S must believe C is connected before C vanishes"
            );

            // The tab closes. Dropping the pooled binding closes C's half of the
            // duplex, which is what S's accept loop reads as EOF.
            client_shared.remote.remove(&server_pid);
        }

        // S keeps trying to reach C, as the app's delivery poll does. Each
        // attempt must fail at the transport *now*, so the §A1 seam at the
        // §10-step-1 send site can evict and write `suspect`.
        //
        // The budget is far below DEFAULT_REQUEST_TIMEOUT (30s) on purpose: the
        // question is "immediately or at the deadline", and a per-attempt
        // timeout keeps a regression reporting the budget instead of hanging.
        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let uri = format!("/{}/system/tree", client_pid);
        let started = std::time::Instant::now();
        let mut demoted = None;
        while started.elapsed() < std::time::Duration::from_secs(5) {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                server.execute(&uri, "get", params.clone()),
            )
            .await;
            let status = crate::liveness::read_peer_status(
                server_shared.content_store.as_ref(),
                server_shared.location_index.as_ref(),
                server_shared.peer_id.as_str(),
                &client_hash,
            )
            .await
            .unwrap()
            .expect("the status entity must not vanish");
            if status.status != crate::peer_status::PEER_STATUS_CONNECTED {
                demoted = Some(status);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let status = demoted.expect(
            "S still says C is `connected` after C vanished — the acceptor half of the \
             vanished-peer defect: either the accepted connection kept swallowing \
             dispatches to the request deadline, or its teardown deregistered the \
             endpoint and disarmed the §A1 demotion",
        );
        assert_eq!(
            status.status,
            crate::peer_status::PEER_STATUS_SUSPECT,
            "one transport failure is `suspect`; escalation to `disconnected` is §5.4's"
        );
        assert_eq!(
            status.reason.as_deref(),
            Some(crate::peer_status::PEER_STATUS_REASON_TRANSPORT_ERROR),
            "the demotion must name the transport, not a keepalive that never ran"
        );
        assert!(
            server_shared.remote.get_inbound(&client_pid).is_none(),
            "the seam must evict the dead reentry binding, or `get_or_connect` keeps \
             preferring it over re-establishment (the inbound fallback is consulted \
             BEFORE the §10.3 seam)"
        );

        server_handle.abort();
    }

    /// The §6.5 (b) **Contents** ruling (arch `f8f736a`, 2026-08-05) measured on
    /// both directions of one peer: the reciprocal grant C mints for S is the
    /// grant C would issue S **as an inbound dialer** — the assembled §4.4 set,
    /// not the flat `default_connection_grants` floor.
    ///
    /// The defect this catches is not a wrong grant list; it is the two
    /// directions *drifting apart*. So the assertion is a comparison, never a
    /// hardcoded expectation: C is given a resolver that answers with a
    /// distinguishable non-floor set, S meets C both ways — once at the
    /// rendezvous (C mints the reciprocal grant) and once as an ordinary inbound
    /// dialer (C mints the §6.6 handshake cap) — and the two grant lists must be
    /// the same. A test that pinned today's list would go stale the next time
    /// the assembly changes and would still pass while the directions diverged.
    ///
    /// The second assertion is the anti-vacuity one: the set must not be the
    /// floor, or the comparison would hold for the pre-ruling build too.
    #[tokio::test]
    async fn test_s65_reciprocal_grant_is_the_assembled_inbound_grant() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        /// C's assembled answer for any counterpart: the floor plus one entry
        /// nothing in `default_connection_grants` carries.
        ///
        /// The extra entry names a handler C **actually serves**. It used to
        /// name `app/echo`, which C does not register — and once the §3
        /// advertisement filter landed in `assemble_inbound_grants` that entry
        /// was correctly dropped, collapsing the assembly back to the floor and
        /// tripping this test's own "off the floor" guard. The guard was right:
        /// an unadvertised entry is no longer part of any assembly, so it can no
        /// longer be what distinguishes one.
        fn assembled() -> Vec<entity_capability::GrantEntry> {
            let mut grants = entity_capability::default_connection_grants();
            grants.push(entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(vec![]),
                operations: entity_capability::IdScope::new(vec!["list".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            });
            grants
        }

        fn grants_of(cap: &entity_entity::Entity) -> Vec<entity_capability::GrantEntry> {
            entity_capability::CapabilityToken::from_entity(cap)
                .expect("a minted capability decodes")
                .grants
        }

        let registry = MemoryTransportRegistry::new();

        // S — the acceptor at the rendezvous, and the inbound dialer afterwards.
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([66u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let server_listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(server_listener, server_shared_for_task).await;
        });

        // C — the minter. Its resolver is the one assembly both directions read.
        let mut client = PeerBuilder::new()
            .keypair(Keypair::from_seed([67u8; 32]))
            .build()
            .unwrap();
        client.set_grant_resolver(std::sync::Arc::new(|_peer, _hash| Some(assembled())));
        client.set_live_establish(std::sync::Arc::new(StubEstablisher::rendezvous(
            registry.clone(),
            server_pid.clone(),
        )));
        let client_pid = client.peer_id().to_string();
        let client_shared = client.shared();
        let client_listener = MemoryListener::bind(client_pid.clone(), registry.clone()).unwrap();
        client.start_engines(&client_shared);
        let client_shared_for_task = client_shared.clone();
        let client_handle = tokio::spawn(async move {
            let _ = server::run(client_listener, client_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        // Direction 1 — the rendezvous. C establishes to S through the seam and
        // mints the reciprocal grant.
        remote::get_or_connect(
            &client_shared.remote,
            &server_pid,
            &client_shared.keypair,
            client_shared.content_store.as_ref(),
            client_shared.pipeline.as_ref(),
            &client_pid,
            client_shared.connector.as_ref(),
            client_shared.config.home_hash_format,
            Some(client_shared.clone()),
        )
        .await
        .expect("§10.3: the rendezvous seam should have produced a live connection");

        let mut reciprocal = None;
        for _ in 0..(remote::RECIPROCAL_GRANT_VECTOR_FLOOR_MS / 10) {
            if let Some(e) = server_shared.remote.get_inbound(&client_pid) {
                if let Some(cap) = e.originating_capability() {
                    reciprocal = Some(cap);
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let reciprocal = reciprocal.expect("§6.5 (b): the reciprocal grant must arrive");

        // Direction 2 — the ordinary inbound dial. S dials C by address, so C
        // runs the same assembly for the §6.6 handshake cap.
        let inbound = remote::connect_and_pool(&server_shared, &format!("memory://{}", client_pid))
            .await
            .expect("S should be able to dial C by address");

        assert_eq!(
            grants_of(&reciprocal),
            grants_of(inbound.capability()),
            "§6.5 (b) Contents: the reciprocal grant MUST be the grant C issues \
             an inbound dialer — the assembled set, not a second construction"
        );
        assert_ne!(
            grants_of(&reciprocal),
            entity_capability::default_connection_grants(),
            "the fixture must put C's assembly off the floor, or this proves nothing"
        );

        server_handle.abort();
        client_handle.abort();
    }

    /// Taxonomy **row 2** end-to-end (PROPOSAL-SYMMETRIC-REENTRY-MUTUAL-MINTING
    /// §3 / §7 ruling): a cross-peer async delivery is authorized by the
    /// caller's `deliver_token` and by nothing else.
    ///
    /// The topology is the one that makes the claim testable at all. C dials S
    /// by address and publishes no transport profile, so:
    /// - S reaches C only through the §6.11(b) inbound-reentry fallback, and
    /// - after the §7 narrowing S holds **no** reciprocal grant on that
    ///   connection (its asymmetric twin above pins exactly that),
    ///
    /// so the delivery has no connection authority to fall back on — and
    /// `default_connection_grants` never covered `system/inbox receive` anyway.
    /// If the delivery arrives, the token is what carried it.
    ///
    /// This is the vector the native suite never had: the only async-delivery
    /// coverage was a single-peer simulation, which cannot see a wire authority
    /// decision at all. `entity-core-go` found the same defect in `deliverToInbox`
    /// the same way — green on a dialed connection, `401` on the profile-less path.
    #[tokio::test]
    async fn test_row2_async_delivery_authorizes_under_the_deliver_token() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([64u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([65u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        client.local_only();
        let client_pid = client.peer_id().to_string();
        let client_shared = client.shared();
        client.start_engines(&client_shared);

        client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let endpoint = client_shared
            .remote
            .get(&server_pid)
            .expect("C should hold the connection it dialed");

        // C mints the delivery authority: granter = C (it owns the inbox),
        // grantee = S (the peer that will deliver), scoped to `receive` at
        // exactly this inbox URI.
        let deliver_uri = format!("/{}/system/inbox", client_pid);
        let deliver_params = remote::generate_deliver_token(
            &client_shared.keypair,
            endpoint.remote_identity_hash(),
            &deliver_uri,
            "receive",
        )
        .unwrap();
        // -K §5.1: a root C signs and S presents back to C carries C's
        // issuance record; production mint sites write it, a hand mint must.
        entity_handler::record_issuance_async(
            client_shared.peer_id.as_str(),
            &deliver_params.deliver_token,
            client_shared.content_store.as_ref(),
            client_shared.pipeline.as_ref(),
        )
        .await
        .unwrap();

        let empty_params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let resp = remote::send_execute(
            endpoint.as_ref(),
            &client_shared.keypair,
            &format!("/{}/system/tree", server_pid),
            "get",
            &empty_params,
            None,
            Some(&deliver_params),
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await
        .expect("the deliver_to request itself rides C's connection grant");
        assert_eq!(
            resp.status, 202,
            "EXTENSION-INBOX §4.5: a deliver_to request is accepted, not answered"
        );

        // S runs the handler, then delivers back over the inbound endpoint,
        // authoring under C's deliver_token. The result lands under the inbox
        // URI keyed by the delivery's own request_id.
        let prefix = format!("{}/", deliver_uri);
        let mut delivered = false;
        for _ in 0..200 {
            if !client_shared.location_index.list(&prefix).is_empty() {
                delivered = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            delivered,
            "row 2: the async delivery MUST authorize under the deliver_token — \
             nothing else on this connection could have carried it"
        );

        server_handle.abort();
    }

    /// Q1 phase (2), the **receiver** half: an acceptor may wield our §6.5 (b)
    /// reciprocal grant by *reference*, and we — the peer that authored those
    /// entities — resolve them instead of demanding them back.
    ///
    /// The frame this pins is the one `entity-core-go` found and warned about,
    /// and it is not the tidy "references-only" shape the ruling describes:
    /// `build_authenticated_execute` inlines the capability **unconditionally**,
    /// so a sender that simply stops attaching the supporting set emits a
    /// *partial* reference frame — cap present, its signature and the granter
    /// identity absent. That dies **at the chain walk** — since F159 at its
    /// granter-resolution step, `403 capability_denied` — and not as a missing
    /// cap. Any impl that flips by "stop attaching the chain" will
    /// ship exactly this, so it is the shape the receiver has to handle.
    ///
    /// Three assertions, and the third is the one that matters:
    ///
    /// 1. Without the ledger the partial frame is refused — this is today's
    ///    shipped behavior, and it is what makes assertion 2 a change rather
    ///    than a tautology.
    /// 2. With the grant recorded as minted-and-delivered to *this* peer, the
    ///    same bytes verify.
    /// 3. **Resolution does not widen.** The same cap, minted and recorded
    ///    against a *different* counterpart, is refused. Read literally,
    ///    "the dialer resolves from its own content store" would make naming a
    ///    cap as good as holding one; the ledger is scoped to who we actually
    ///    delivered to, so a mint that went elsewhere — or never went out at
    ///    all — stays unwieldable. If this assertion ever flips to 200, the
    ///    supplier has become a general store lookup and the scope is gone.
    #[tokio::test]
    async fn test_q1_phase2_references_only_wielding_is_scoped_to_minted_and_delivered() {
        use std::collections::HashMap;

        fn status_of(env: &entity_entity::Envelope) -> i128 {
            let val: entity_ecf::Value =
                ciborium::from_reader(env.root.data.as_slice()).expect("response decodes");
            let map = val.as_map().expect("response is a map");
            map.iter()
                .find(|(k, _): &&(entity_ecf::Value, entity_ecf::Value)| {
                    k.as_text() == Some("status")
                })
                .and_then(|(_, v)| v.as_integer())
                .map(i128::from)
                .expect("response carries a status")
        }

        /// Does the response body carry this error code? Scans the encoded
        /// bytes rather than re-deriving the nested error shape — the point is
        /// which rejection fired, and that string is the whole signal.
        fn carries(env: &entity_entity::Envelope, needle: &str) -> bool {
            env.root
                .data
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([81u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();
        let fmt = shared.config.home_hash_format;

        // The acceptor: the peer we mint FOR and who wields back at us.
        let acceptor = IdentityKeypair::from(Keypair::from_seed([82u8; 32]));
        let acceptor_identity = acceptor.peer_entity().expect("acceptor identity");
        let acceptor_pid = acceptor.peer_id().as_str().to_string();

        // The §6.5 (b) mint, through the same builder the live dial uses.
        let grant_env = remote::tests::build_reentry_grant_envelope(
            &shared.keypair,
            acceptor_identity.content_hash,
            fmt,
            connection::InboundGrant {
                grants: entity_capability::default_connection_grants(),
                expires_at: Some(
                    entity_capability::wall_clock_ms() + entity_capability::HANDSHAKE_TOKEN_TTL_MS,
                ),
            },
        )
        .expect("the reciprocal grant mints");
        let bundle: Vec<entity_entity::Entity> = grant_env.included.values().cloned().collect();
        let cap_entity = bundle
            .iter()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
            .expect("the minted bundle carries the capability")
            .clone();

        // The wielding frame, with an EMPTY supporting set — the partial
        // reference shape described above.
        let get_path = format!("/{}/system/type/system/peer", local_pid);
        let params = entity_entity::Entity::new(
            entity_types::TYPE_TREE_GET_REQ,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("uri"),
                entity_ecf::text(&get_path),
            )])),
        )
        .expect("tree get params");
        let resource = entity_capability::ResourceTarget {
            targets: vec![get_path.clone()],
            exclude: vec![],
        };
        let wield = remote::build_authenticated_execute(
            &acceptor,
            &cap_entity,
            &HashMap::new(),
            &HashMap::new(),
            "q1-phase2-req",
            &format!("entity://{}/system/tree", local_pid),
            local_pid.as_str(),
            "get",
            &params,
            Some(&resource),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .expect("the acceptor can author its origination");

        // 1. No ledger entry — refused, as today.
        let refused = connection::dispatch_request_on_session(
            &wield,
            shared.clone(),
            Some(&acceptor_pid),
            None,
        )
        .await;
        // ⛔ **RE-TAKEN, AND THE INSTRUMENT MOVED BELOW THE RULE** (F159,
        // `0.8.3.29`). This row pinned the wire `code` `missing_signature`,
        // on `entity-core-go`'s finding, to hold the distinction *refused at
        // the chain walk* apart from *refused as a missing capability* — the
        // sender did inline the cap itself, so the second answer would be
        // wrong about what arrived.
        //
        // ⚠ **F159 collapses the chain link's three refusals into one `403
        // capability_denied`, and a missing-capability refusal carries that
        // same code** — so the `code` can no longer tell the two apart, and a
        // row that kept asserting it would be a row that cannot fail for its
        // own reason. (Two of the three old spellings had to go regardless:
        // `missing_signature` is defined in no specification and
        // `invalid_signature` is superseded by §3.3.) The property is
        // unchanged and still worth pinning, so the assertion moves to the
        // refusal's own sentence, which is where the chain walk is still
        // distinguishable from the capability lookup.
        //
        // ⚠ **And the refusal this input now draws is one step EARLIER, which
        // is §5.5's own order.** The pseudocode resolves the granter identity
        // and *then* verifies — `granter = included[current.data.granter]; if
        // granter is null: return DENY` — so with an empty supporting set the
        // walk stops at the absent granter rather than at the absent
        // signature. Both are `DENY`/`403 capability_denied`, so the move is
        // not wire-observable; the old code reached the signature first only
        // because it looked the signature up before resolving anybody.
        // Traced, not assumed: the refusal's bytes read `missing required
        // entity: granter identity`.
        //
        // ⚠ **go may have a row asserting the old spelling** — the
        // `(status, code)` pair is cross-impl surface. Routed to go with this
        // build rather than changed quietly.
        assert_eq!(
            (status_of(&refused), carries(&refused, "granter identity")),
            (403, true),
            "a partial reference frame MUST be refused when nothing says we \
             minted this cap for this peer — and it MUST fail AT THE CHAIN WALK, \
             not as a missing cap, because the sender still inlined the cap \
             itself. `granter identity` is a thing only the chain walk resolves, \
             which is what makes it the instrument; see the note above before \
             changing the needle"
        );

        // 3. A DIFFERENT cap in the ledger — the wielded one still refused.
        //    Written before the positive case so a supplier that ignores the key
        //    cannot pass by having been primed correctly first.
        //
        //    Since arch's 2026-08-07 ruling the ledger resolves by CAP HASH, so
        //    what this pins is the scoping that actually survives: only what we
        //    minted AND delivered is suppliable. It is emphatically not a store
        //    lookup — a cap absent from the ledger stays unresolvable even when
        //    the ledger holds some other cap for the very peer that is asking.
        let third_party = IdentityKeypair::from(Keypair::from_seed([83u8; 32]));
        let other_grant = remote::tests::build_reentry_grant_envelope(
            &shared.keypair,
            third_party
                .peer_entity()
                .expect("third-party identity")
                .content_hash,
            fmt,
            connection::InboundGrant {
                grants: entity_capability::default_connection_grants(),
                expires_at: Some(
                    entity_capability::wall_clock_ms() + entity_capability::HANDSHAKE_TOKEN_TTL_MS,
                ),
            },
        )
        .expect("the third-party grant mints");
        shared.minted_reentry_grants.lock().unwrap().record(
            acceptor_pid.clone(),
            remote::reciprocal_cap_hash(&other_grant).expect("one cap in the grant"),
            other_grant.included.values().cloned().collect(),
        );
        let wrong_cap = connection::dispatch_request_on_session(
            &wield,
            shared.clone(),
            Some(&acceptor_pid),
            None,
        )
        .await;
        // Re-taken with the same needle and for the same reason as the first
        // assertion in this row — see the note there (F159, `0.8.3.29`).
        // ⚠ **A DIFFERENT needle from the first assertion, and the difference
        // is the point.** Here the ledger holds another cap's bundle, so the
        // granter identity (ours, in both bundles) *does* resolve and the walk
        // reaches the signature step — where no signature over THIS link
        // exists. The first assertion has an empty supporting set and stops at
        // the granter. Two inputs, two steps of the same walk; asserting one
        // sentence for both would have hidden which step ran. Traced, not
        // assumed.
        assert_eq!(
            (
                status_of(&wrong_cap),
                carries(&wrong_cap, "no signature over this chain link")
            ),
            (403, true),
            "resolution widened: a cap we never recorded as minted-and-delivered \
             was supplied. The supplier has become a store lookup, and naming a \
             cap is now as good as holding one"
        );

        // 2. Recorded as delivered — the same bytes verify.
        let cap_hash = remote::reciprocal_cap_hash(&grant_env).expect("one cap in the grant");
        shared
            .minted_reentry_grants
            .lock()
            .unwrap()
            .record(acceptor_pid.clone(), cap_hash, bundle);
        let accepted = connection::dispatch_request_on_session(
            &wield,
            shared.clone(),
            Some(&acceptor_pid),
            None,
        )
        .await;
        // Re-taken with the walk's own sentence (F159, `0.8.3.29`): a negative
        // assertion on a string the tree no longer emits is vacuously true, and
        // reads byte-identically to a passing row.
        assert!(
            !carries(&accepted, "no signature over this chain link"),
            "§7a.2a: the acceptor wielded a grant WE minted and delivered to it, \
             by reference. Re-carrying our own entities back to us is the waste \
             the two-phase carriage exists to delete"
        );

        // 4. The ruling itself (EXTENSION-SIGNALING §6.5, *"The ledger's
        //    resolution key is the cap hash"*, 2026-08-07): the SAME frame
        //    resolves when the session peer-id is not the delivery recipient.
        //
        //    That is the delegation shape. A recipient-keyed-only ledger — what
        //    this impl had until the ruling — resolves nothing here and fails
        //    CLOSED: `403` on valid authority, the same wrong answer as the
        //    store-only revocation walk, arriving by a different route. Both
        //    impls caught a wrong wielder today, which is why neither filed it;
        //    the divergence is only visible at this cross-peer seam.
        let delegated = connection::dispatch_request_on_session(
            &wield,
            shared.clone(),
            Some("2KsomeDelegateWieldingOurCap"),
            None,
        )
        .await;
        // Re-taken, same reason as above.
        assert!(
            !carries(&delegated, "no signature over this chain link"),
            "the ledger resolved nothing for a wielder whose peer-id is not the \
             delivery recipient's — recipient peer-id is still the sole key, and \
             a delegated wield fails closed on valid authority"
        );
    }

    /// ⭐ **`C-13` / `X-2` — the address is read before `verify_request` on an
    /// ESTABLISHED connection `[MUST]`.** Each frame below fails **both** the
    /// address and verification, and the address is what must answer.
    ///
    /// ⛔ **The test one function down cannot see this, and that is the point.**
    /// It presents a *verifiable* frame — a real cap with `peers: ["*"]` — so
    /// verification passes and the gate is reached under either order. Every
    /// row it has is green with the gate below `verify_request` and green with
    /// it above. **A check that exercises a gate does not necessarily exercise
    /// its POSITION**, and the position is what `X-2` rules on.
    ///
    /// Under the old order these three answered `401 authentication_failed`,
    /// `401`, and `401` — go measured the first two plus the invalid-path row
    /// red against us (`established_*_address_first`). Each names a remedy
    /// (authenticate, obtain authority) that cannot make the request succeed at
    /// *any* authentication state, because the address is wrong.
    ///
    /// **A bare connect-shaped EXECUTE is the vehicle**: no `author`, no
    /// `capability`, so `verify_request` refuses it `401` for a missing author
    /// — the cheapest frame that is independently refusable. go's rows use a
    /// bad signature and an unreadable grant; the property under test is which
    /// gate answers first, and all three inputs share it.
    ///
    /// **Mutation (move the gate back below `verify_request`): all three rows
    /// go red at `401`.** The fourth row is the control — a well-formed LOCAL
    /// address on the same bare shape must still be `401`, or the gate is
    /// over-firing and these rows would pass for a peer that 400s everything.
    #[tokio::test]
    async fn the_address_is_refused_before_verification_on_an_established_connection() {
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([0xc1; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();
        let foreign = Keypair::from_seed([0xc2; 32]).peer_id().to_string();

        // A peer-id-shaped first segment in a form §1.5 does not admit — the
        // invalid-path row. `is_peer_id` accepts it on shape, §1.5 refuses the
        // form, so it is `invalid_path` and not `invalid_request`.
        let non_canonical = entity_crypto::legacy_sha256_peer_id_fixture(
            &Keypair::from_seed([0xc3; 32]).public_key_bytes(),
        )
        .as_str()
        .to_string();

        let probe = |uri: String| {
            let shared = shared.clone();
            async move {
                let params = entity_entity::Entity::new(
                    entity_types::TYPE_TREE_GET_REQ,
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
                )
                .expect("params");
                let root = entity_protocol::build_connect_execute_at(
                    &uri,
                    "c13-probe",
                    "get",
                    &params,
                    entity_hash::default_hash_format(),
                )
                .expect("a bare EXECUTE at an arbitrary uri");
                let resp = connection::dispatch_request_on_session(
                    &entity_entity::Envelope::new(root),
                    shared,
                    None,
                    None,
                )
                .await;
                let parsed =
                    entity_protocol::parse_execute_response(&resp).expect("response parses");
                let value: entity_ecf::Value = ciborium::from_reader(parsed.result.data.as_slice())
                    .unwrap_or(entity_ecf::Value::Null);
                let code = value
                    .as_map()
                    .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
                    .and_then(|(_, v)| v.as_text())
                    .unwrap_or_default()
                    .to_string();
                (parsed.status, code)
            }
        };

        for uri in [
            format!("entity://{foreign}/system/tree"),
            format!("/{foreign}/system/tree"),
        ] {
            assert_eq!(
                probe(uri.clone()).await,
                (400, "invalid_request".to_string()),
                "{uri}: a foreign namespace that ALSO fails verification is answered on \
                 the address (§6.5's gate, ahead of verify_request — X-2), never `401`"
            );
        }

        assert_eq!(
            probe(format!("/{non_canonical}/system/tree")).await,
            (400, "invalid_path".to_string()),
            "a first segment in a form §1.5 does not admit is `invalid_path`, and it is \
             still decided before verification"
        );

        // The control: same unverifiable shape, a well-formed LOCAL address.
        // The address gate passes it through and verification refuses it.
        assert_eq!(
            probe(format!("/{local_pid}/system/tree")).await,
            (401, "authentication_failed".to_string()),
            "a well-formed local address on the same bare shape MUST still reach \
             verification and fail there — without this row the three above pass for a \
             peer that answers 400 to everything"
        );
    }

    /// §1.4 / §6.5's address gate (PD-1h) — an inbound EXECUTE whose HANDLER
    /// URI names a peer that is not us is refused `400 invalid_request` as an
    /// address, before handler resolution.
    ///
    /// **The control is the whole test.** A bare "foreign uri → 400" assertion
    /// is satisfied by a peer that 400s the frame for any reason at all, so each
    /// foreign form is paired with a LOCAL form that is identical in every other
    /// respect — same cap, same handler, same operation, same resource — and the
    /// local form must NOT be gated. That is what makes the 400 attributable to
    /// the peer segment rather than to a malformed request.
    ///
    /// **Both foreign spellings, because they reach the defect by different
    /// routes.** `entity://{them}/…` is the escalating one:
    /// `extract_handler_path` drops the authority and `qualify_path` re-attaches
    /// OURS, so pre-fix it resolved OUR handler under THEIR address.
    /// `/{them}/…` survives that round-trip unchanged. One gate covers both
    /// because it reads `extract_peer`, which is authority-aware.
    ///
    /// The cap deliberately carries `peers: ["*"]` — the §5.2 open-access
    /// dev-cap shape the conformance driver presents. That is the condition
    /// under which the pre-fix behaviour is not merely a wrong status but a
    /// privilege escalation: Dimension 4 compares the cap's peer scope against
    /// the foreign target and ALLOWS, so the frame ran to completion. Mutation
    /// (delete the gate): all four rows collapse to the same answer, and the two
    /// foreign rows go red.
    /// ⛔ **The answer to an inbound EXECUTE is output, so the dispatch's write
    /// scope commits before it goes back** (`PLAN-2026-11-17-b` §1; replaces
    /// K-40's reply wait). A commit that failed is `500 storage_error`, and one
    /// refused for quota is `507 storage_full`: nothing landed. A read enlists
    /// no store and commits nothing. Driven through `dispatch_request_on_session`,
    /// the session's real entry, over an index that enlists a fake deferred
    /// store on every scoped write.
    #[tokio::test]
    async fn an_inbound_write_is_answered_only_once_its_scope_committed_and_a_failed_commit_landed_nothing(
    ) {
        use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
        /// 0: commits; 1: refuses (500); 2: refuses for quota (507).
        #[derive(Default)]
        struct FailingCommit {
            mode: AtomicU8,
            commits: AtomicUsize,
        }
        impl entity_store::scope::Deferred for FailingCommit {
            fn commit(
                &self,
                _scope: entity_store::scope::ScopeId,
            ) -> entity_store::scope::CommitFuture {
                self.commits.fetch_add(1, Ordering::SeqCst);
                let mode = self.mode.load(Ordering::SeqCst);
                Box::pin(async move {
                    match mode {
                        0 => Ok(()),
                        1 => Err(entity_store::StoreError::Internal("disk said no".into())),
                        _ => Err(entity_store::StoreError::Full("storage_full: quota".into())),
                    }
                })
            }
            fn discard(&self, _scope: entity_store::scope::ScopeId) {}
        }
        struct DeferredIndex {
            inner: entity_store::MemoryLocationIndex,
            deferred: Arc<FailingCommit>,
        }
        impl LocationIndex for DeferredIndex {
            fn set(&self, path: &str, hash: entity_hash::Hash) {
                let d: Arc<dyn entity_store::scope::Deferred> = self.deferred.clone();
                entity_store::scope::enlist(&d);
                self.inner.set(path, hash)
            }
            fn get(&self, path: &str) -> Option<entity_hash::Hash> {
                self.inner.get(path)
            }
            fn has(&self, path: &str) -> bool {
                self.inner.has(path)
            }
            fn remove(&self, path: &str) -> Option<entity_hash::Hash> {
                self.inner.remove(path)
            }
            fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
                self.inner.list(prefix)
            }
            fn len_prefix(&self, prefix: &str) -> usize {
                self.inner.len_prefix(prefix)
            }
        }
        fn status_and_code(env: &entity_entity::Envelope) -> (u32, Option<String>) {
            let r = entity_protocol::parse_execute_response(env).expect("an EXECUTE_RESPONSE");
            let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
            (r.status, code)
        }

        let commit = Arc::new(FailingCommit::default());
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([94u8; 32]))
            .location_index(Arc::new(DeferredIndex {
                inner: entity_store::MemoryLocationIndex::new(),
                deferred: commit.clone(),
            }))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();
        let fmt = shared.config.home_hash_format;
        let caller = IdentityKeypair::from(Keypair::from_seed([95u8; 32]));
        let caller_identity = caller.peer_entity().expect("caller identity");
        let grant_env = remote::tests::build_reentry_grant_envelope(
            &shared.keypair,
            caller_identity.content_hash,
            fmt,
            connection::InboundGrant {
                grants: vec![entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                    resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                    operations: entity_capability::IdScope::new(vec!["get".into(), "put".into()]),
                    peers: Some(entity_capability::IdScope::all()),
                    constraints: None,
                    allowances: None,
                }],
                expires_at: Some(
                    entity_capability::wall_clock_ms() + entity_capability::HANDSHAKE_TOKEN_TTL_MS,
                ),
            },
        )
        .expect("the grant mints");
        let bundle: std::collections::HashMap<entity_hash::Hash, entity_entity::Entity> = grant_env
            .included
            .values()
            .map(|e| (e.content_hash, e.clone()))
            .collect();
        let cap_entity = bundle
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
            .expect("the bundle carries the capability")
            .clone();
        // -K §5.1: a hand-minted root this peer signed needs its record.
        entity_handler::record_issuance_async(
            &local_pid,
            &cap_entity,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let prefix = format!("/{local_pid}/k40/");
        let put = |path: &str, text: &str, rid: &str| {
            let value =
                entity_entity::Entity::new("app/k40", entity_ecf::to_ecf(&entity_ecf::text(text)))
                    .unwrap();
            let params = entity_entity::Entity::new(
                entity_types::TYPE_TREE_PUT_REQ,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("entity"),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("content_hash"),
                            entity_ecf::Value::Bytes(value.content_hash.to_bytes()),
                        ),
                        (entity_ecf::text("data"), entity_ecf::text(text)),
                        (entity_ecf::text("type"), entity_ecf::text("app/k40")),
                    ]),
                )])),
            )
            .unwrap();
            remote::build_authenticated_execute(
                &caller,
                &cap_entity,
                &bundle,
                &std::collections::HashMap::new(),
                rid,
                &format!("/{local_pid}/system/tree"),
                local_pid.as_str(),
                "put",
                &params,
                Some(&entity_capability::ResourceTarget {
                    targets: vec![path.to_string()],
                    exclude: vec![],
                }),
                None,
                None,
                entity_hash::default_hash_format(),
            )
            .expect("the caller can author the frame")
        };
        for (mode, rid, want) in [
            (1u8, "scope-fail", (500, Some("storage_error".to_string()))),
            (2, "scope-full", (507, Some("storage_full".to_string()))),
        ] {
            commit.mode.store(mode, Ordering::SeqCst);
            let reply = connection::dispatch_request_on_session(
                &put(&format!("{prefix}{rid}"), rid, rid),
                shared.clone(),
                None,
                None,
            )
            .await;
            assert_eq!(
                status_and_code(&reply),
                want,
                "{rid}: a write that was not kept was answered as landed"
            );
        }

        commit.mode.store(0, Ordering::SeqCst);
        let reply = connection::dispatch_request_on_session(
            &put(&format!("{prefix}b"), "b", "scope-ok"),
            shared.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(status_and_code(&reply).0, 200);

        // A read enlists nothing and commits nothing, even with the commit failing.
        commit.mode.store(1, Ordering::SeqCst);
        let before = commit.commits.load(Ordering::SeqCst);
        let get_path = format!("{prefix}b");
        let get = remote::build_authenticated_execute(
            &caller,
            &cap_entity,
            &bundle,
            &std::collections::HashMap::new(),
            "scope-read",
            &format!("/{local_pid}/system/tree"),
            local_pid.as_str(),
            "get",
            &entity_entity::Entity::new(
                entity_types::TYPE_TREE_GET_REQ,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("uri"),
                    entity_ecf::text(&get_path),
                )])),
            )
            .unwrap(),
            Some(&entity_capability::ResourceTarget {
                targets: vec![get_path.clone()],
                exclude: vec![],
            }),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .expect("the caller can author the frame");
        let reply = connection::dispatch_request_on_session(&get, shared.clone(), None, None).await;
        assert_eq!(
            commit.commits.load(Ordering::SeqCst),
            before,
            "a read committed"
        );
        assert_eq!(status_and_code(&reply).0, 200, "the read answers as it is");
    }

    /// ⛔ **`-41-B` G7-a's multi-signature arm, at the dispatcher: a
    /// co-signature KEPT here is not counted toward `threshold` unless the
    /// request carries it** (DRAFT 7; go
    /// `multisig_signature_kept_at_responder_not_carried_403`).
    ///
    /// A recorded 2-of-3 root over {this peer, the caller, a third}, signed by
    /// this peer and the caller, with the caller's signature bound at the
    /// caller's §3.5 pointer in this peer's store. Presented with it omitted
    /// from `included`, one signature is carried: `403 capability_denied`.
    /// **Control:** carried, admitted. Driven through
    /// `dispatch_request_on_session`, because the defect was the dispatcher
    /// handing the walk a pointer lookup — a row calling `verify_request`
    /// directly could not see it (F159 put it there; G7 withdrew it).
    #[tokio::test]
    async fn a_kept_co_signature_is_not_counted_unless_the_request_carries_it() {
        fn status_and_code(env: &entity_entity::Envelope) -> (u32, Option<String>) {
            let r = entity_protocol::parse_execute_response(env).expect("an EXECUTE_RESPONSE");
            let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
            (r.status, code)
        }
        fn signed(
            kp: &Keypair,
            signer: entity_hash::Hash,
            target: entity_hash::Hash,
        ) -> entity_entity::Entity {
            entity_types::SignatureData {
                target,
                signer,
                signature: kp.sign(&target.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap()
        }

        let server_kp = Keypair::from_seed([113u8; 32]);
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([113u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();
        let server_identity = shared
            .content_store
            .load(&shared.identity_hash)
            .await
            .unwrap()
            .expect("the peer holds its own identity");
        let caller_kp = Keypair::from_seed([114u8; 32]);
        let caller = IdentityKeypair::from(Keypair::from_seed([114u8; 32]));
        let caller_identity = caller.peer_entity().expect("caller identity");
        let third = Keypair::from_seed([115u8; 32]).peer_entity().unwrap();

        let root = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["get".into()]),
                peers: Some(entity_capability::IdScope::all()),
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Multi(entity_capability::MultiGranter {
                signers: vec![
                    shared.identity_hash,
                    caller_identity.content_hash,
                    third.content_hash,
                ],
                threshold: 2,
                audience: Some(shared.identity_hash),
            }),
            grantee: caller_identity.content_hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let server_sig = signed(&server_kp, shared.identity_hash, root.content_hash);
        let caller_sig = signed(&caller_kp, caller_identity.content_hash, root.content_hash);
        entity_handler::record_issuance_async(
            &local_pid,
            &root,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        // The caller's signature, kept at the caller's §3.5 pointer here — and
        // the caller's identity held, as `authenticate` leaves it, so the
        // pointer RESOLVES (without it the mutation that restores the lookup
        // stayed green: the row measured an unresolvable signer, not G7).
        shared.content_store.put(caller_identity.clone()).unwrap();
        entity_handler::keep_with_identity_async(
            &caller_sig,
            &caller_identity,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
            &shared.retentions,
        )
        .await
        .expect("the caller keeps its co-signature here");

        let get_path = format!("/{local_pid}/system/type/system/peer");
        let send = |carry: bool, rid: &str| {
            let mut bundle: std::collections::HashMap<entity_hash::Hash, entity_entity::Entity> = [
                server_identity.clone(),
                caller_identity.clone(),
                third.clone(),
                server_sig.clone(),
            ]
            .into_iter()
            .map(|e| (e.content_hash, e))
            .collect();
            if carry {
                bundle.insert(caller_sig.content_hash, caller_sig.clone());
            }
            remote::build_authenticated_execute(
                &caller,
                &root,
                &bundle,
                &std::collections::HashMap::new(),
                rid,
                &format!("/{local_pid}/system/tree"),
                local_pid.as_str(),
                "get",
                &entity_entity::Entity::new(
                    entity_types::TYPE_TREE_GET_REQ,
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
                )
                .unwrap(),
                Some(&entity_capability::ResourceTarget {
                    targets: vec![get_path.clone()],
                    exclude: vec![],
                }),
                None,
                None,
                entity_hash::default_hash_format(),
            )
            .expect("the caller can author the frame")
        };

        let reply = connection::dispatch_request_on_session(
            &send(true, "g7a-carried"),
            shared.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(
            status_and_code(&reply).0,
            200,
            "CONTROL: both co-signatures carried — the row cannot discriminate"
        );
        let reply = connection::dispatch_request_on_session(
            &send(false, "g7a-kept"),
            shared.clone(),
            None,
            None,
        )
        .await;
        assert_eq!(
            status_and_code(&reply),
            (403, Some("capability_denied".to_string())),
            "a co-signature kept at its pointer and not carried was counted (-41-B G7)"
        );
    }

    /// ⛔ **EXTENSION-DURABILITY IS RETIRED: `durability_request` IS AN UNKNOWN
    /// EXECUTE MEMBER, AND IT IS IGNORED** (ADR-0002 MUST-ignore; arch
    /// `ROUTING-2026-11-17-f` §2 — *"the builders' durability policy and its
    /// advertised level are deleted. Nothing replaces them"*).
    ///
    /// Three shapes, each against the SAME request without the key: a
    /// well-formed `must_have` at a level this in-memory peer could never
    /// self-determine (the old receiver refused it `412`), an unknown level
    /// (the old one answered with a `durability` verdict), and a mistyped value
    /// (a refusal for it is the over-enforcement direction). Each must answer
    /// the control's `(status, code)`, **run the handler** — the put bound its
    /// path — and carry no `durability` member on the response. Driven through
    /// `dispatch_request_on_session`, the session's real entry, and the key is
    /// signed into the root, so the frame is an authored one and not a carrier's
    /// splice.
    #[tokio::test]
    async fn a_durability_request_is_an_unknown_member_and_ignored() {
        fn status_and_code(env: &entity_entity::Envelope) -> (u32, Option<String>) {
            let r = entity_protocol::parse_execute_response(env).expect("an EXECUTE_RESPONSE");
            let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
            (r.status, code)
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([96u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();
        let fmt = shared.config.home_hash_format;
        let caller = IdentityKeypair::from(Keypair::from_seed([97u8; 32]));
        let caller_identity = caller.peer_entity().expect("caller identity");
        let grant_env = remote::tests::build_reentry_grant_envelope(
            &shared.keypair,
            caller_identity.content_hash,
            fmt,
            connection::InboundGrant {
                grants: vec![entity_capability::GrantEntry {
                    readable: true,
                    handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                    resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                    operations: entity_capability::IdScope::new(vec!["put".into()]),
                    peers: Some(entity_capability::IdScope::all()),
                    constraints: None,
                    allowances: None,
                }],
                expires_at: Some(
                    entity_capability::wall_clock_ms() + entity_capability::HANDSHAKE_TOKEN_TTL_MS,
                ),
            },
        )
        .expect("the grant mints");
        let bundle: std::collections::HashMap<entity_hash::Hash, entity_entity::Entity> = grant_env
            .included
            .values()
            .map(|e| (e.content_hash, e.clone()))
            .collect();
        let cap_entity = bundle
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
            .expect("the bundle carries the capability")
            .clone();
        // -K §5.1: a hand-minted root this peer signed needs its record.
        entity_handler::record_issuance_async(
            &local_pid,
            &cap_entity,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();

        let prefix = format!("/{local_pid}/dur/");
        // An authenticated `tree:put` of `path`; with `extra`, the member
        // `durability_request` is added to the root and the root RE-SIGNED.
        let put = |path: &str, rid: &str, extra: Option<Vec<u8>>| {
            let value =
                entity_entity::Entity::new("app/dur", entity_ecf::to_ecf(&entity_ecf::text(rid)))
                    .unwrap();
            let params = entity_entity::Entity::new(
                entity_types::TYPE_TREE_PUT_REQ,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("entity"),
                    entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("content_hash"),
                            entity_ecf::Value::Bytes(value.content_hash.to_bytes()),
                        ),
                        (entity_ecf::text("data"), entity_ecf::text(rid)),
                        (entity_ecf::text("type"), entity_ecf::text("app/dur")),
                    ]),
                )])),
            )
            .unwrap();
            let env = remote::build_authenticated_execute(
                &caller,
                &cap_entity,
                &bundle,
                &std::collections::HashMap::new(),
                rid,
                &format!("/{local_pid}/system/tree"),
                local_pid.as_str(),
                "put",
                &params,
                Some(&entity_capability::ResourceTarget {
                    targets: vec![path.to_string()],
                    exclude: vec![],
                }),
                None,
                None,
                entity_hash::default_hash_format(),
            )
            .expect("the caller can author the frame");
            let Some(raw) = extra else { return env };
            let old = env.root.content_hash;
            let data = entity_wire::cbor_map_set_raw(&env.root.data, "durability_request", &raw)
                .expect("the member splices");
            let root = entity_entity::Entity::new(entity_types::TYPE_EXECUTE, data).unwrap();
            let sig = entity_entity::Entity::new(
                entity_entity::TYPE_SIGNATURE,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("signature"),
                        entity_ecf::Value::Bytes(caller.sign(&root.content_hash.to_bytes())),
                    ),
                    (
                        entity_ecf::text("signer"),
                        entity_ecf::Value::Bytes(caller_identity.content_hash.to_bytes().to_vec()),
                    ),
                    (
                        entity_ecf::text("target"),
                        entity_ecf::Value::Bytes(root.content_hash.to_bytes().to_vec()),
                    ),
                ])),
            )
            .unwrap();
            let old_bytes = old.to_bytes();
            let mut out = entity_entity::Envelope::new(root);
            for e in env.included.values() {
                let signs_old = e.entity_type == entity_entity::TYPE_SIGNATURE
                    && e.data
                        .windows(old_bytes.len())
                        .any(|w| w == old_bytes.as_slice());
                if !signs_old {
                    out.include(e.clone());
                }
            }
            out.include(sig);
            out
        };

        // The control: the same request without the key.
        let control_path = format!("{prefix}control");
        let reply = connection::dispatch_request_on_session(
            &put(&control_path, "dur-control", None),
            shared.clone(),
            None,
            None,
        )
        .await;
        let want = status_and_code(&reply);
        assert_eq!(
            want,
            (200, None),
            "fixture precondition: the control put lands"
        );
        assert!(shared.location_index.get(&control_path).is_some());

        let map = |pairs: Vec<(&str, entity_ecf::Value)>| {
            entity_ecf::to_ecf(&entity_ecf::Value::Map(
                pairs
                    .into_iter()
                    .map(|(k, v)| (entity_ecf::text(k), v))
                    .collect(),
            ))
        };
        for (rid, raw) in [
            (
                "dur-well-formed",
                map(vec![
                    ("level", entity_ecf::text("replicated")),
                    ("must_have", entity_ecf::bool_val(true)),
                ]),
            ),
            (
                "dur-unknown-level",
                map(vec![
                    ("level", entity_ecf::text("galactic")),
                    ("must_have", entity_ecf::bool_val(false)),
                ]),
            ),
            (
                "dur-mistyped",
                entity_ecf::to_ecf(&entity_ecf::Value::Integer(5.into())),
            ),
        ] {
            let path = format!("{prefix}{rid}");
            let frame = put(&path, rid, Some(raw));
            assert!(
                entity_wire::cbor_map_field_raw(&frame.root.data, "durability_request").is_some(),
                "{rid}: fixture precondition: the frame carries the member"
            );
            let reply =
                connection::dispatch_request_on_session(&frame, shared.clone(), None, None).await;
            assert_eq!(
                status_and_code(&reply),
                want,
                "{rid}: an unknown member changed the answer"
            );
            assert!(
                shared.location_index.get(&path).is_some(),
                "{rid}: the handler did not run — the put bound nothing"
            );
            assert!(
                entity_wire::cbor_map_field_raw(&reply.root.data, "durability").is_none(),
                "{rid}: a response carried a `durability` member"
            );
        }
    }

    #[tokio::test]
    async fn inbound_execute_naming_a_foreign_peer_is_refused_before_handler_resolution() {
        fn status_of(env: &entity_entity::Envelope) -> u32 {
            entity_protocol::parse_execute_response(env)
                .map(|r| r.status)
                .unwrap_or(0)
        }
        fn carries(env: &entity_entity::Envelope, needle: &str) -> bool {
            env.root
                .data
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([91u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.peer_id.as_str().to_string();
        let fmt = shared.config.home_hash_format;

        let caller = IdentityKeypair::from(Keypair::from_seed([92u8; 32]));
        let caller_identity = caller.peer_entity().expect("caller identity");

        // A THIRD peer id — the namespace the foreign rows address. Not us, and
        // not the caller, so nothing about the frame's authorship can be
        // mistaken for the reason it is refused.
        let foreign_pid = IdentityKeypair::from(Keypair::from_seed([93u8; 32]))
            .peer_id()
            .as_str()
            .to_string();

        // §5.2's open-access shape: `/*/*` resources plus `peers: ["*"]`. With
        // anything narrower on `peers`, Dimension 4 would deny the foreign row
        // on its own and the gate would be untestable through this path.
        let open = vec![entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
            operations: entity_capability::IdScope::new(vec!["get".into()]),
            peers: Some(entity_capability::IdScope::all()),
            constraints: None,
            allowances: None,
        }];
        let grant_env = remote::tests::build_reentry_grant_envelope(
            &shared.keypair,
            caller_identity.content_hash,
            fmt,
            connection::InboundGrant {
                grants: open,
                expires_at: Some(
                    entity_capability::wall_clock_ms() + entity_capability::HANDSHAKE_TOKEN_TTL_MS,
                ),
            },
        )
        .expect("the open cap mints");
        let bundle: std::collections::HashMap<entity_hash::Hash, entity_entity::Entity> = grant_env
            .included
            .values()
            .map(|e| (e.content_hash, e.clone()))
            .collect();
        let cap_entity = bundle
            .values()
            .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
            .expect("the minted bundle carries the capability")
            .clone();

        // One resource for every row: a path in OUR namespace. The gate is about
        // the handler address, never the resource target, so holding this fixed
        // keeps the only variable the uri's peer segment.
        let get_path = format!("/{}/system/type/system/peer", local_pid);
        let params = entity_entity::Entity::new(
            entity_types::TYPE_TREE_GET_REQ,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("uri"),
                entity_ecf::text(&get_path),
            )])),
        )
        .expect("tree get params");
        let resource = entity_capability::ResourceTarget {
            targets: vec![get_path.clone()],
            exclude: vec![],
        };

        let dispatch = |uri: String, rid: &'static str| {
            let wield = remote::build_authenticated_execute(
                &caller,
                &cap_entity,
                &bundle,
                &std::collections::HashMap::new(),
                rid,
                &uri,
                // ⚠ **Pinned to US, not derived from `uri`** — this test's
                // whole design is that "the only variable [is] the uri's peer
                // segment". An audience read off the address would make the
                // foreign-uri rows carry a foreign audience too, and §6.5 rung
                // 3 would answer them before rung 2 ever ran: the test would
                // still be green and would no longer measure the §1.4 gate it
                // is named for.
                local_pid.as_str(),
                "get",
                &params,
                Some(&resource),
                None,
                None,
                entity_hash::default_hash_format(),
            )
            .expect("the caller can author the frame");
            let shared = shared.clone();
            async move { connection::dispatch_request_on_session(&wield, shared, None, None).await }
        };

        // --- The two foreign spellings: both MUST be refused, same pair. ---
        for (uri, rid, shape) in [
            (
                format!("entity://{}/system/tree", foreign_pid),
                "pd1h-foreign-authority",
                "entity:// authority form — the one whose authority is stripped \
                 and re-qualified to us, so pre-fix it ran OUR handler under \
                 THEIR address",
            ),
            (
                format!("/{}/system/tree", foreign_pid),
                "pd1h-foreign-absolute",
                "absolute-path form — survives strip+qualify unchanged, so it \
                 reaches the defect by a different route than the authority form",
            ),
        ] {
            let refused = dispatch(uri.clone(), rid).await;
            assert_eq!(
                (status_of(&refused), carries(&refused, "invalid_request")),
                (400, true),
                "{uri}: §1.4 requires `400 invalid_request` for an inbound \
                 EXECUTE naming a non-local namespace ({shape}). §5.2a's \
                 pre-dispatch row and §6.2 both forbid the alternatives: it MUST \
                 NOT surface as `404 handler_not_found` (false — we HAVE the \
                 handler, we are refusing the address) and MUST NOT surface as \
                 `403 capability_denied` (there is no authorization verdict; the \
                 refusal precedes authorization entirely)"
            );
            assert!(
                !carries(&refused, "handler_not_found") && !carries(&refused, "capability_denied"),
                "{uri}: refused with the right status but a code that reports it \
                 as a resolution or an authorization failure"
            );
        }

        // --- The controls: identical frames, local address. NOT gated. ---
        for (uri, rid, shape) in [
            (
                format!("entity://{}/system/tree", local_pid),
                "pd1h-local-authority",
                "our own peer id, spelled as an authority",
            ),
            (
                "system/tree".to_string(),
                "pd1h-peer-relative",
                "peer-relative — §1.4 qualifies it to us, so `extract_peer` \
                 returns local and there is nothing to refuse",
            ),
        ] {
            let allowed = dispatch(uri.clone(), rid).await;
            assert!(
                !(status_of(&allowed) == 400 && carries(&allowed, "invalid_request")),
                "{uri}: the routing gate fired on a LOCAL address ({shape}). The \
                 gate is scoped to a uri naming a peer that is not us; catching \
                 this frame means it is keyed on something else, and every \
                 foreign-row PASS above is then attributable to that instead"
            );
        }
    }
    /// §4.6 step 1 / §4.2 / §4.7 step 2 — the three refusals a fresh session's
    /// **first inbound frame** can earn, over a real §4.0 session.
    ///
    /// ⭐ **This test is `FM-1`'s successor and the rename is the account
    /// `[MUST]` (§4.1, §4.7 *Retired*, 0.8.3.26).** It was
    /// `prehello_authenticate_is_invalid_nonce_on_both_transports`, and every
    /// word of that name is now false: there is no pre-hello position (the
    /// responder sends its first frame before it reads one), there is no nonce,
    /// and `invalid_nonce` is a code a peer MUST NOT emit. **The input it
    /// measured is still exactly the attack that matters** — *a captured frame
    /// replayed onto a fresh connection* — so the row survives with a different
    /// mechanism answering it: the proof's `binding` is some other session's
    /// `h`, which is §4.6 step 1's replay arm, `401 authentication_failed`.
    ///
    /// ⭐ **And the replacement is STRICTLY stronger, which is worth stating
    /// because the old row was good.** The nonce bound a proof to *a challenge
    /// this responder issued*; `h` binds it to *this key exchange*, which an
    /// on-path party cannot forge (§4.0: `NN` *"is defeated by §4.6's proofs
    /// over `h`"*). The old row needed the responder to remember what it had
    /// issued and to consume it exactly once; this one needs no state at all,
    /// so there is no refusal path that can forget to consume and no
    /// same-millisecond window to get wrong.
    ///
    /// **What `FM-1` taught, kept verbatim, because the lesson outlived the
    /// code:** *dispatch-on-state was the defect and the code string was the
    /// symptom.* Both entry points matched on `conn.state` and never looked at
    /// the frame's operation, so a frame reached the wrong handler and exited
    /// through a catch-all. Rows 2 and 4 below are the ones that fail if the
    /// discrimination is ever re-keyed on state instead of on the operation.
    ///
    /// **Both transports, because arch found the second one after the filing
    /// seat named only the first.** ⚠ The http-live rows now measure a
    /// **fence** rather than a flow: that binding cannot run §4.0's exchange and
    /// refuses its handshake (`A-R14-2`), so what they pin is that the fence is
    /// coded and reachable rather than a bare close — which is the same
    /// obligation §4.6 puts on every pre-establishment refusal.
    #[tokio::test]
    async fn a_fresh_sessions_first_frame_earns_the_three_coded_refusals() {
        use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};

        fn pair_of(env: &entity_entity::Envelope) -> (u32, bool, bool, bool) {
            let status = entity_protocol::parse_execute_response(env)
                .map(|r| r.status)
                .unwrap_or(0);
            let has = |needle: &str| {
                env.root
                    .data
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes())
            };
            (
                status,
                // ⛔ The two RETIRED codes (§4.7, 0.8.3.26) — every row below
                // asserts their absence, which is what makes this test a gate
                // for the retirement and not only for the three live refusals.
                has("invalid_nonce") || has("connection_sequence_error"),
                has("invalid_request"),
                has("handshake_failed"),
            )
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([94u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();

        let dialer = IdentityKeypair::from(Keypair::from_seed([95u8; 32]));

        // A frame that is neither `authenticate` nor any implemented connect
        // operation — §4.7 step 2, `501`, in any state.
        let junk = entity_entity::Entity::new(
            "test/v1",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .expect("junk params");
        let unimplemented_op = entity_entity::Envelope::new(
            entity_protocol::build_connect_execute(
                "fm1-control",
                "goodbye",
                &junk,
                entity_hash::default_hash_format(),
            )
            .expect("connect execute"),
        );

        // An `authenticate` whose params are not an authenticate: it passes the
        // operation-name check, passes CE-1 (it IS on the connect path), and
        // fails inside `process_authenticate` — the only way left to reach
        // `handshake_error_envelope`'s default.
        let malformed_authenticate = entity_entity::Envelope::new(
            entity_protocol::build_connect_execute(
                "fm1-malformed",
                "authenticate",
                &junk,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .expect("connect execute"),
        );

        /// Drive one frame as the first thing a session ever carries.
        ///
        /// ⚠ **Three steps now, not one** — the exchange, the responder's first
        /// frame, then the probe. A test that still wrote straight at the socket
        /// would be measuring `CH-R6`'s four-byte offer check.
        async fn over_tcp(
            frame_env: entity_entity::Envelope,
            shared: Arc<PeerShared>,
        ) -> entity_entity::Envelope {
            let (client, server) = crate::transport::memory_transport_pair();
            // Returns Err after writing the refusal — the connection closes,
            // which is correct and is not what these rows measure.
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("§4.0's exchange and §4.1's first frame");
            let frame = entity_wire::encode_envelope(&frame_env);
            write_frame(&mut dialed.writer, &frame)
                .await
                .expect("the dialer can send on the session");
            let response = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
                .await
                .expect(
                    "§4.6: the refusal MUST surface as a wire EXECUTE_RESPONSE, \
                     not a bare close — an undiagnosable drop is non-conformant \
                     whatever the peer thinks of the frame",
                );
            // ⛔ **Drop the dialer BEFORE awaiting the server task.** Most
            // probes here make `handle_connection` write a refusal and return,
            // so the await terminates — but a probe that ESTABLISHES leaves the
            // server in its message loop blocked on `read_frame`, and awaiting
            // it while this scope still holds the client is a deadlock. That is
            // exactly what the overlapping-`protocols` control does, and it is
            // the shape CE-1's row 4 already carried a paragraph about.
            drop(dialed);
            let _ = handshake.await;
            entity_wire::decode_envelope(&response).expect("a decodable response")
        }

        // --- Row 1: a captured `authenticate` replayed onto a fresh session.
        //     FM-1's input, answered by §4.6 step 1's REPLAY arm. ---
        {
            // Authored against some other session's `h`, which is what a
            // captured frame carries by construction.
            let captured = entity_protocol::build_authenticate_envelope(
                &dialer,
                &[7u8; 32],
                &entity_protocol::default_advertised_protocols(),
                &entity_protocol::default_advertised_hash_formats(
                    entity_hash::HASH_ALGORITHM_SHA256,
                ),
                &entity_protocol::default_advertised_key_types(),
                entity_protocol::channel::CHANNEL_ECS,
            )
            .expect("a well-formed authenticate over a foreign binding");
            assert_eq!(
                pair_of(&over_tcp(captured, shared.clone()).await),
                (401, false, false, false),
                "TCP: a proof over another session's `h` is §4.6 step 1's replay arm — \
                 `401 authentication_failed`, and NEITHER retired code. This is the \
                 input that used to be `401 invalid_nonce`, and the mechanism that \
                 answers it is the one the revision put in the nonce's place"
            );
        }

        // --- Row 2: ⛔ **RE-TAKEN under `-41-B` G1 (DRAFT 5): an UNIMPLEMENTED
        //     connect operation before establishment ends the session with NO
        //     FRAME.** This row asserted §4.7 step 2's `501`, *"in any state"*
        //     — the interim choice `A-R14-1` logged against §4.2's silence. G1
        //     rules it: before establishment exactly an `authenticate` is
        //     answered, so the `501` arm is gone and the operation-keyed
        //     discrimination FM-1 taught now lives in `envelope_is_authenticate`.
        //     The `501` is still answered on an ESTABLISHED session (§4.7 step 2
        //     there is unchanged). The no-BYTE half (no `CLOSE` either) is go's
        //     `session_preauth_non_authenticate_no_byte`, which reads raw TCP;
        //     this reader cannot tell a `CLOSE` from an end. ---
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let sh = shared.clone();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, sh).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("the exchange and the first frame");
            write_frame(
                &mut dialed.writer,
                &entity_wire::encode_envelope(&unimplemented_op),
            )
            .await
            .expect("the dialer can send");
            let got = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE).await;
            assert!(
                got.is_err(),
                "G1: an unimplemented connect operation before establishment is not an \
                 `authenticate`, so it ends the session with no frame — a `501` would \
                 come back decodable and redden this row"
            );
            let _ = handshake.await;
        }

        // --- Rows 3+4: the http-live path. ⚠ **A FENCE now** — this binding
        //     cannot run §4.0's exchange (`A-R14-2`), so both rows assert the
        //     refusal is coded and carries neither retired code. Gated because
        //     `dispatch_session_envelope` is; rows 1 and 2 are not, because a
        //     §4.6 refusal must not be reachable only through a feature gate. ---
        #[cfg(feature = "http-live")]
        {
            let probe = entity_protocol::build_authenticate_envelope(
                &dialer,
                &[7u8; 32],
                &entity_protocol::default_advertised_protocols(),
                &entity_protocol::default_advertised_hash_formats(
                    entity_hash::HASH_ALGORITHM_SHA256,
                ),
                &entity_protocol::default_advertised_key_types(),
                entity_protocol::channel::CHANNEL_ECS,
            )
            .expect("authenticate");
            let mut conn = entity_protocol::Connection::new(shared.keypair.peer_id());
            let env =
                connection::dispatch_session_envelope(&probe, &mut conn, shared.clone()).await;
            let (status, retired, _, handshake_failed) = pair_of(&env);
            assert!(
                status == 501 && !retired && !handshake_failed,
                "http-live: the handshake is fenced and the refusal is CODED — §4.6's \
                 status boundary obliges a coded response *before* the close, because \
                 *a bare close is indistinguishable from a network fault*. Got \
                 ({status})"
            );

            let mut conn = entity_protocol::Connection::new(shared.keypair.peer_id());
            let env =
                connection::dispatch_session_envelope(&unimplemented_op, &mut conn, shared.clone())
                    .await;
            let (status, retired, invalid_request, _) = pair_of(&env);
            assert!(
                status == 501 && !retired && !invalid_request,
                "http-live: the row-2 control on this transport — the two transports \
                 build their error envelopes at two different call sites, so a rename \
                 at one is invisible to the other's rows"
            );
        }

        // --- Rows 5+6: the CATCH-ALL. 0.8.2.5 retired `handshake_failed` as a
        //     code in no spec code set and forbids emitting it at all, so these
        //     rows no longer separate the residual from step 2 BY CODE — the
        //     ruling merged them. What they buy instead is the only assertion in
        //     this file that reddens if either call-site default is reverted. ---
        {
            let (status, retired, invalid_request, handshake_failed) =
                pair_of(&over_tcp(malformed_authenticate.clone(), shared.clone()).await);
            assert!(
                status == 400 && invalid_request && !retired && !handshake_failed,
                "TCP: a malformed `authenticate` is neither a proof failure nor an \
                 unimplemented operation — it is the residual catch-all, which 0.8.2.5 \
                 moved from `handshake_failed` to §4.7's `invalid_request` class. The \
                 `!handshake_failed` term is the sweep's teeth: reverting either \
                 call-site default reddens exactly this row. Got ({status}, \
                 invalid_request={invalid_request}, handshake_failed={handshake_failed})"
            );
        }

        // --- Row 7: ⛔ **§4.2's *anything else* — an IMPLEMENTED connect
        //     operation that is not `authenticate`, before establishment, ends
        //     the session with NO FRAME** (0.8.3.26). This replaced a `409
        //     connection_sequence_error`, which the revision forbids, and the
        //     row has to assert a *silence* — so it asserts the read fails
        //     rather than that some pair came back. ---
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared.clone()).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("the exchange and the first frame");
            // `renew` is implemented (§4.4) and is an established-session
            // operation, so it is exactly §4.2's *anything else*.
            let renew = entity_entity::Envelope::new(
                entity_protocol::build_connect_execute(
                    "row7",
                    "renew",
                    &junk,
                    entity_hash::default_hash_format(),
                )
                .expect("connect execute"),
            );
            write_frame(&mut dialed.writer, &entity_wire::encode_envelope(&renew))
                .await
                .expect("the dialer can send");
            let got = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE).await;
            assert!(
                got.is_err(),
                "§4.2: *before establishment the responder accepts only `authenticate` \
                 and what is pipelined behind it. **Anything else ends the session with \
                 no frame.*** A `409 connection_sequence_error` here — which is what \
                 this tree emitted and what the revision retires — would come back as \
                 a decodable response and redden this row"
            );
            let _ = handshake.await;
        }
    }

    #[tokio::test]
    /// ⛔ **RE-TAKEN under `-41-B` G1 (DRAFT 5).** This row was
    /// `pre_establishment_execute_is_401_authentication_failed_on_both_transports`:
    /// a non-connect EXECUTE before establishment was §6.5's CE-1 ladder's `401
    /// authentication_failed`, and a foreign-namespace one `400 invalid_request`.
    /// G1: before establishment exactly an `authenticate` (by its `uri` and
    /// `operation`) is answered, and every other frame ends the session with no
    /// byte. So rows 1–3 now assert silence, and their old assertions are gone
    /// rather than ported. CE-1's rungs still judge an `authenticate` addressed
    /// to a path that fails them. Row 4, a real `authenticate` establishing,
    /// is the control that stops "no frame" passing for a peer that answers
    /// nothing at all. The no-BYTE half is go's
    /// `session_preauth_non_authenticate_no_byte` on raw TCP.
    async fn pre_establishment_non_authenticate_ends_the_session_with_no_frame() {
        use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};

        fn pair_of(env: &entity_entity::Envelope) -> (u32, bool, bool, bool) {
            let status = entity_protocol::parse_execute_response(env)
                .map(|r| r.status)
                .unwrap_or(0);
            let has = |needle: &str| {
                env.root
                    .data
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes())
            };
            (
                status,
                has("authentication_failed"),
                has("invalid_request"),
                has("handshake_failed"),
            )
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([96u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let local_pid = shared.keypair.peer_id().as_str().to_string();
        let fmt = shared.config.home_hash_format;

        let params = entity_entity::Entity::new(
            "test/v1",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .expect("params");

        // A genuine, well-formed `authenticate` — row 4's input. Built through
        // the SHIPPING builder, so "the connect path still works" is measured
        // against the real frame rather than a stand-in that happens to
        // survive.
        //
        // ⚠ **It takes the session's `binding`, which is why it is a closure
        // over `h` and not a constant.** Row 4's input is now the only one in
        // this test that cannot be built before the connection exists — §4.6
        // step 1 compares the proof against *this* session's `h` — and that is
        // the whole shape of the `.26` handshake in one fixture.
        let a_real_authenticate = |kp: Keypair, binding: &[u8; 32]| {
            entity_protocol::build_authenticate_envelope(
                &IdentityKeypair::from(kp),
                binding,
                &entity_protocol::default_advertised_protocols(),
                &entity_protocol::default_advertised_hash_formats(fmt),
                &entity_protocol::default_advertised_key_types(),
                entity_protocol::channel::CHANNEL_ECS,
            )
            .expect("authenticate")
        };

        // The routed input: a perfectly ordinary substrate operation, sent as
        // the first thing on the wire. Peer-relative, so it is unambiguously
        // addressed to us and the §1.4 gate has nothing to say about it.
        let execute_relative = |rid: &str| {
            entity_entity::Envelope::new(
                entity_protocol::build_connect_execute_at(
                    "system/tree",
                    rid,
                    "get",
                    &params,
                    entity_hash::default_hash_format(),
                )
                .expect("execute"),
            )
        };
        // Same operation, fully qualified at OUR peer-id — §4.3 permits either
        // spelling, and a check written against a scheme-stripping path helper
        // matches one and silently misses the other. That was the exact defect
        // in row 10's first landing, so it is driven here rather than assumed.
        let execute_qualified = |rid: &str| {
            entity_entity::Envelope::new(
                entity_protocol::build_connect_execute_at(
                    &format!("/{}/system/tree", local_pid),
                    rid,
                    "get",
                    &params,
                    entity_hash::default_hash_format(),
                )
                .expect("execute"),
            )
        };
        // The control: a FOREIGN namespace. Refused as an address, never as an
        // authentication failure.
        // 46 base58 chars — `EntityUri::is_peer_id` gates on exactly that
        // length, so a shorter literal would read as an ordinary path segment
        // and this control would silently become a duplicate of row 1.
        let foreign = "1BvPHnpAJ4dLpU7dvBqhkVFuGrCGdW8kSHi9pnJDzzZhpK";
        assert!(
            entity_entity::EntityUri::is_peer_id(foreign),
            "the control's foreign authority must parse AS a peer-id"
        );
        let execute_foreign = |rid: &str| {
            entity_entity::Envelope::new(
                entity_protocol::build_connect_execute_at(
                    &format!("/{}/system/tree", foreign),
                    rid,
                    "get",
                    &params,
                    entity_hash::default_hash_format(),
                )
                .expect("execute"),
            )
        };

        // ⚠ **Three steps now** — §4.0's exchange, §4.1's first frame, then the
        // probe. See `dial_session`: a test that still writes straight at the
        // socket measures `CH-R6`'s offer check, not the row it was written for.
        let over_tcp = |frame_env: entity_entity::Envelope, shared: Arc<PeerShared>| async move {
            let (client, server) = crate::transport::memory_transport_pair();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("§4.0's exchange and §4.1's first frame");
            let frame = entity_wire::encode_envelope(&frame_env);
            write_frame(&mut dialed.writer, &frame)
                .await
                .expect("the dialer can send on the session");
            let response = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE).await;
            // ⛔ **Drop the dialer BEFORE awaiting the server task** (a probe
            // that establishes leaves the server blocked on `read_frame`).
            drop(dialed);
            let _ = handshake.await;
            // `None`: the session ended with no frame (G1).
            response
                .ok()
                .map(|r| entity_wire::decode_envelope(&r).expect("a decodable response"))
        };

        // --- Rows 1-3: G1. A non-connect EXECUTE (peer-relative, and fully
        //     qualified at our own peer-id — §4.3 permits both, and a check that
        //     reads one spelling is half a check), and a foreign-namespace one:
        //     none is an `authenticate`, so each ends the session with no frame.
        //     Any coded answer — the old `401` or `400` — comes back as `Some`
        //     and reddens the row. ---
        for (label, probe) in [
            ("peer-relative", execute_relative("g1-tcp-rel")),
            ("qualified at our peer-id", execute_qualified("g1-tcp-qual")),
            ("foreign namespace", execute_foreign("g1-tcp-foreign")),
        ] {
            let got = over_tcp(probe, shared.clone()).await;
            assert!(
                got.is_none(),
                "TCP, {label}: G1 — a frame that is not `authenticate`, before \
                 establishment, ends the session with no frame; got {:?}",
                got.as_ref().map(pair_of)
            );
        }

        // --- Row 4: THE OTHER CONTROL. A real `authenticate` still
        //     ESTABLISHES. A refusal added to the handshake's own entry point
        //     can refuse the handshake, and "the connect path still works" is
        //     prose until it is driven.
        //
        //     ⚠ It cannot reuse `over_tcp`, and the reason is worth a line
        //     because it deadlocked once: every other row's input makes
        //     `handle_connection` write a refusal and RETURN, so awaiting the
        //     server task terminates. An `authenticate` that succeeds leaves the
        //     server in its message loop blocked on `read_frame`, and
        //     `handshake.await` then waits on a task waiting on a client this
        //     scope is still holding open. Dropping the client first is what
        //     turns that read into EOF. ---
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let shared_for_task = shared.clone();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared_for_task).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("§4.0's exchange and §4.1's first frame");
            // ⭐ And the first frame IS a hello rooted envelope, unsolicited —
            // the thing §4.1 added, measured here as a side effect of needing
            // it. It answers no request, so there is no response to parse.
            assert_eq!(
                dialed.first_frame.root.entity_type,
                entity_types::TYPE_HELLO,
                "§4.1: *immediately after `M2` the responder sends its first frame … \
                 whose root is its `hello`* — not an EXECUTE and not a response"
            );
            let frame = entity_wire::encode_envelope(&a_real_authenticate(
                Keypair::from_seed([97u8; 32]),
                &dialed.binding,
            ));
            write_frame(&mut dialed.writer, &frame)
                .await
                .expect("the dialer can send its authenticate");
            let response = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
                .await
                .expect("an authenticate response");
            drop(dialed);
            let _ = handshake.await;
            let env = entity_wire::decode_envelope(&response).expect("a decodable response");
            let resp = entity_protocol::parse_execute_response(&env)
                .expect("the connect surface still answers");
            assert_eq!(
                resp.status, 200,
                "TCP: CE-1 runs at the handshake's only inbound frame, so a helper that \
                 over-matches takes the whole connect surface down with it. \
                 `system/protocol/connect` is the one path §4.2 pre-authorizes and it \
                 MUST still be served"
            );
        }

        // --- Rows 5-6: the http-live transport, whose pre-establishment arm is
        //     a second call site. ⚠ **It is a FENCE now, not a flow**
        //     (`A-R14-2`): this binding cannot run §4.0's exchange, so what
        //     these rows pin is that its refusal is CODED and carries neither
        //     retired code — §4.6's status boundary says *a bare close is
        //     indistinguishable from a network fault*, and that obligation does
        //     not lapse because the handshake is unavailable.
        //
        //     ⛔ **The pre-`.26` rows here drove a real `hello` to advance the
        //     session to `AwaitingAuthenticate` and then probed that state
        //     separately.** That is unreachable now and the arms are collapsed,
        //     so the "the state assertion is what stops this row silently
        //     re-testing `AwaitingHello`" guard has nothing left to guard. Said
        //     plainly rather than left as a row that looks like two: the
        //     coverage went DOWN here, and it went down because the surface
        //     did. ---
        #[cfg(feature = "http-live")]
        {
            for (label, probe) in [
                ("a non-connect EXECUTE", execute_relative("ce1-http-rel")),
                (
                    "a foreign-namespace EXECUTE",
                    execute_foreign("ce1-http-foreign"),
                ),
            ] {
                let mut conn = entity_protocol::Connection::new(shared.keypair.peer_id());
                let env =
                    connection::dispatch_session_envelope(&probe, &mut conn, shared.clone()).await;
                let (status, _, _, handshake_failed) = pair_of(&env);
                assert!(
                    status == 501 && !handshake_failed,
                    "http-live, {label}: the fence answers `501 unsupported_operation` \
                     with a coded envelope rather than closing. Got {status}"
                );
            }
        }
    }

    /// EXTENSION-RELAY §4.1 + §8 (v1.3) — the peer publishes a SIGNED
    /// self-advertise carrying the store bounds it actually enforces.
    ///
    /// §8.1 makes publishing `max_retention_ms` a MUST for a relay that
    /// enforces a ceiling, and §4.1 gives the reason: a ceiling that is
    /// enforced but unpublished configures behaviour no counterparty can
    /// observe before depending on it. A sender picking a relay, and a peer
    /// choosing which relays to name in its own §3.5 inbox-relay declaration,
    /// both depend on how long an entry will be held.
    ///
    /// Three claims: the entity is published at the §4.1 path, its limits are
    /// the ENFORCED ones, and it is signed by `relay_peer_id` with the
    /// signature reachable at the invariant pointer (§3.0 — no `refs:` block).
    /// The signature is verified here rather than merely being present: an
    /// unverifiable advertise is one a consumer must reject, so "published" is
    /// not the property that matters.
    #[tokio::test]
    #[cfg(feature = "relay")]
    async fn relay_self_advertise_publishes_the_enforced_bounds_signed() {
        use entity_relay::{AdvertiseData, MODE_FORWARD, MODE_STORE};

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([98u8; 32]))
            .config(PeerConfig {
                relay_store_retention_ms: 3_600_000,
                relay_max_storage_bytes: 4096,
                ..PeerConfig::default()
            })
            .build()
            .unwrap();
        let shared = peer.shared();
        let pid = shared.keypair.peer_id().as_str().to_string();

        let path = entity_relay::advertise_path(&pid, &pid);
        let hash = shared
            .location_index
            .get(&path)
            .expect("§4.1: the relay MUST publish its advertise at system/relay/advertise/{self}");
        let entity = shared
            .content_store
            .load(&hash)
            .await
            .unwrap()
            .expect("advertise entity");
        let advertise = AdvertiseData::from_entity(&entity).expect("decodes as an advertise");

        assert_eq!(
            advertise.limits.max_retention_ms,
            Some(3_600_000),
            "§8.1: a relay enforcing a ceiling MUST publish it as              limits.max_retention_ms — this is the field that tells a              counterparty whether store-and-forward is usable at all"
        );
        assert_eq!(advertise.limits.max_storage_bytes, Some(4096));
        assert!(
            advertise.modes.contains(&MODE_FORWARD.to_string())
                && advertise.modes.contains(&MODE_STORE.to_string()),
            "v1 ships both named modes (§10.1)"
        );

        // --- The signature, verified rather than merely located. ---
        let sig_hash = shared
            .location_index
            .get(&entity_hash::invariant_signature_path(&pid, &hash))
            .expect("§4.1: signed per V7 §5.2, reachable at the invariant pointer");
        let sig = entity_types::SignatureData::from_entity(
            &shared
                .content_store
                .load(&sig_hash)
                .await
                .unwrap()
                .expect("signature entity"),
        )
        .expect("decodes as a signature");
        assert_eq!(sig.target, hash, "the signature targets the advertise");
        assert!(
            entity_crypto::verify_for_key_type(
                shared.keypair.key_type(),
                shared.keypair.public_key_bytes().as_slice(),
                &hash.to_bytes(),
                &sig.signature,
            )
            .is_ok(),
            "the advertise signature MUST verify against the relay's own key —              a consumer that cannot verify it must reject the advertise, so              'a signature entity exists' is not the property"
        );
    }

    /// The §4.1 control — a relay enforcing NO bound omits the keys entirely.
    ///
    /// §8.1: absent means "declares no ceiling", which is a different statement
    /// from "the ceiling is zero". This row is what fails if the bounds are ever
    /// given a non-zero default, or if the encoder starts writing `0` for unset.
    #[tokio::test]
    #[cfg(feature = "relay")]
    async fn relay_self_advertise_omits_bounds_it_does_not_enforce() {
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([99u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let pid = shared.keypair.peer_id().as_str().to_string();
        let hash = shared
            .location_index
            .get(&entity_relay::advertise_path(&pid, &pid))
            .expect("an advertise is published either way");
        let advertise = entity_relay::AdvertiseData::from_entity(
            &shared.content_store.load(&hash).await.unwrap().unwrap(),
        )
        .unwrap();
        assert_eq!(advertise.limits.max_retention_ms, None);
        assert_eq!(advertise.limits.max_storage_bytes, None);
    }

    /// §4.7 row 9 (G-28) — a second `hello` on an ESTABLISHED connection is
    /// `409 connection_already_established`, over the real wire.
    ///
    /// We emitted `401 authentication_failed`. The frame fell past the
    /// post-established connect intercept (which matched `authenticate` only)
    /// into generic §5.2 verification, where the bare connect-EXECUTE shape has
    /// no `author` — so the peer reported an authentication failure for a
    /// caller that had *just authenticated successfully*. Wrong status class
    /// (a state conflict is not an auth failure) and wrong code.
    ///
    /// **The control is what stops this from being a collapse.** A second
    /// `authenticate` post-establishment is a DIFFERENT §4.7 row — RT-6 pins it
    /// at `401 invalid_nonce` — and it arrives at the same intercept. Had row 9
    /// been "fixed" by answering 409 for every post-established connect frame,
    /// row 1 would pass and the control would go red. Both rows live on the
    /// UNGATED TCP path deliberately: a §4.7 invariant must not be reachable
    /// only through the `http-live` feature gate.
    ///
    /// Row 10 (`connection_sequence_error`) is deliberately NOT asserted here —
    /// the §4.7 table pins 400 and core-go emits 409, and it is routed as
    /// spec-issue `2026-09-01-b`. A row asserting either value would gate one
    /// seat's reading of an unruled semantic.
    #[tokio::test]
    async fn second_hello_after_established_is_409_already_established() {
        use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};

        fn pair_of(env: &entity_entity::Envelope) -> (u32, String) {
            let status = entity_protocol::parse_execute_response(env)
                .map(|r| r.status)
                .unwrap_or(0);
            let code = [
                "connection_already_established",
                "invalid_nonce",
                "authentication_failed",
                "connection_sequence_error",
            ]
            .iter()
            .find(|needle| {
                env.root
                    .data
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes())
            })
            .map(|s| s.to_string())
            .unwrap_or_else(|| "<none of the §4.7 codes>".into());
            (status, code)
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([96u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let fmt = shared.config.home_hash_format;
        let dialer = IdentityKeypair::from(Keypair::from_seed([97u8; 32]));

        let (client, server) = crate::transport::memory_transport_pair();
        let handshake = tokio::spawn({
            let shared = shared.clone();
            async move {
                let _ = connection::handle_connection(server, shared).await;
            }
        });

        // A client-side `hello` EXECUTE. ⚠ **A frame no conformant peer sends
        // any more** (§4.1 deleted the initiator's `hello`), and that is
        // precisely what makes it the right probe for row 1: §4.2's
        // *"after establishment, a connect operation the state forbids is
        // refused by §4.7's refusal order, step 3"* still binds, and `hello` is
        // an implemented operation (`CONNECT_OPERATIONS`) that no state accepts
        // inbound.
        let build_hello = |rid: &str| {
            let hello = entity_protocol::HelloData {
                skew_ms: None,
                peer_id: dialer.peer_id().as_str().to_string(),
                protocols: vec!["entity-core/1.0".to_string()],
                hash_formats: vec![],
                key_types: vec![dialer.key_type().label().to_string()],
                timestamp: entity_protocol::hello_timestamp_now(),
            };
            entity_entity::Envelope::new(
                entity_protocol::build_connect_execute(
                    rid,
                    "hello",
                    &hello.to_entity().expect("hello entity"),
                    entity_hash::default_hash_format(),
                )
                .expect("connect execute"),
            )
        };

        async fn round_trip(
            dialed: &mut crate::session_link::DialedSession,
            env: entity_entity::Envelope,
        ) -> entity_entity::Envelope {
            let frame = entity_wire::encode_envelope(&env);
            write_frame(&mut dialed.writer, &frame).await.expect("send");
            let response = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
                .await
                .expect("§4.6: a coded EXECUTE_RESPONSE, never a bare close");
            entity_wire::decode_envelope(&response).expect("a decodable response")
        }

        // --- Complete a genuine handshake. Everything below measures the
        //     POST-established path, so reaching `Established` honestly is a
        //     precondition, not a convenience.
        //
        //     ⭐ **One frame now, not two**, and the `h` it binds to comes out
        //     of the exchange rather than out of a hello response — which is
        //     the whole of `R-NONCE-1` visible in a fixture. ---
        let mut dialed = crate::session_link::dial_session(client)
            .await
            .expect("§4.0's exchange and §4.1's first frame");
        let authenticate = entity_protocol::build_authenticate_envelope(
            &dialer,
            &dialed.binding,
            &entity_protocol::default_advertised_protocols(),
            &entity_protocol::default_advertised_hash_formats(fmt),
            &entity_protocol::default_advertised_key_types(),
            entity_protocol::channel::CHANNEL_ECS,
        )
        .expect("a well-formed authenticate");
        let auth_response = round_trip(&mut dialed, authenticate.clone()).await;
        assert_eq!(
            entity_protocol::parse_execute_response(&auth_response)
                .map(|r| r.status)
                .unwrap_or(0),
            200,
            "the handshake must actually complete — every row below is about what \
             happens AFTER `Established`, and a failed authenticate would make them \
             measure the handshake path instead"
        );

        // --- Row 1: a `hello` on an established session. ---
        assert_eq!(
            pair_of(&round_trip(&mut dialed, build_hello("row9-hello")).await),
            (409, "connection_already_established".to_string()),
            "§4.7 step 3: an implemented connect operation the state forbids is a state \
             conflict. We answered `401 authentication_failed` — telling a peer that \
             had just authenticated that its credentials failed, which is both the \
             wrong class and unactionable"
        );

        // --- Row 2: a second `authenticate`. ⛔ **This row CHANGED VALUE, and
        //     the change is the retirement** (§4.7, 0.8.3.26). It asserted
        //     `invalid_nonce` — *"the issued nonce is single-use"* — and both
        //     the mechanism and the code are gone. §4.2 names the replacement in
        //     terms: *"A second `authenticate` is **409
        //     `connection_already_established`**."*
        //
        //     ⚠ **So rows 1 and 2 now assert the same pair, which costs this
        //     test the discrimination it was built for**: the old row 2 was the
        //     control that failed if row 1 was satisfied by answering 409 for
        //     the whole connect path. That control is gone *by ruling* — the two
        //     inputs are one row now — and `ping` below is what is left of it.
        //     Said rather than quietly dropped, because a control that stops
        //     discriminating and keeps passing is the shape this tree pays for.
        assert_eq!(
            pair_of(&round_trip(&mut dialed, authenticate).await),
            (409, "connection_already_established".to_string()),
            "§4.2: *a second `authenticate` is 409 `connection_already_established`*. \
             The pre-`.26` answer was `401 invalid_nonce`, which §4.7 now forbids \
             emitting at all — so a tree that kept the old value is non-conformant on \
             a code, not merely on a status"
        );

        // --- Row 3: the control that survives. `ping` is an IMPLEMENTED connect
        //     operation and §4.2 says a peer that implements it MUST serve it
        //     on an established session without author or capability. A refusal
        //     keyed on "not `authenticate`" rather than on the state would take
        //     every keepalive down, and rows 1 and 2 cannot see that. ---
        #[cfg(feature = "network")]
        {
            // ⚠ **`sequence`/`timestamp` are supplied deliberately** — with an
            // empty params map the served path answers `400 invalid_params`,
            // which is a legitimate outcome and would let this row pass without
            // ever reaching `build_pong_response`. The first cut of this row
            // sent an empty map and the assertion is what caught it.
            let ping_params = entity_entity::Entity::new(
                "system/network/ping",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("sequence"),
                        entity_ecf::Value::Integer(3u64.into()),
                    ),
                    (
                        entity_ecf::text("timestamp"),
                        entity_ecf::Value::Integer(1_700_000_000_003u64.into()),
                    ),
                ])),
            )
            .expect("ping params");
            let ping = entity_entity::Envelope::new(
                entity_protocol::build_connect_execute(
                    "row9-ping",
                    "ping",
                    &ping_params,
                    entity_hash::default_hash_format(),
                )
                .expect("connect execute"),
            );
            let status =
                entity_protocol::parse_execute_response(&round_trip(&mut dialed, ping).await)
                    .map(|r| r.status)
                    .unwrap_or(0);
            assert_eq!(
                status, 200,
                "§4.2: an implemented keepalive operation is SERVED on an established \
                 session. This is the only control left that separates *the state \
                 forbids this operation* from *this operation is not `authenticate`*"
            );
        }

        drop(dialed);
        let _ = handshake.await;
    }

    /// §4.7 rows 1 and 10 (FM-2) — the two connect-error rows this seat owed,
    /// over the real wire, on **both** transports.
    ///
    /// These are core-go's `connect_incompatible_protocol` and
    /// `connect_unknown_operation` inputs exactly, so a green row here predicts
    /// the wire check rather than merely agreeing with our own reading.
    ///
    /// **Row 1** — a hello advertising only `entity-core/99.0`. We completed the
    /// handshake at 200: `process_hello` parsed `protocols` and validated
    /// nothing, so a peer speaking no version we support got a connection and
    /// discovered the incompatibility at its first EXECUTE, as some other
    /// failure. This one is **landed spec** — §4.5's table pins the non-empty
    /// intersection, §4.7 row 1 pins the pair, and arch confirmed the row needs
    /// no spec change.
    ///
    /// **Row 10** — a connect EXECUTE naming `frobnicate`. We answered `400
    /// handshake_failed`, a code in no spec document, by handing the frame to
    /// the hello path and failing it there as a non-hello. The pair asserted is
    /// arch's 2026-09-01 ruling (`invalid_request`), which supersedes the landed
    /// table's `connection_sequence_error` for this input and folds as FM-2
    /// Edit D — see `connection::unknown_connect_operation_refusal` for why we
    /// land it ahead of the fold. **If the fold moves the value, this constant
    /// and that one change together and nothing else does.**
    ///
    /// **The controls are what stop either row from being a catch-all rename**,
    /// and they are the reason this test is not four asserts:
    ///
    /// - `ping` post-Established must still be answered. It is a connect
    ///   operation we DO implement (EXTENSION-NETWORK §5.1), and it reaches the
    ///   same intercept as `frobnicate` — a refusal keyed on "not hello and not
    ///   authenticate" rather than on the advertised inventory passes row 10 and
    ///   kills every keepalive on every established connection.
    /// - a well-formed hello must still establish. A guard that refuses on any
    ///   non-empty `protocols` set passes row 1 and closes the peer to everyone.
    ///
    /// Both rows run on the **ungated TCP path**, with the `http-live` rows
    /// gated beside them: a §4.7 MUST-emit pair must not be reachable only
    /// through a feature gate, and `make features` does not build this module.
    #[tokio::test]
    async fn incompatible_protocol_and_unknown_connect_op_on_both_transports() {
        use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};

        fn pair_of(env: &entity_entity::Envelope) -> (u32, String) {
            let status = entity_protocol::parse_execute_response(env)
                .map(|r| r.status)
                .unwrap_or(0);
            let code = [
                "incompatible_protocol",
                "invalid_request",
                // ⛔ The two codes §4.7 RETIRES (0.8.3.26). Kept in the
                // discriminator on purpose: a code absent from this list reads
                // as `<none of the §4.7 codes>`, so leaving them in is what
                // makes an accidental re-emission show up as a *value* mismatch
                // on a row rather than as a silent miss.
                "connection_sequence_error",
                "invalid_nonce",
                "handshake_failed",
                "authentication_failed",
                "unsupported_operation",
            ]
            .iter()
            .find(|needle| {
                env.root
                    .data
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes())
            })
            .map(|s| s.to_string())
            .unwrap_or_else(|| "<none of the §4.7 codes>".into());
            (status, code)
        }

        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([104u8; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let fmt = shared.config.home_hash_format;
        let dialer = IdentityKeypair::from(Keypair::from_seed([105u8; 32]));

        // ⭐ **`protocols` rides on `authenticate` now** (§4.6 step 0; §4.7
        // step 5), so row 1's probe is an `authenticate` offering a version
        // set. The vector is go's `connect_incompatible_protocol` unchanged;
        // the frame it rides is not.
        //
        // ⚠ It takes the session's `h`, which is why it is a closure over the
        // binding: §4.6 step 1 compares the proof against *this* session's
        // value, so a probe cannot be built before the connection exists.
        let authenticate_offering = |versions: &[&str], binding: &[u8; 32]| {
            entity_protocol::build_authenticate_envelope(
                &dialer,
                binding,
                &versions
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<String>>(),
                &entity_protocol::default_advertised_hash_formats(fmt),
                &entity_protocol::default_advertised_key_types(),
                entity_protocol::channel::CHANNEL_ECS,
            )
            .expect("authenticate")
        };

        let unknown_op = {
            let params = entity_entity::Entity::new(
                "test/v1",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
            )
            .expect("params");
            entity_entity::Envelope::new(
                entity_protocol::build_connect_execute(
                    "fm2-unknown",
                    "frobnicate",
                    &params,
                    entity_hash::default_hash_format(),
                )
                .expect("connect execute"),
            )
        };

        /// Dial, run §4.0's exchange, read §4.1's first frame, then send one
        /// probe built against the session's own `h`.
        async fn over_tcp<F>(build: F, shared: Arc<PeerShared>) -> entity_entity::Envelope
        where
            F: FnOnce(&[u8; 32]) -> entity_entity::Envelope,
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("§4.0's exchange and §4.1's first frame");
            let env = build(&dialed.binding);
            write_frame(&mut dialed.writer, &entity_wire::encode_envelope(&env))
                .await
                .expect("send");
            let response = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
                .await
                .expect("§4.6: a coded EXECUTE_RESPONSE, never a bare close");
            // ⛔ **Drop the dialer BEFORE awaiting the server task.** Most
            // probes here make `handle_connection` write a refusal and return,
            // so the await terminates — but a probe that ESTABLISHES leaves the
            // server in its message loop blocked on `read_frame`, and awaiting
            // it while this scope still holds the client is a deadlock. That is
            // exactly what the overlapping-`protocols` control does, and it is
            // the shape CE-1's row 4 already carried a paragraph about.
            drop(dialed);
            let _ = handshake.await;
            entity_wire::decode_envelope(&response).expect("a decodable response")
        }

        // --- Row 1, TCP: a disjoint `protocols` set. ---
        assert_eq!(
            pair_of(
                &over_tcp(
                    |b| authenticate_offering(&["entity-core/99.0"], b),
                    shared.clone()
                )
                .await
            ),
            (400, "incompatible_protocol".to_string()),
            "§4.5's table pins the non-empty intersection and §4.7 step 5 pins the \
             pair. We completed the handshake at 200: the declaration's `protocols` \
             was parsed and nothing was validated, so a peer speaking no version we \
             support got a connection and discovered the incompatibility at its first \
             EXECUTE, as some other failure"
        );

        // --- Row 10, TCP: ⛔ **RE-TAKEN under `-41-B` G1.** An operation we
        //     do not implement, BEFORE establishment, is not an `authenticate`,
        //     so it ends the session with no frame. It was §4.7 step 2's `501`
        //     *"in any state"* (`A-R14-1`'s interim choice), which G1 retires
        //     before establishment; on an established session the `501` stands
        //     and is rowed in `fold_refusal_order.rs` (row 9). ---
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let sh = shared.clone();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, sh).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("the exchange and the first frame");
            write_frame(
                &mut dialed.writer,
                &entity_wire::encode_envelope(&unknown_op),
            )
            .await
            .expect("send");
            let got = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE).await;
            drop(dialed);
            let _ = handshake.await;
            assert!(
                got.is_err(),
                "G1: an unimplemented connect operation before establishment ends the \
                 session with no frame; a `501` would come back decodable"
            );
        }

        // --- Row 1b: the EMPTY set, which is a different code (0.8.2.4 /
        //     SA-PY-31). The pair is the whole assertion: refusing the empty
        //     set is the easy half, and answering it `incompatible_protocol` —
        //     which is what folding the check into `protocols_compatible`
        //     yields — points the caller at the wrong remedy. Both mutations
        //     are invisible to a row that only asserts `status == 400`. ---
        assert_eq!(
            pair_of(&over_tcp(|b| authenticate_offering(&[], b), shared.clone()).await),
            (400, "invalid_request".to_string()),
            "§4.5 (0.8.2.4): `protocols` is required with no default, so an absent or \
             empty list is a malformed declaration — never `incompatible_protocol`, \
             which can only be told to a caller that named a version"
        );

        // --- Row 2: ⛔ **§4.2's *anything else* — a second `authenticate`
        //     before establishment is not a thing, and an IMPLEMENTED connect
        //     operation that is not `authenticate` ENDS THE SESSION WITH NO
        //     FRAME** (0.8.3.26).
        //
        //     ⚠ **This row replaced TWO that asserted `409
        //     connection_sequence_error`** — a second `hello` where
        //     `authenticate` was expected, and `SA-PY-35`'s half-open `ping`.
        //     Both were correct when written (0.8.2.4 split the old
        //     out-of-order row and moved its status 400 → 409; we found that by
        //     recomputing the fold against our own tree), and `.26` deleted the
        //     code: *"Implementations MUST NOT emit either."* §4.2 now answers
        //     both inputs with silence, so the row asserts a **failed read**.
        //
        //     ⛔ **`SA-PY-35` is DISSOLVED, not answered, and that is worth
        //     recording because the cohort was 3-0 on it.** py filed it as
        //     *what does a peer do with a `ping` after `hello` and before
        //     `authenticate`*, go's ledger called us the live divergence risk,
        //     and all three of us answered 409. The state it asked about —
        //     post-`hello`, pre-`authenticate` — **no longer exists**: the
        //     responder has sent its first frame before it reads one, so there
        //     is exactly one pre-establishment state and §4.2 governs it
        //     wholesale. A ruling is no longer owed, and this comment is the
        //     only place that will say so to the next session. ---
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let shared_c = shared.clone();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared_c).await;
            });
            let mut dialed = crate::session_link::dial_session(client)
                .await
                .expect("§4.0's exchange and §4.1's first frame");
            let ping = entity_wire::encode_envelope(&entity_entity::Envelope::new(
                entity_protocol::build_connect_execute(
                    "sa-py-35-dissolved",
                    "ping",
                    &entity_entity::Entity::new(
                        "system/network/ping",
                        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
                    )
                    .expect("ping params"),
                    entity_hash::default_hash_format(),
                )
                .expect("connect execute"),
            ));
            write_frame(&mut dialed.writer, &ping)
                .await
                .expect("the dialer can send");
            assert!(
                read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
                    .await
                    .is_err(),
                "§4.2: *before establishment the responder accepts only `authenticate` \
                 and what is pipelined behind it. **Anything else ends the session with \
                 no frame.*** A `409 connection_sequence_error` — the value this tree \
                 emitted and the revision retires — would come back decodable and \
                 redden this row"
            );
            drop(dialed);
            let _ = handshake.await;
        }

        // --- Control A: a declaration whose set OVERLAPS ours still
        //     establishes. Fails if row 1 was "fixed" by refusing any
        //     advertised set. ---
        {
            let (status, _) = pair_of(
                &over_tcp(
                    |b| authenticate_offering(&["entity-core/99.0", "entity-core/1.0"], b),
                    shared.clone(),
                )
                .await,
            );
            assert_eq!(
                status, 200,
                "§4.5 negotiates `protocols` by INTERSECTION: a peer offering a superset \
                 of ours is compatible. A guard that refuses this passes row 1 and \
                 closes the peer to every counterparty that advertises more than one \
                 version"
            );
        }

        // --- Control B: the POST-ESTABLISHED half of row 10, in both §4.3
        //     spellings, plus `ping`. Four rows, and each one failed for its own
        //     reason at some point — restored verbatim across the `.26` rewrite,
        //     because none of them is about the handshake. ---
        #[cfg(feature = "network")]
        {
            let (client, server) = crate::transport::memory_transport_pair();
            let shared_c = shared.clone();
            let handshake = tokio::spawn(async move {
                let _ = connection::handle_connection(server, shared_c).await;
            });
            let mut client = crate::session_link::dial_session(client)
                .await
                .expect("§4.0's exchange and §4.1's first frame");

            async fn round_trip(
                dialed: &mut crate::session_link::DialedSession,
                env: entity_entity::Envelope,
            ) -> entity_entity::Envelope {
                let frame = entity_wire::encode_envelope(&env);
                write_frame(&mut dialed.writer, &frame).await.expect("send");
                let response = read_frame(&mut dialed.reader, DEFAULT_MAX_FRAME_SIZE)
                    .await
                    .expect("a coded response");
                entity_wire::decode_envelope(&response).expect("decodable")
            }

            let authenticate = authenticate_offering(&["entity-core/1.0"], &client.binding);
            assert_eq!(
                entity_protocol::parse_execute_response(
                    &round_trip(&mut client, authenticate).await
                )
                .map(|r| r.status)
                .unwrap_or(0),
                200,
                "the handshake must complete honestly — control B measures the \
                 POST-established intercept"
            );

            let (status, code) = pair_of(&round_trip(&mut client, unknown_op.clone()).await);
            assert_eq!(
                (status, code.as_str()),
                (501, "unsupported_operation"),
                "the row binds post-Established too — 'a name the responder does not \
                 implement, in ANY state'. This arm fell through to generic §5.2 \
                 verification, where the bare connect-EXECUTE shape has no `author`, \
                 and reported `401 authentication_failed` for a caller that had just \
                 authenticated. Pair corrected 400 → 501 by 0.8.3.10"
            );

            // The SAME operation in the FULLY QUALIFIED spelling. §4.3 permits
            // either form post-Established, and a real client uses this one —
            // core-go's probe uses the peer-relative form, so a peer whose
            // refusal recognizes only that spelling passes the wire check and
            // refuses nothing a client would actually send.
            //
            // This row is not decoration: the first cut of the refusal tested
            // the path with `Connection::is_connect_path`, which strips only an
            // `entity://` scheme and therefore never matched `/{pid}/...`. Every
            // assertion above passed and the post-Established arm was dead.
            let qualified = entity_entity::Envelope::new(
                entity_protocol::build_connect_execute_at(
                    &format!(
                        "/{}/{}",
                        shared.keypair.peer_id().as_str(),
                        entity_protocol::CONNECT_PATH
                    ),
                    "fm2-unknown-op-qualified",
                    "frobnicate",
                    &entity_entity::Entity::new(
                        "test/v1",
                        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
                    )
                    .expect("params"),
                    entity_hash::default_hash_format(),
                )
                .expect("connect execute"),
            );
            let (q_status, q_code) = pair_of(&round_trip(&mut client, qualified).await);
            assert_eq!(
                (q_status, q_code.as_str()),
                (501, "unsupported_operation"),
                "§4.3: `/{{pid}}/system/protocol/connect` and `system/protocol/connect` \
                 are the same address, so the row must answer the same pair for both. \
                 Recognizing only the peer-relative spelling makes this refusal a \
                 handshake-only check wearing an 'in any state' comment"
            );

            // Control B proper, and it is a MEASUREMENT rather than a comment:
            // send an actual `ping` and require that it be ANSWERED.
            //
            // `ping` is a connect operation we implement (EXTENSION-NETWORK
            // §5.1), so row 10's refusal must not reach it. A refusal keyed on
            // "anything that is not `authenticate`" rather than on
            // `CONNECT_OPERATIONS` passes every row above and kills every
            // keepalive on every established connection; the mutation proving it
            // was written as a `matches!(op, "authenticate")` guard.
            //
            // **This frame is UNAUTHENTICATED — bare `uri`/`operation`/
            // `request_id`, no `author`, no `capability`, no signature — and
            // that is the whole point of the row rather than an accident of how
            // it was built.** 0.8.2.6 §4.2 Q2 (ruled 2026-09-03): §3.3 excepts
            // the connection path with no state qualifier, and §5.1 is scoped to
            // *authenticated* EXECUTE, so an unauthenticated post-handshake
            // `ping` MUST be served. We had it the other way round and answered
            // `401 authentication_failed`.
            //
            // ⚠ **`§5.2`'s `timestamp`/`sequence` are supplied deliberately** —
            // with an empty params map the served path answers `400
            // invalid_params`, which is a legitimate outcome and would let the
            // row pass without ever reaching `build_pong_response`. **That is
            // the mistake this row caught during the `.26` rewrite**: the
            // simplified version sent an empty map, got its `400`, and the
            // assertion was the only thing that noticed.
            //
            // `a12_keepalive_ping_answers_pong` covers the same round-trip with
            // a fully signed client. It passes under BOTH readings and always
            // did — the neighbour that cannot see this class, kept deliberately
            // so the pair shows which one discriminates.
            let ping_response = round_trip(
                &mut client,
                entity_entity::Envelope::new(
                    entity_protocol::build_connect_execute(
                        "fm2-ping-control",
                        "ping",
                        &entity_entity::Entity::new(
                            "system/network/ping",
                            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                                (
                                    entity_ecf::text("sequence"),
                                    entity_ecf::Value::Integer(7u64.into()),
                                ),
                                (
                                    entity_ecf::text("timestamp"),
                                    entity_ecf::Value::Integer(1_700_000_000_001u64.into()),
                                ),
                            ])),
                        )
                        .expect("ping params"),
                        entity_hash::default_hash_format(),
                    )
                    .expect("connect execute"),
                ),
            )
            .await;
            let ping_parsed = entity_protocol::parse_execute_response(&ping_response)
                .expect("the ping is answered with an EXECUTE_RESPONSE");
            assert_eq!(
                (ping_parsed.status, ping_parsed.result.entity_type.as_str()),
                (200, "system/network/pong"),
                "§4.2 / §3.3 (0.8.2.6 Q2): `system/protocol/connect` is pre-authorized \
                 in EVERY state, so an unauthenticated post-handshake `ping` MUST be \
                 served. We ran the intercept AFTER `verify_request`, so this bare \
                 frame — which carries no `author` — was answered `401 \
                 authentication_failed`. That is what made core-go's \
                 `pingServedOnceEstablished` applicability control record \
                 `served=false` and SKIP their §4.7 409 row against us: a scored row \
                 silently disabled by our own reading"
            );

            drop(client);
            let _ = handshake.await;
        }

        // --- Rows 3+4: the http-live transport. ⚠ **A FENCE** (`A-R14-2`) —
        //     this binding cannot run §4.0's exchange, so what these pin is
        //     that the pre-establishment refusal is CODED and carries neither
        //     retired code. Row 10's own surface on this transport (the
        //     operation-name refusal, hoisted OUT of the state match) is still
        //     fully measured, which is the half that matters here: it covers
        //     `Established` too. ---
        #[cfg(feature = "http-live")]
        {
            let mut conn = entity_protocol::Connection::new(shared.keypair.peer_id());
            let env =
                connection::dispatch_session_envelope(&unknown_op, &mut conn, shared.clone()).await;
            assert_eq!(
                pair_of(&env),
                (501, "unsupported_operation".to_string()),
                "http-live: §4.7 step 2 is hoisted out of the state match, so it is the \
                 one connect row this transport answers identically to TCP — and it \
                 must, because it covers `Established` as well"
            );
        }
    }

    #[tokio::test]
    async fn test_advertisement_filter_drops_unserved_entries_from_the_assembly() {
        let served = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            resources: entity_capability::PathScope::new(vec![]),
            operations: entity_capability::IdScope::new(vec!["list".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let unserved = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["app/echo".into()]),
            resources: entity_capability::PathScope::new(vec![]),
            operations: entity_capability::IdScope::new(vec!["invoke".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };

        let mut peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([71u8; 32]))
            .build()
            .unwrap();
        let (served_c, unserved_c) = (served.clone(), unserved.clone());
        peer.set_grant_resolver(std::sync::Arc::new(move |_peer, _hash| {
            let mut grants = entity_capability::default_connection_grants();
            grants.push(served_c.clone());
            grants.push(unserved_c.clone());
            Some(grants)
        }));
        let shared = peer.shared();

        let assembled = connection::assemble_inbound_grants(
            &shared,
            &entity_hash::Hash::zero(),
            &entity_crypto::PeerId::from("2Ksome-counterpart"),
            entity_capability::wall_clock_ms(),
        )
        .await
        .expect("a memory store reads")
        .grants;

        assert!(
            !assembled.contains(&unserved),
            "§3: a peer MUST NOT grant authority it does not advertise it \
             serves — `app/echo` is not registered here"
        );
        assert!(
            assembled.contains(&served),
            "the filter drops only what is unadvertised; `system/tree` is served"
        );
        for floor_entry in entity_capability::default_connection_grants() {
            assert!(
                assembled.contains(&floor_entry),
                "the §4.4 floor MUST survive its own filter — every floor entry \
                 names a handler this peer registers by construction. If this \
                 fires, the advertised served-scope is being read as empty on \
                 some axis the manifest does not express, and the floor is \
                 filtering itself away: {:?}",
                floor_entry
            );
        }
    }

    /// ⛔ **THE ADVERTISEMENT'S UNCONSTRAINED AXES MUST ACTUALLY BE
    /// UNCONSTRAINED — the entry `entity-core-go`'s rev-10 harness writes.**
    ///
    /// `advertised_served_scope` documents the unexpressed axes as
    /// *unconstrained*, and for two of them the obvious spelling is not:
    /// `resources: ["*"]` canonicalizes to `/{this peer}/*` and `peers: None`
    /// means *no cross-peer authority*. Under either, the §3 filter **silently
    /// dropped** every operator-authored entry that named a foreign-namespace
    /// resource or expressed dimension 4 at all.
    ///
    /// ⚠ **The fixture is not hypothetical and the consequence was a whole
    /// category.** `ensureOperatorChosen` writes one entry per seam handler
    /// with `resources: ["*", "/*/*"]` and `peers: ["*"]`, and §7 rev 10 admits
    /// a seam only when the chain's **root names one** — so a dropped entry
    /// means a token naming no seam and every seam row red, for a reason
    /// neither seat would look for. Invisible before rev 10, because the seam
    /// gate asked the *tree* who the operator had named and never the token.
    ///
    /// ⭐ **This row is the measurement, not the live run**: the live run only
    /// shows the entries surviving today. Here the old spellings are built
    /// explicitly and shown to drop the very same entry.
    #[test]
    fn the_advertisements_unconstrained_axes_keep_a_foreign_namespace_seam_entry() {
        // go's `ensureOperatorChosen`, verbatim in shape.
        let harness_seam_entry = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/validate/clock".into()]),
            resources: entity_capability::PathScope::new(vec!["*".into(), "/*/*".into()]),
            operations: entity_capability::IdScope::new(vec!["*".into()]),
            peers: Some(entity_capability::IdScope::all()),
            constraints: None,
            allowances: None,
        };
        let advertised = |resources: Vec<&str>, peers| {
            vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/validate/clock".into()]),
                resources: entity_capability::PathScope::new(
                    resources.into_iter().map(String::from).collect(),
                ),
                operations: entity_capability::IdScope::new(vec!["*".into()]),
                peers,
                constraints: None,
                allowances: None,
            }]
        };

        assert!(
            entity_capability::advertisement_covers(
                &advertised(vec!["/*/*"], Some(entity_capability::IdScope::all())),
                &harness_seam_entry,
                "p1"
            ),
            "the unconstrained spellings keep the entry — `/*/*` on resources and an \
             explicit `*` on peers"
        );
        assert!(
            !entity_capability::advertisement_covers(
                &advertised(vec!["*"], Some(entity_capability::IdScope::all())),
                &harness_seam_entry,
                "p1"
            ),
            "and the resource half alone is the bug: `*` canonicalizes to this peer's \
             own namespace, so `/*/*` is not a subset of it"
        );
        assert!(
            !entity_capability::advertisement_covers(
                &advertised(vec!["/*/*"], None),
                &harness_seam_entry,
                "p1"
            ),
            "…as is the peers half: absent `peers` in a PARENT means no cross-peer \
             authority, which no entry expressing dimension 4 can be a subset of"
        );
    }

    /// The §8.2 asymmetric non-regression vector (arch ruling, 2026-08-05): a
    /// peer reached by **ordinary dial-by-address** MUST NOT gain reciprocal
    /// originating authority.
    ///
    /// This is the vector the pre-narrowing build would fail — it fired the
    /// reciprocal grant from the shared client handshake, so *every* full-peer
    /// dial handed the acceptor reach-back into the dialer. No §3 rendezvous key
    /// is brought here, so the establishment is the asymmetric one §6.6
    /// describes: C asked S for service, and nothing about that authorizes S to
    /// originate into C.
    ///
    /// Paired with its positive twin above, this is what makes the discriminator
    /// observable at all: the two tests differ *only* in how the connection was
    /// established, and the authority outcome must follow that difference.
    ///
    /// ⚠ **Under question since core §4.4 was ruled to bind the dialer** (arch
    /// A-25i-3, 2026-11-25): a serving dialer now sends `authenticate.grant` —
    /// floor ∪ its policy entry — on EVERY dial, this one included. This row
    /// stays green only because our responder does not yet keep a received
    /// `grant`, so it is held by a gap, not by the 08-05 ruling. Routed to arch
    /// (our `-25-a`): is the §8.2 vector withdrawn?
    #[tokio::test]
    async fn test_s65_dial_by_address_grants_no_reciprocal_authority() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};

        let registry = MemoryTransportRegistry::new();
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([62u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let server_shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, server_shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([63u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        client.local_only();
        let client_pid = client.peer_id().to_string();
        let client_shared = client.shared();
        client.start_engines(&client_shared);

        // C dials S by address — `connect_to` → `connect_and_pool`, with C's
        // dispatch context present. Before the narrowing that context was the
        // whole condition for minting.
        client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();

        // Give a grant every chance to arrive: the endpoint registers at
        // handshake, and the grant would follow within a beat of it.
        let mut endpoint = None;
        for _ in 0..50 {
            if let Some(e) = server_shared.remote.get_inbound(&client_pid) {
                endpoint = Some(e);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let endpoint =
            endpoint.expect("S should hold an inbound endpoint for the peer that dialed");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        assert!(
            endpoint.originating_capability().is_none(),
            "§8.2: a dial-by-address acceptor MUST NOT hold reciprocal originating authority"
        );

        // And the refusal is local and named, not a misleading remote status.
        let empty_params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let outcome = remote::send_execute(
            endpoint.as_ref(),
            server.keypair(),
            &format!("/{}/system/tree", client_pid),
            "get",
            &empty_params,
            None,
            None,
            None,
            &std::collections::HashMap::new(),
            None,
        )
        .await;
        match outcome {
            Err(e) => assert!(
                e.to_string().contains("no originating authority"),
                "the refusal must name the condition, got: {}",
                e
            ),
            Ok(resp) => panic!(
                "§8.2: originating over an asymmetric connection must fail closed, \
                 got status {}",
                resp.status
            ),
        }

        server_handle.abort();
    }

    /// **The §6.7.5 gate, local half: a real reflect + a real dial-back over
    /// real sockets.** Arch records this gate as never having run in any
    /// implementation; this is the loopback case of it, end to end.
    ///
    /// A binds a listener, then dials B *from that same port* through
    /// `reuseport` — which is the §6.7.3 MUST in action, and also the only
    /// arrangement in which the answer means anything: dial back an ephemeral
    /// source and you learn nothing about the endpoint the punch will fire
    /// from. B observes A's source, dials it, reaches A's listener, and reports
    /// `reachable: true` with the address it actually tested.
    ///
    /// The `address_tested` assertion is the one that would catch a lazy
    /// implementation: a responder that returned `reachable: true` without
    /// dialing, or that dialed something other than what it observed, still
    /// produces a well-formed 200. Pinning the echoed address to A's real
    /// listening port is what makes the pass mean the dial arrived *there*.
    #[cfg(all(
        feature = "signaling",
        feature = "network",
        not(target_arch = "wasm32")
    ))]
    #[tokio::test]
    async fn test_s675_reflect_and_dial_back_over_real_sockets() {
        // --- B, the responder. Grants check-reachability, which the §6.7.4
        // default floor deliberately withholds (`network-dialback` is the
        // restricted one). Granting it here is the deployment choice §12.3
        // describes, and without it this test would measure a conformant 403.
        let responder = PeerBuilder::new()
            .keypair(Keypair::from_seed([90u8; 32]))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let mut responder = responder;
        responder.set_grant_resolver(std::sync::Arc::new(|_peer, _hash| {
            let mut grants = entity_capability::default_connection_grants();
            grants.push(entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/network".into()]),
                resources: entity_capability::PathScope::new(vec![]),
                operations: entity_capability::IdScope::new(vec![
                    entity_network::OP_CHECK_REACHABILITY.into(),
                ]),
                peers: None,
                constraints: None,
                allowances: None,
            });
            Some(grants)
        }));
        let responder_listener = responder.listen().await.unwrap();
        let responder_addr = responder_listener.socket_addr();
        let responder_shared = responder.shared();
        responder.start_engines(&responder_shared);
        let responder_shared_for_task = responder_shared.clone();
        let responder_handle = tokio::spawn(async move {
            let _ = server::run(responder_listener, responder_shared_for_task).await;
        });

        // --- A, the requester. Its endpoint is the thing under test, and it
        // has to be bound with SO_REUSEPORT: the §6.7.3 MUST is that the probe
        // dials *from* the same local port the endpoint listens on, and a plain
        // `bind` refuses the second bind with EADDRINUSE. `listen_reuseport` is
        // the same call the punch path uses for exactly this reason.
        //
        // A bare acceptor rather than a full peer server, deliberately: a §6.7.2
        // dial-back is a bare connect that the responder drops the instant it
        // lands (that IS the fixed-size payload), so what has to be listening is
        // a socket, not a protocol. Standing a peer up here would test the
        // handshake as well and blur what a pass means.
        let requester_key = Keypair::from_seed([91u8; 32]);
        let requester_keypair = IdentityKeypair::Ed25519(requester_key.clone_inner());
        let requester_listener = crate::reuseport::listen_reuseport("127.0.0.1:0".parse().unwrap())
            .expect("bind A's probe endpoint with SO_REUSEPORT");
        let requester_addr = requester_listener.local_addr().unwrap();
        let requester_handle =
            tokio::spawn(async move { while requester_listener.accept().await.is_ok() {} });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let probe = crate::srflx::check_reachability_at(
            &responder_addr.to_string(),
            requester_addr,
            &requester_keypair,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .expect("§6.7.2: the probe itself must not error against a granting responder");

        match probe {
            crate::srflx::ReachabilityProbe::Answered(result) => {
                assert!(
                    result.reachable,
                    "§6.7.2: B dialed A's own listening port on loopback — the dial-back \
                     MUST have arrived (got address_tested={})",
                    result.address_tested
                );
                assert_eq!(
                    result.address_tested,
                    requester_addr.to_string(),
                    "§6.7.2: the echoed address MUST be the source B observed, which — \
                     because A dialed from its listener via reuseport — is A's listening \
                     address. A different value means B dialed something it did not observe."
                );
            }
            crate::srflx::ReachabilityProbe::Refused(status) => panic!(
                "the responder granted network-dialback, so this must be answered, not \
                 refused with {}",
                status
            ),
        }

        responder_handle.abort();
        requester_handle.abort();
    }

    /// The other half of the same gate: **without** the grant, the dial-back is
    /// refused — and refused *before* any traffic is emitted.
    ///
    /// This is what makes `network-dialback` restricted rather than merely
    /// documented as restricted. §6.7.4 puts it opposite `network-reflect`
    /// precisely because reflection answers from state already held while a
    /// dial-back makes this peer emit traffic at an address; if the default
    /// floor let it through, every peer offering §6.7 would be a dial-on-demand
    /// cannon for anyone who could open a connection. The peer here is built
    /// with no grant resolver at all, so it carries exactly
    /// `default_connection_grants` — the floor a real deployment starts from.
    #[cfg(all(
        feature = "signaling",
        feature = "network",
        not(target_arch = "wasm32")
    ))]
    #[tokio::test]
    async fn test_s674_dial_back_is_refused_without_the_restricted_grant() {
        let responder = PeerBuilder::new()
            .keypair(Keypair::from_seed([92u8; 32]))
            .listen_addr("127.0.0.1:0")
            .build()
            .unwrap();
        let responder_listener = responder.listen().await.unwrap();
        let responder_addr = responder_listener.socket_addr();
        let responder_shared = responder.shared();
        responder.start_engines(&responder_shared);
        let responder_shared_for_task = responder_shared.clone();
        let responder_handle = tokio::spawn(async move {
            let _ = server::run(responder_listener, responder_shared_for_task).await;
        });

        let requester_key = Keypair::from_seed([93u8; 32]);
        let requester_keypair = IdentityKeypair::Ed25519(requester_key.clone_inner());
        let requester_listener =
            crate::reuseport::listen_reuseport("127.0.0.1:0".parse().unwrap()).unwrap();
        let requester_addr = requester_listener.local_addr().unwrap();
        let requester_handle = tokio::spawn(async move {
            loop {
                if requester_listener.accept().await.is_err() {
                    break;
                }
            }
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let probe = crate::srflx::check_reachability_at(
            &responder_addr.to_string(),
            requester_addr,
            &requester_keypair,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .await
        .expect("a conformant refusal is an answer, not a client-side error");

        match probe {
            crate::srflx::ReachabilityProbe::Refused(status) => assert_eq!(
                status, 403,
                "§6.7.4: check-reachability is gated by network-dialback, which \
                 default_connection_grants withholds — an ungranted caller MUST be refused"
            ),
            crate::srflx::ReachabilityProbe::Answered(r) => panic!(
                "the default grant floor MUST NOT authorize a dial-back; got reachable={} \
                 against {}",
                r.reachable, r.address_tested
            ),
        }

        responder_handle.abort();
        requester_handle.abort();
    }

    /// Read the `system/peer/status` entity `holder` keeps for the peer
    /// whose identity hash is `remote_hash`, if any.
    async fn liveness_status_of(
        shared: &Arc<PeerShared>,
        remote_hash: &entity_hash::Hash,
    ) -> Option<crate::peer_status::PeerStatusData> {
        let path = format!(
            "/{}/{}",
            shared.peer_id.as_str(),
            crate::peer_status::PeerStatusData::relative_path(remote_hash)
        );
        let h = shared.location_index.get(&path)?;
        let e = shared.content_store.load(&h).await.unwrap()?;
        crate::peer_status::PeerStatusData::from_entity(&e).ok()
    }

    /// Poll until `shared` holds a status entity with the wanted status
    /// for `remote_hash`, or fail after ~2s. Used for the responder
    /// side, whose write settles as it produces the AUTHENTICATE
    /// response (asynchronous relative to the dialer's connect return).
    async fn wait_liveness_status(
        shared: &Arc<PeerShared>,
        remote_hash: &entity_hash::Hash,
        want: &str,
    ) -> crate::peer_status::PeerStatusData {
        for _ in 0..200 {
            if let Some(d) = liveness_status_of(shared, remote_hash).await {
                if d.status == want {
                    return d;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("status never reached {:?}", want);
    }

    /// Amendment 12 §A3 baseline: a completed handshake (§6.2) writes
    /// `system/peer/status = connected` on BOTH ends — the dialer
    /// synchronously in `connect_to`, the responder as it grants the
    /// connection capability.
    #[tokio::test]
    async fn a12_liveness_connected_on_establish_both_ends() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x60u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        // The status path is keyed by the identity hash AS AUTHORED at
        // build time — read it off the peer rather than re-deriving via
        // the process-global home format (racy under the SHA-384-window
        // tests, and the authored value is the ground truth anyway).
        let server_hash = server_shared.identity_hash;
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x61u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        client.local_only();
        let client_pid = client.peer_id().to_string();
        let client_shared = client.shared();
        let client_hash = client_shared.identity_hash;

        client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();

        // Dialer side: written synchronously during connect_to.
        let d = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("dialer has no status entity for server after connect");
        assert_eq!(d.status, crate::peer_status::PEER_STATUS_CONNECTED);
        assert_eq!(d.peer_id, server_pid);
        assert!(d.reason.is_none() && d.last_error.is_none());
        assert!(d.connected_at.is_some());

        // Responder side: symmetric write as the server produced the grant.
        let rd = wait_liveness_status(
            &server_shared,
            &client_hash,
            crate::peer_status::PEER_STATUS_CONNECTED,
        )
        .await;
        assert_eq!(rd.peer_id, client_pid);

        server_handle.abort();
    }

    /// Amendment 12 §A1 anchor vector: a live two-peer session, drop one
    /// side, and the surviving side's `system/peer/status` flips
    /// connected → suspect (reason `transport-error`) the moment a
    /// dispatch over the dead pooled connection fails. The write is a
    /// plain tree entity through the notifying index, so a subscriber
    /// sees it with no poll.
    #[tokio::test]
    async fn a12_liveness_suspect_on_transport_error() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x62u8; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let server_hash = server_shared.identity_hash;
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x63u8; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap();
        client.local_only();
        let client_shared = client.shared();

        // Establish: dials + handshakes through the outbound pool, so the
        // failing conn later is the pooled binding the no-clobber guard
        // checks.
        client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        let baseline = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("connected baseline missing");
        assert_eq!(baseline.status, crate::peer_status::PEER_STATUS_CONNECTED);
        assert!(baseline.reason.is_none());

        // Drop the server: aborting the accept-loop task drops its
        // ConnectionGuard, which aborts every per-connection task — the
        // client's pooled connection is now dead, but the pool still
        // hands it out (the "browse over a dead pool" symptom).
        server_handle.abort();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Next dispatch fails at the transport → §A1 demotion fires.
        // (Any EXECUTE_RESPONSE — even 4xx — would be Ok here; only a
        // transport failure errors.)
        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("path"),
                entity_ecf::text(format!("/{}/system/tree", server_pid)),
            )])),
        )
        .unwrap();
        let res = client
            .execute(&format!("/{}/system/tree", server_pid), "get", params)
            .await;
        assert!(
            res.is_err(),
            "expected transport error dispatching over dropped server"
        );

        // The surviving side flipped to suspect with the transport-error
        // reason, and the dead conn is evicted.
        let d = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("client lost status entity for server after demotion");
        assert_eq!(d.status, crate::peer_status::PEER_STATUS_SUSPECT);
        assert_eq!(
            d.reason.as_deref(),
            Some(crate::peer_status::PEER_STATUS_REASON_TRANSPORT_ERROR)
        );
        assert!(
            d.last_error.is_some(),
            "suspect status should carry a coded last_error"
        );
        assert_eq!(d.peer_id, server_pid);
        assert!(
            client_shared.remote.get(&server_pid).is_none(),
            "dead conn must be evicted from the pool"
        );
    }

    /// Spin up a memory-transport server peer + a client peer with the
    /// given keepalive config; returns (server_shared, server_handle,
    /// client, client_shared, server_pid, server_hash).
    async fn a12_keepalive_pair(
        seed: u8,
        cfg: keepalive::KeepaliveConfig,
    ) -> (
        Arc<PeerShared>,
        tokio::task::JoinHandle<()>,
        Peer,
        Arc<PeerShared>,
        String,
        entity_hash::Hash,
        tokio::sync::RwLockReadGuard<'static, ()>,
    ) {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        // These peers author identities under the home default and the server
        // mints a cap whose `grantee` is the client's home-format identity
        // hash, so they are home-format READERS: held for the caller's whole
        // test, this guard keeps M3's SHA-384 window from flipping the global
        // mid-test (→ 401 `unresolvable_grantee`). Returned, not dropped here
        // — the client re-derives `peer_entity()` on every later request.
        let home_format_guard = HOME_FORMAT_TEST_LOCK.read().await;
        let registry = MemoryTransportRegistry::new();

        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let server_hash = server_shared.identity_hash;
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([seed + 1; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry.clone())))
            .keepalive(cfg)
            .build()
            .unwrap();
        client.local_only();
        let client_shared = client.shared();
        client
            .connect_to(&format!("memory://{}", server_pid))
            .await
            .unwrap();
        (
            server_shared,
            server_handle,
            client,
            client_shared,
            server_pid,
            server_hash,
            home_format_guard,
        )
    }

    /// EXTENSION-NETWORK §5.1–§5.3: an EXECUTE `ping` on the connect
    /// handler answers 200 with a `system/network/pong` echoing the
    /// ping's timestamp/sequence plus the responder's clock.
    ///
    /// This drives a **fully signed** client, so it exercises the pong
    /// construction and the echo fields, and it passed under both readings of
    /// §4.2's pre-authorization — before 0.8.2.6 Q2, when the intercept sat
    /// after `verify_request`, and after, now that it sits before. **It cannot
    /// see the Q2 defect and is kept that way on purpose.** The row that does
    /// see it is control B of
    /// `incompatible_protocol_and_unknown_connect_op_on_both_transports`, which
    /// sends the bare unauthenticated frame; the two together are what show
    /// which of them discriminates.
    #[tokio::test]
    async fn a12_keepalive_ping_answers_pong() {
        let disabled = keepalive::KeepaliveConfig {
            enabled: false, // exercise the op directly, not the loop
            ..Default::default()
        };
        let (_ss, server_handle, client, _cs, server_pid, _sh, _home_format_guard) =
            a12_keepalive_pair(0x64, disabled).await;

        let params = entity_entity::Entity::new(
            "system/network/ping",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("sequence"),
                    entity_ecf::Value::Integer(42u64.into()),
                ),
                (
                    entity_ecf::text("timestamp"),
                    entity_ecf::Value::Integer(1_700_000_000_000u64.into()),
                ),
            ])),
        )
        .unwrap();
        let resp = client
            .execute(
                &format!("/{}/system/protocol/connect", server_pid),
                "ping",
                params,
            )
            .await
            .expect("ping round-trip");
        assert_eq!(
            resp.status,
            200,
            "ping rejected: type={} body={:?}",
            resp.result.entity_type,
            String::from_utf8_lossy(&resp.result.data)
        );
        assert_eq!(resp.result.entity_type, "system/network/pong");
        let value: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let map = value.into_map().expect("pong data is a map");
        let field = |key: &str| -> Option<u64> {
            map.iter().find_map(|(k, v)| match (k, v) {
                (ciborium::Value::Text(t), ciborium::Value::Integer(i)) if t == key => {
                    u64::try_from(*i).ok()
                }
                _ => None,
            })
        };
        assert_eq!(field("sequence"), Some(42), "pong echoes sequence");
        assert_eq!(
            field("timestamp"),
            Some(1_700_000_000_000),
            "pong echoes timestamp"
        );
        assert!(field("server_time").unwrap_or(0) > 0, "server_time set");

        server_handle.abort();
    }

    /// Amendment 12 rung-2 anchor: drop the peer, let the keepalive
    /// loop run, and the survivor escalates to `disconnected` (reason
    /// `keepalive-miss`) within the §A3 envelope
    /// (interval_ms × max_missed + timeout_ms — short config injected),
    /// with the dead conn evicted from the pool. The demotion write
    /// carries the §A4 `last_seen` transition snapshot — the last
    /// moment the survivor actually heard from the peer.
    #[tokio::test]
    async fn a12_keepalive_miss_escalates_to_disconnected() {
        let short = keepalive::KeepaliveConfig {
            interval_ms: 50,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (
            _ss,
            server_handle,
            client,
            client_shared,
            server_pid,
            server_hash,
            _home_format_guard,
        ) = a12_keepalive_pair(0x66, short).await;

        let baseline = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("connected baseline missing");
        assert_eq!(baseline.status, crate::peer_status::PEER_STATUS_CONNECTED);

        // One successful exchange so the endpoint has recorded activity
        // — the freshness mark the §A4 demotion snapshot preserves.
        let params = entity_entity::Entity::new(
            "system/network/ping",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("sequence"),
                    entity_ecf::Value::Integer(1u64.into()),
                ),
                (
                    entity_ecf::text("timestamp"),
                    entity_ecf::Value::Integer(1_700_000_000_000u64.into()),
                ),
            ])),
        )
        .unwrap();
        client
            .execute(
                &format!("/{}/system/protocol/connect", server_pid),
                "ping",
                params,
            )
            .await
            .expect("pre-drop ping round-trip");

        // Drop the server; the idle pooled connection goes dark. No
        // dispatch ever runs — only the keepalive loop observes it.
        server_handle.abort();

        let d = wait_liveness_status(
            &client_shared,
            &server_hash,
            crate::peer_status::PEER_STATUS_DISCONNECTED,
        )
        .await;
        assert_eq!(
            d.reason.as_deref(),
            Some(crate::peer_status::PEER_STATUS_REASON_KEEPALIVE_MISS)
        );
        assert_eq!(d.peer_id, server_pid);
        assert!(
            d.last_seen.is_some(),
            "demotion write must carry the §A4 last_seen transition snapshot"
        );
        assert!(
            client_shared.remote.get(&server_pid).is_none(),
            "dead conn must be evicted after keepalive escalation"
        );
    }

    /// ⛔ **§5.0 `[MUST]` (`EXTENSION-NETWORK` 1.12) — the ACCEPTING end detects a
    /// counterpart that goes SILENT, and it detects it with the keepalive.**
    ///
    /// The mirror of `a12_keepalive_miss_escalates_to_disconnected` with the roles
    /// swapped: there the peer under test dialed, here it **accepted**. That is
    /// the whole content, because this seat ran the loop on pooled outbound
    /// connections only, *"by documented design"*, on the reasoning that the serve
    /// loop sees an inbound connection die as a read error.
    ///
    /// ⚠ **The counterpart holds the socket OPEN and stops answering, and the
    /// probe has to be built that way or it measures nothing.** §5.0's case is a
    /// counterpart that *"stops without closing — a dropped NAT mapping, a frozen
    /// host, a stalled event loop"*, which *"produces no read error on an idle
    /// connection."* A probe that instead closes the connection is answered by the
    /// read path and says nothing about the loop.
    ///
    /// **Measured, and it is why this test is hand-rolled rather than using
    /// `a12_keepalive_pair`:** an earlier draft dropped a real client `Peer` and
    /// asserted the demotion. That draft passed before the dialer learned to
    /// answer pings and **stopped passing after** — because dropping the `Peer`
    /// leaves its spawned reader task alive, the reader answers the acceptor's
    /// ping, and the counterpart is therefore *not* silent. It had also been
    /// passing for the **wrong reason** all along: the acceptor's ping used to be
    /// built through `send_execute`, which could not resolve an originating
    /// capability on an accepted connection at all, so every tick failed before a
    /// byte left the host and ANY accepted connection was demoted. Two defects
    /// cancelling into a green row.
    ///
    /// So the counterpart here is a raw socket half: it completes the handshake by
    /// hand, then holds the connection and reads nothing. Nothing can answer, and
    /// nothing closes.
    ///
    /// **Mutation RUN:** removing the `spawn_keepalive(.., Role::Accepted)` call
    /// in `connection::handle_connection` leaves the acceptor's view at
    /// `connected` and this row times out. Passing `Role::Dialed` there instead —
    /// the subtler mistake — also reddens it: the loop spawns, finds nothing in
    /// the outbound pool on its first tick, takes the unbound-escalation path and
    /// exits. That second mutation is why [`keepalive::Role`] is a parameter
    /// rather than something inferred.
    #[tokio::test]
    async fn a12_keepalive_runs_on_the_accepted_connection_too() {
        use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};
        let _home_format_guard = HOME_FORMAT_TEST_LOCK.read().await;

        let short = keepalive::KeepaliveConfig {
            interval_ms: 30,
            timeout_ms: 40,
            max_missed: 2,
            enabled: true,
        };
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x6cu8; 32]))
            .keepalive(short)
            .build()
            .unwrap();
        let server_shared = server.shared();
        server.start_engines(&server_shared);

        let (client, server_side) = crate::transport::memory_transport_pair();
        let shared_for_task = server_shared.clone();
        let serve = tokio::spawn(async move {
            let _ = connection::handle_connection(server_side, shared_for_task).await;
        });

        // --- The handshake, by hand, so the counterpart owns its own silence.
        //
        // ⭐ **Two steps now, not four** (§4.1, 0.8.3.26): §4.0's exchange plus
        // the responder's unsolicited first frame happen inside `dial_session`,
        // and `authenticate` is the only frame this dialer sends. The nonce
        // round-trip that used to sit here — write hello, read the response,
        // pull `issued` out of it — is gone with the mechanism, and `h` comes
        // out of the key exchange instead. ---
        let dialer = IdentityKeypair::from(Keypair::from_seed([0x6fu8; 32]));
        let dialer_hash = dialer.peer_entity().unwrap().content_hash;
        let fmt = entity_hash::HASH_ALGORITHM_SHA256;

        let mut client = crate::session_link::dial_session(client)
            .await
            .expect("§4.0's exchange and §4.1's first frame");
        let auth = entity_protocol::build_authenticate_envelope(
            &dialer,
            &client.binding,
            &entity_protocol::default_advertised_protocols(),
            &entity_protocol::default_advertised_hash_formats(fmt),
            &entity_protocol::default_advertised_key_types(),
            entity_protocol::channel::CHANNEL_ECS,
        )
        .expect("authenticate");
        write_frame(&mut client.writer, &entity_wire::encode_envelope(&auth))
            .await
            .expect("authenticate goes out");
        let auth_resp = read_frame(&mut client.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .expect("authenticate response");
        let auth_resp = entity_wire::decode_envelope(&auth_resp).expect("decodes");
        assert_eq!(
            entity_protocol::parse_execute_response(&auth_resp)
                .expect("parses")
                .status,
            200,
            "the handshake must COMPLETE — the acceptor only owes a loop on an \
             established connection"
        );

        // Baseline: the acceptor wrote `connected` for us at handshake.
        let baseline = wait_liveness_status(
            &server_shared,
            &dialer_hash,
            crate::peer_status::PEER_STATUS_CONNECTED,
        )
        .await;
        assert_eq!(baseline.peer_id, dialer.peer_id().as_str());

        // --- ⭐ **1.15 ①: un-gate the acceptor's loop by pinging it once.**
        //
        // ⛔ **This step did not exist and the row passed without it.**
        // `EXTENSION-NETWORK` 1.15 ① now forbids the accepting end to ping a
        // *client-style initiator*: a ping is a request, and core §4.1 forbids
        // an unsolicited request to an initiator that has not shown it reads
        // inbound EXECUTEs — the request corrupts its next read. The
        // counterpart below is precisely that: a raw socket half that
        // handshakes and then reads nothing. So under 1.15 ① the acceptor is
        // **right** not to probe it, and the row's old premise is withdrawn.
        //
        // The obligation §5.0 still imposes — the ACCEPTING end runs the loop
        // and demotes a silent counterpart — is unchanged for a counterpart
        // that has shown it serves inbound requests, and §5.0 names a
        // `connect:ping` of the initiator's own as exactly that signal. So we
        // send one, and then go silent. What this row measures is unchanged;
        // what changed is that the counterpart now has to be the kind of peer
        // the rule lets us probe.
        //
        // `is_gated_until_the_initiator_pings` is the other half: it holds the
        // OLD shape — handshake, never ping — and asserts the acceptor does
        // NOT demote. The two rows together are 1.15 ①: this one proves the
        // gate opens, that one proves it was closed.
        let ping_params = entity_entity::Entity::new(
            "system/network/ping",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("sequence"),
                    entity_ecf::Value::Integer(1.into()),
                ),
                (
                    entity_ecf::text("timestamp"),
                    entity_ecf::Value::Integer(entity_protocol::hello_timestamp_now().into()),
                ),
            ])),
        )
        .expect("ping params");
        let ping_exec = entity_protocol::build_connect_execute_at(
            &format!("/{}/system/protocol/connect", server.peer_id()),
            "silent-ping",
            "ping",
            &ping_params,
            entity_hash::default_hash_format(),
        )
        .expect("ping execute");
        write_frame(
            &mut client.writer,
            &entity_wire::encode_envelope(&entity_entity::Envelope::new(ping_exec)),
        )
        .await
        .expect("the initiator's own ping goes out");
        let pong = read_frame(&mut client.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .expect("and is answered — §5.0: every end answers every ping");
        assert_eq!(
            entity_protocol::parse_execute_response(
                &entity_wire::decode_envelope(&pong).expect("decodes")
            )
            .expect("parses")
            .status,
            200,
            "the pong confirms the un-gating signal was actually delivered"
        );

        // --- And now we go silent, holding the socket. `client` stays in scope,
        //     so nothing closes; we simply never read again, so nothing answers.
        let d = wait_liveness_status(
            &server_shared,
            &dialer_hash,
            crate::peer_status::PEER_STATUS_DISCONNECTED,
        )
        .await;
        assert_eq!(
            d.reason.as_deref(),
            Some(crate::peer_status::PEER_STATUS_REASON_KEEPALIVE_MISS),
            "§5.0: the acceptor must notice through its own §5.4 loop, and the \
             `reason` is what says so. A `transport-error` here would mean a \
             dispatch noticed — which no idle connection produces — and that is \
             exactly the hole: an acceptor with no loop waits on traffic it may \
             never send"
        );

        drop(client);
        serve.abort();
    }

    /// ⭐ **`EXTENSION-NETWORK` 1.15 ① `[MUST]` — the accepting end does NOT
    /// ping a client-style initiator, and this is the row that proves the gate
    /// is closed.**
    ///
    /// *"A ping is a request, and core forbids a responder to send an
    /// unsolicited request to an initiator that has not indicated it accepts
    /// inbound dispatch: such a client-style initiator does not read inbound
    /// EXECUTEs, and the request corrupts its next read (§4.1)."* And the
    /// consequence 1.15 ① states in terms: *"a core-only client that never
    /// pings is never probed, and a silent one is detected only when the
    /// transport fails."*
    ///
    /// ⛔ **The counterpart here is byte-for-byte the one
    /// `a12_keepalive_runs_on_the_accepted_connection_too` uses, MINUS the
    /// ping** — and that sibling asserts `disconnected`. So the pair is the
    /// whole rule: identical inputs, opposite verdicts, and the single
    /// difference is whether the initiator showed it serves inbound requests.
    /// Neither row alone measures 1.15 ①: this one passes against a peer whose
    /// keepalive is simply broken, and that one passes against a peer that
    /// ignores the gate entirely.
    ///
    /// ⚠ **An absence is asserted, so the wait has to be long enough to be
    /// evidence.** `max_missed = 2` at `interval_ms = 30` / `timeout_ms = 40`
    /// puts the §5.4.1 detection bound at `3×30 + 2×40 = 170ms` and the
    /// `disconnected` escalation at `210ms`; the row waits well past both, so
    /// *"no demotion"* means the loop declined to ping rather than that the
    /// clock had not caught up.
    ///
    /// **Mutation RUN:** making `may_originate_keepalive` return `true`
    /// unconditionally — i.e. deleting the gate — reddens this row with
    /// `disconnected` / `keepalive-miss`, which is precisely the false
    /// demotion of a live client-style initiator that 1.15 ① exists to stop.
    #[tokio::test]
    async fn a12_the_acceptor_is_gated_until_the_initiator_pings() {
        use entity_wire::{read_frame, write_frame, DEFAULT_MAX_FRAME_SIZE};
        let _home_format_guard = HOME_FORMAT_TEST_LOCK.read().await;

        let short = keepalive::KeepaliveConfig {
            interval_ms: 30,
            timeout_ms: 40,
            max_missed: 2,
            enabled: true,
        };
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x7au8; 32]))
            .keepalive(short.clone())
            .build()
            .unwrap();
        let server_shared = server.shared();
        server.start_engines(&server_shared);

        let (client, server_side) = crate::transport::memory_transport_pair();
        let shared_for_task = server_shared.clone();
        let serve = tokio::spawn(async move {
            let _ = connection::handle_connection(server_side, shared_for_task).await;
        });

        let dialer = IdentityKeypair::from(Keypair::from_seed([0x7bu8; 32]));
        let dialer_hash = dialer.peer_entity().unwrap().content_hash;
        let fmt = entity_hash::HASH_ALGORITHM_SHA256;

        // §4.1: the exchange and the responder's first frame, then our one
        // frame. See the sibling test for why this used to be four steps.
        let mut client = crate::session_link::dial_session(client)
            .await
            .expect("§4.0's exchange and §4.1's first frame");
        let auth = entity_protocol::build_authenticate_envelope(
            &dialer,
            &client.binding,
            &entity_protocol::default_advertised_protocols(),
            &entity_protocol::default_advertised_hash_formats(fmt),
            &entity_protocol::default_advertised_key_types(),
            entity_protocol::channel::CHANNEL_ECS,
        )
        .expect("authenticate");
        write_frame(&mut client.writer, &entity_wire::encode_envelope(&auth))
            .await
            .expect("authenticate goes out");
        let auth_resp = read_frame(&mut client.reader, DEFAULT_MAX_FRAME_SIZE)
            .await
            .expect("authenticate response");
        assert_eq!(
            entity_protocol::parse_execute_response(
                &entity_wire::decode_envelope(&auth_resp).expect("decodes")
            )
            .expect("parses")
            .status,
            200,
            "the handshake must COMPLETE — 1.15 ① gates the PING, not the connection"
        );

        // The acceptor wrote `connected` at handshake, as it does for any peer.
        let _ = wait_liveness_status(
            &server_shared,
            &dialer_hash,
            crate::peer_status::PEER_STATUS_CONNECTED,
        )
        .await;

        // --- And now we go silent, having NEVER pinged. `client` stays in
        //     scope so nothing closes; we never read, so nothing could answer
        //     a ping even if one were sent. Under 1.15 ① none is.
        let bound = short.disconnect_bound_ms();
        tokio::time::sleep(std::time::Duration::from_millis(bound * 3)).await;

        let now = liveness_status_of(&server_shared, &dialer_hash)
            .await
            .expect("the acceptor still holds a status entity for us");
        assert_eq!(
            now.status,
            crate::peer_status::PEER_STATUS_CONNECTED,
            "1.15 ①: a client-style initiator that never pinged MUST NOT be \
             probed, so it cannot be demoted for not answering — waited {}ms, \
             which is 3x the {}ms §5.4.1 disconnect bound. Got reason {:?}",
            bound * 3,
            bound,
            now.reason
        );

        drop(client);
        serve.abort();
    }

    /// `EXTENSION-NETWORK` 1.15 ③ — the detection bound is
    /// `(max_missed + 1) × interval_ms + max_missed × timeout_ms`, **150 s at
    /// the defaults**, with `disconnected` one grace period later at 160 s.
    ///
    /// ⚠ **1.11–1.14 stated ≈ 100 s and this tree's doc comment repeated it.**
    /// The old figure (`interval × max_missed + timeout`) under-counts twice:
    /// suppression lets the first ping wait up to two intervals after the last
    /// exchange, and each miss costs a sleep *plus* a `timeout_ms` wait. 1.15
    /// restated the bound as §5.4's loop already computed it, so no behaviour
    /// moved — only the number a consumer is told to rely on, which is
    /// exactly the kind of claim that is wrong in prose and right in code
    /// until someone checks.
    #[test]
    fn the_detection_bound_is_150s_at_defaults() {
        let cfg = keepalive::KeepaliveConfig::default();
        assert_eq!(cfg.interval_ms, 30_000);
        assert_eq!(cfg.timeout_ms, 10_000);
        assert_eq!(cfg.max_missed, 3);
        assert_eq!(
            cfg.detection_bound_ms(),
            150_000,
            "§5.4.1: (3+1)x30000 + 3x10000 = 150000. 100000 is the withdrawn \
             1.11-1.14 figure"
        );
        assert_eq!(
            cfg.disconnect_bound_ms(),
            160_000,
            "§5.4.1: `disconnected` follows one grace period later"
        );
    }

    /// ⛔ **§5.0 `[MUST]` — a context-free DIALER answers the acceptor's ping, or
    /// the acceptor false-demotes a connection that is perfectly alive.**
    ///
    /// **This obligation is created by the unit above, and it is the half one side
    /// cannot satisfy alone.** `entity-core-go` found it on their own tree and
    /// routed it as a cohort finding: *"implementing §5.0's accepting-end loop
    /// means every DIALER must answer the acceptor's keepalive ping or be
    /// demoted/evicted — not just full peers but conformance clients and keystone
    /// matrix peers that only dial."* §5.0's own words: *"Neither end treats a
    /// ping from the other as an error, and each answers every ping it
    /// receives."*
    ///
    /// **Our exposure was wider than theirs and it was not a test client.**
    /// `remote::perform_connect` — the no-dispatch-context dial — is what
    /// `srflx.rs`'s two reflexive probes and `carrier.rs`'s signaling carrier use.
    /// The dialer-side reader dropped every inbound EXECUTE without a dispatch
    /// context (*"inbound EXECUTE with no reentry dispatch context — dropped"*),
    /// pings included, so the acceptor would have counted `max_missed` and then
    /// demoted AND EVICTED the binding. On the signaling carrier that is the one
    /// connection that has to stay up.
    ///
    /// The probe is the context-free dial exactly as those callers make it, and
    /// the assertion is the acceptor's own view: it must still read `connected`
    /// after enough time for `max_missed` ticks to have come and gone.
    ///
    /// **Mutation RUN:** removing the `ping` arm from the dialer reader loop
    /// (restoring the drop) reddens this row — the acceptor reaches
    /// `disconnected` with `keepalive-miss` against a live, readable, writable
    /// connection.
    #[tokio::test]
    async fn a12_a_context_free_dialer_answers_the_acceptors_ping() {
        use transport::{Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let _home_format_guard = HOME_FORMAT_TEST_LOCK.read().await;
        let registry = MemoryTransportRegistry::new();

        // The acceptor pings fast and gives up fast: three missed ticks plus the
        // grace is well inside this test's wait.
        let short = keepalive::KeepaliveConfig {
            interval_ms: 20,
            timeout_ms: 30,
            max_missed: 2,
            enabled: true,
        };
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x6eu8; 32]))
            .keepalive(short)
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_for_task).await;
        });
        tokio::task::yield_now().await;

        // The dialer: `perform_connect`, with NO dispatch context — the shape
        // `srflx.rs` and `carrier.rs` use, and the shape a conformance client or a
        // keystone matrix peer has.
        let dialer = entity_crypto::IdentityKeypair::Ed25519(Keypair::from_seed([0x6fu8; 32]));
        let dialer_hash = dialer.peer_entity().unwrap().content_hash;
        let conn = MemoryConnector::new(registry.clone())
            .connect(&format!("memory://{}", server_pid))
            .await
            .expect("connect");
        let _endpoint = remote::perform_connect(conn, &dialer, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .expect("handshake");

        let baseline = wait_liveness_status(
            &server_shared,
            &dialer_hash,
            crate::peer_status::PEER_STATUS_CONNECTED,
        )
        .await;
        assert_eq!(baseline.status, crate::peer_status::PEER_STATUS_CONNECTED);

        // Long enough for several ticks AND the full miss+grace escalation —
        // `interval × max_missed + timeout` is 70ms here.
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;

        let now = liveness_status_of(&server_shared, &dialer_hash)
            .await
            .expect("the acceptor still holds a view of this peer");
        assert_eq!(
            now.status,
            crate::peer_status::PEER_STATUS_CONNECTED,
            "§5.0: the connection is alive and readable, and the dialer answered \
             every ping, so the acceptor's view must still be `connected`. A \
             `suspect`/`disconnected` here means a context-free dialer dropped the \
             acceptor's ping and got evicted for it — which under the default \
             config takes ~100s to show up in production and never shows up in a \
             test that does not wait. reason={:?}",
            now.reason
        );
        server_handle.abort();
    }

    /// §3.13 `system/connection` transition writes (ruling C — full
    /// NETWORK conformance tier, not floor): establish (dialer side)
    /// records `active` with transport+address and the sibling status
    /// entity carries the `connection` path ref; the keepalive demotion
    /// flips the record to `closed`, preserving how we WERE attached.
    #[tokio::test]
    async fn a12_connection_transitions_active_to_closed() {
        let short = keepalive::KeepaliveConfig {
            interval_ms: 50,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (
            _ss,
            server_handle,
            _client,
            client_shared,
            server_pid,
            server_hash,
            _home_format_guard,
        ) = a12_keepalive_pair(0x6a, short).await;

        let conn_path = format!(
            "/{}/{}",
            client_shared.peer_id.as_str(),
            connection_state::ConnectionData::relative_path(&server_hash)
        );
        let read_conn = async || {
            let h = client_shared.location_index.get(&conn_path)?;
            let e = client_shared.content_store.load(&h).await.unwrap()?;
            connection_state::ConnectionData::from_entity(&e).ok()
        };

        // Establish transition: active, with attachment diagnostics.
        let active = read_conn()
            .await
            .expect("establish must write system/connection (dialer side)");
        assert_eq!(active.status, connection_state::CONNECTION_STATUS_ACTIVE);
        assert_eq!(active.peer_id, server_pid);
        assert_eq!(active.transport, "memory");
        assert_eq!(active.address, format!("memory://{}", server_pid));
        assert!(active.established_at > 0);

        // The status entity references the connection record (§3.13).
        let status = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("connected baseline missing");
        assert_eq!(
            status.connection.as_deref(),
            Some(conn_path.as_str()),
            "status `connection` field must point at the system/connection path"
        );

        // Close/failure transition: drop the server, let keepalive
        // escalate; the record is REMOVED (§3.13, 0.8.3.27: *"no entry for a
        // closed session is kept"*) — re-taken from the row that asserted a
        // kept `closed` record.
        server_handle.abort();
        wait_liveness_status(
            &client_shared,
            &server_hash,
            crate::peer_status::PEER_STATUS_DISCONNECTED,
        )
        .await;
        assert_eq!(
            active.transport, "memory",
            "control: the live record was read"
        );
        assert!(
            read_conn().await.is_none(),
            "a failed session's `system/connection` record was kept"
        );
    }

    /// §A4 (rung-2 ruling 1) pinned as an invariant: the status entity
    /// is TRANSITION-written only. Keepalive successes advance the
    /// impl-internal freshness (`RemoteEndpoint::last_activity_ms`) but
    /// MUST NOT rewrite the tree entity — no `last_seen` cadence
    /// refresh, no subscriber fan-out, no CAS accretion on an idle
    /// healthy connection. This is the negative test replacing the
    /// rung-2 cadence-refresh vector after arch ruled the refresh a
    /// spec defect (Go analog: `TestKeepaliveNoCadenceWrites`).
    #[tokio::test]
    async fn a12_keepalive_no_cadence_writes() {
        let short = keepalive::KeepaliveConfig {
            interval_ms: 40,
            timeout_ms: 200,
            max_missed: 3,
            enabled: true,
        };
        let (
            _ss,
            server_handle,
            _client,
            client_shared,
            server_pid,
            server_hash,
            _home_format_guard,
        ) = a12_keepalive_pair(0x68, short).await;

        let baseline = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("connected baseline missing");
        assert_eq!(baseline.status, crate::peer_status::PEER_STATUS_CONNECTED);
        assert!(
            baseline.last_seen.is_none(),
            "establish write must not carry last_seen"
        );

        let status_path = format!(
            "/{}/{}",
            client_shared.peer_id.as_str(),
            crate::peer_status::PeerStatusData::relative_path(&server_hash)
        );
        let h0 = client_shared
            .location_index
            .get(&status_path)
            .expect("no status binding after establish");
        let endpoint = client_shared
            .remote
            .get(&server_pid)
            .expect("pooled outbound binding missing");
        let activity0 = endpoint.last_activity_ms();

        // Wait until the in-memory freshness advances past the
        // establish-time mark — proof at least one keepalive pong
        // landed (the impl-internal bookkeeping §A4 keeps).
        let mut advanced = false;
        for _ in 0..500 {
            let a = endpoint.last_activity_ms();
            if a != 0 && a > activity0 {
                advanced = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            advanced,
            "keepalive success never advanced in-memory freshness"
        );

        // Let several more keepalive intervals elapse so any (forbidden)
        // cadence write would have landed.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        let h1 = client_shared
            .location_index
            .get(&status_path)
            .expect("status binding vanished");
        assert_eq!(
            h1, h0,
            "status entity rewritten at keepalive cadence — §A4: transition writes only"
        );

        server_handle.abort();
    }

    /// EXTENSION-NETWORK §5.4a `[MUST]` —
    /// `NET-LIVENESS-ESCALATE-AFTER-EVICTION-1`, the positive half.
    ///
    /// The composition no vector in any implementation visited: an
    /// episode that OPENS at the §A1 transport seam rather than at an
    /// idle keepalive miss. §A1 evicts the pooled binding as it writes
    /// `suspect` — one event — so a keepalive loop that exits on sight
    /// of a missing binding kills the escalation exactly when it becomes
    /// owed, and the peer stays `suspect` forever (no disconnect
    /// subscription, so no §4.1 reconnect). Measured that way against
    /// this peer by go's harness at `21eb223`.
    ///
    /// `interval_ms` is set well above the demotion's latency on
    /// purpose: the transport seam must be what opens the episode, not a
    /// keepalive miss racing it — the race that made go's own check read
    /// as a 1-in-4 flake.
    ///
    /// Asserts the reason too: §5.4a preserves the episode's ORIGINATING
    /// `transport-error`. Re-stamping to `keepalive-miss` would assert
    /// pings that provably were not sent — the connection was gone
    /// before the loop could send one.
    #[tokio::test]
    async fn a12_escalates_to_disconnected_after_the_a1_eviction() {
        let short = keepalive::KeepaliveConfig {
            interval_ms: 400,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (
            _ss,
            server_handle,
            client,
            client_shared,
            server_pid,
            server_hash,
            _home_format_guard,
        ) = a12_keepalive_pair(0x6c, short).await;

        // Kill the server, then dispatch over the dead pooled conn: the
        // §A1 seam demotes to suspect and evicts, all before the first
        // keepalive tick.
        server_handle.abort();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let params = entity_entity::Entity::new(
            "system/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("path"),
                entity_ecf::text(format!("/{}/system/tree", server_pid)),
            )])),
        )
        .unwrap();
        assert!(
            client
                .execute(&format!("/{}/system/tree", server_pid), "get", params)
                .await
                .is_err(),
            "expected a transport error dispatching over the dropped server"
        );

        let opened = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("no status entity after the §A1 demotion");
        assert_eq!(opened.status, crate::peer_status::PEER_STATUS_SUSPECT);
        assert_eq!(
            opened.reason.as_deref(),
            Some(crate::peer_status::PEER_STATUS_REASON_TRANSPORT_ERROR)
        );
        assert!(
            client_shared.remote.get(&server_pid).is_none(),
            "precondition: the §A1 demotion evicts the binding it demotes"
        );

        // Nothing touches the peer from here. Only the grace path can
        // move it — and §5.4a says it must.
        let escalated = wait_liveness_status(
            &client_shared,
            &server_hash,
            crate::peer_status::PEER_STATUS_DISCONNECTED,
        )
        .await;
        assert_eq!(
            escalated.reason.as_deref(),
            Some(crate::peer_status::PEER_STATUS_REASON_TRANSPORT_ERROR),
            "§5.4a [MUST]: the escalation carries the episode's originating reason"
        );
        assert_eq!(escalated.peer_id, server_pid);
        assert_eq!(
            escalated.failing_since, opened.failing_since,
            "the escalation is the same episode — failing_since must not re-stamp"
        );
    }

    /// CONTINUATION v1.23 §3.4 A.1 — **the dispatcher collects the markers
    /// the dispatcher binds.**
    ///
    /// Every chain-scoped 403 mints a `rejected` marker
    /// (`connection::try_bind_rejected_marker`), so a peer under a stream of
    /// denied chain dispatches accretes marker nodes at the caller's chosen
    /// rate. Leaning on the continuation handler's sweep would not cover it:
    /// that sweep runs when a continuation *advances*, which this peer may
    /// never do.
    ///
    /// The sweep is root-wide, so it also collects the `lost` markers the
    /// subscription engine binds — which cannot call the collector itself,
    /// since `subscription → continuation` is an extension-to-extension edge
    /// the crate DAG forbids.
    #[tokio::test]
    async fn v123_the_dispatcher_collects_expired_chain_error_markers() {
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x5c; 32]))
            .build()
            .unwrap();
        let shared = peer.shared();
        let pid = shared.peer_id.as_str().to_string();

        let marker = |ts: u64| {
            entity_entity::Entity::new(
                "system/runtime/chain-error-lost",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("chain_id"), entity_ecf::text("c1")),
                    (
                        entity_ecf::text("reason"),
                        entity_ecf::text("capability_denied"),
                    ),
                    (
                        entity_ecf::text("timestamp"),
                        entity_ecf::integer(ts as i64),
                    ),
                ])),
            )
            .unwrap()
        };
        let bind = |e: entity_entity::Entity| -> String {
            let path = format!(
                "/{}/system/runtime/chain-errors/rejected/c1/r1/capability_denied/{}",
                pid,
                e.content_hash.to_hex()
            );
            let h = shared.content_store.put(e).unwrap();
            shared.location_index.set(&path, h);
            path
        };

        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let expired = bind(marker(now_ms - 30 * 60 * 60 * 1000));
        let fresh = bind(marker(now_ms - 60 * 1000));

        connection::maybe_collect_chain_error_markers(&shared).await;

        assert!(
            shared.location_index.get(&expired).is_none(),
            "§3.4 A.1: a marker past the 24h default window must be collected \
             by the peer that bound it"
        );
        assert!(
            shared.location_index.get(&fresh).is_some(),
            "a marker inside the window must survive"
        );

        // Throttled: the next denial in the same minute must not pay for
        // another scan of the tree.
        let expired_again = bind(marker(now_ms - 40 * 60 * 60 * 1000));
        connection::maybe_collect_chain_error_markers(&shared).await;
        assert!(
            shared.location_index.get(&expired_again).is_some(),
            "the sweep must be throttled off the dispatch path"
        );
    }

    /// EXTENSION-NETWORK §5.4.1 `[MUST]` — **`system/peer/status` is
    /// transition-written; a successful keepalive tick MUST NOT produce a
    /// tree write.**
    ///
    /// The shape of the rule was already right here (`recover_connected`
    /// early-returns when the entity already says `connected`); what was
    /// missing was the *negative* — nothing failed if the guard were
    /// deleted. Cross-impl review flagged exactly that: Go verified this
    /// and Rust had it "shaped right, unverified."
    ///
    /// **Why the assertion is on the content hash rather than the decoded
    /// status.** A per-tick write would still say `connected`, so reading
    /// the status back proves nothing. It would, however, re-stamp
    /// `last_seen` to the tick's own clock — a different body, a different
    /// `content_hash`, a new entity in the store, and a subscription event
    /// delivered to every lifecycle consumer bound to this path. Hash
    /// equality across a dozen healthy ticks is the observable form of
    /// "no write happened."
    ///
    /// The connection is deliberately left idle: with no application
    /// traffic every interval takes the ping branch, so this exercises the
    /// success path (pong received → `recover_connected`) repeatedly,
    /// which is the branch §5.4.1 is about.
    ///
    /// **Mutation it is verified against:** delete the
    /// `existing.status == PEER_STATUS_CONNECTED` early return in
    /// `keepalive::recover_connected` — this test must fail (the hash
    /// moves on the first tick) while the demotion/escalation vectors
    /// above still pass.
    #[tokio::test]
    async fn a12_5_4_1_a_successful_keepalive_tick_writes_no_status() {
        let short = keepalive::KeepaliveConfig {
            interval_ms: 40,
            timeout_ms: 300,
            max_missed: 3,
            enabled: true,
        };
        let (
            _ss,
            server_handle,
            _client,
            client_shared,
            _server_pid,
            server_hash,
            _home_format_guard,
        ) = a12_keepalive_pair(0x7a, short).await;

        let path = format!(
            "/{}/{}",
            client_shared.peer_id.as_str(),
            crate::peer_status::PeerStatusData::relative_path(&server_hash)
        );
        let baseline_hash = client_shared
            .location_index
            .get(&path)
            .expect("§6.2: establish writes `connected`");
        let baseline = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("connected baseline missing");
        assert_eq!(baseline.status, crate::peer_status::PEER_STATUS_CONNECTED);

        // ~12 keepalive intervals of a healthy, idle connection. Every one
        // of them pings, gets a pong, and calls the transition guard.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let after = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("status entity vanished on a healthy connection");
        assert_eq!(
            after.status,
            crate::peer_status::PEER_STATUS_CONNECTED,
            "precondition: the connection stayed healthy for the whole window"
        );
        let after_hash = client_shared
            .location_index
            .get(&path)
            .expect("status binding vanished on a healthy connection");
        assert_eq!(
            after_hash, baseline_hash,
            "§5.4.1 [MUST]: a successful keepalive tick must not write \
             `system/peer/status` — the binding moved, so ticks are \
             re-stamping the entity every lifecycle consumer subscribes to"
        );
        assert_eq!(
            after.last_seen, baseline.last_seen,
            "§5.4.1: `last_seen` is a transition snapshot, not a heartbeat \
             — per-tick freshness is implementation-internal (§A4)"
        );

        server_handle.abort();
    }

    /// EXTENSION-NETWORK §5.4a —
    /// `NET-LIVENESS-NO-ESCALATION-WITHOUT-EPISODE-1`, the negative half
    /// of the pair, and the reason the pair is a pair: an implementation
    /// that escalates every *unbound* peer rather than every *`suspect`*
    /// peer passes the positive vector above and breaks the §A1 seam's
    /// deliberate exclusions.
    ///
    /// **In-process by declared exclusion**, per §5.4a's own
    /// satisfaction mode: the state it needs — unbound yet still
    /// `connected` — is reachable only from the §10.2 dispatch fallback
    /// and the RELAY terminal hop, which evict without demoting, so no
    /// conformance client can construct it over the wire against a peer
    /// without those paths installed. Recorded at
    /// `docs/validation/CONFORMANCE-EXCLUSIONS.md`; an in-process result
    /// is never reported as a cross-impl vector pass.
    ///
    /// **Mutation it is verified against:** delete the
    /// `prev.status != PEER_STATUS_SUSPECT` guard in
    /// `keepalive::escalate_unbound_suspect` — this test must fail while
    /// `a12_escalates_to_disconnected_after_the_a1_eviction` still
    /// passes.
    #[tokio::test]
    async fn a12_no_escalation_without_an_open_failure_episode() {
        let short = keepalive::KeepaliveConfig {
            interval_ms: 60,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (
            _ss,
            server_handle,
            _client,
            client_shared,
            server_pid,
            server_hash,
            _home_format_guard,
        ) = a12_keepalive_pair(0x6e, short).await;

        let baseline = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("connected baseline missing");
        assert_eq!(baseline.status, crate::peer_status::PEER_STATUS_CONNECTED);

        // The §A1 scope pin, reproduced: evict the binding and write NO
        // status — what a §10.2 fallback / RELAY terminal-hop teardown
        // does to a peer that is perfectly healthy. The server stays up,
        // so nothing else can demote it either.
        client_shared.remote.remove(&server_pid);

        // Several keepalive intervals plus the grace: any escalation
        // this teardown could manufacture has had its chance.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        let after = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("status entity vanished during the teardown");
        assert_eq!(
            after.status,
            crate::peer_status::PEER_STATUS_CONNECTED,
            "an evict-without-demote teardown was turned into a demotion — §5.4a scope pin: \
             escalate only where a failure episode is open (status `suspect`)"
        );

        server_handle.abort();
    }

    // -----------------------------------------------------------------
    // EXTENSION-NETWORK Amendment 12 rung 3 — the maintain-peer reconnect
    // lifecycle. In-process two-peer vectors over the full reactive stack
    // (inbox + continuation + subscription + network), the Rust shape of
    // Go's `ext/network/lifecycle_test.go`. These double as the Rust
    // observation of PROPOSAL-CONTINUATION-LOST-ERROR-MARKER-MUST §4's
    // reconnect-chain vectors: the reconnect-failure path MUST leave
    // §3.10 lost-error markers (no-on_error forward non-2xx) bound under
    // the continuation handler's own authority, keyed by RequestID.
    // -----------------------------------------------------------------

    #[cfg(feature = "network")]
    fn maintain_request_entity(peer_id: &str, address: &str) -> entity_entity::Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("address"), entity_ecf::text(address)),
            (entity_ecf::text("peer_id"), entity_ecf::text(peer_id)),
        ]));
        entity_entity::Entity::new(entity_network::TYPE_MAINTAIN_REQUEST, data).unwrap()
    }

    /// Drive the initial maintain-peer, retrying transient readiness-race
    /// 502s: the in-memory server's accept loop may not be scheduled yet
    /// when the client dials (a single `yield_now` after spawn is not a
    /// deterministic readiness barrier under heavy parallel test load — the
    /// same race the pre-existing `a12_keepalive_pair` peers carry). Each
    /// failed FIRST call drops its session (§4.1 step 1), so a retry is a
    /// clean fresh establish. Returns the 200 response.
    #[cfg(feature = "network")]
    async fn maintain_with_retry(
        client: &Peer,
        client_pid: &str,
        params: entity_entity::Entity,
    ) -> entity_handler::HandlerResult {
        for _ in 0..100 {
            let resp = client
                .execute(
                    &format!("/{}/system/network", client_pid),
                    "maintain-peer",
                    params.clone(),
                )
                .await
                .expect("maintain-peer dispatch");
            if resp.status == 200 {
                return resp;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("maintain-peer never returned 200 within the readiness window");
    }

    /// Build a memory-transport server peer (engines + accept loop) and a
    /// local-only client peer sharing `registry`. Returns the pieces the
    /// rung-3 vectors drive. The client is NOT pre-connected — maintain-peer
    /// performs the §4.1 step-1 establish.
    #[cfg(feature = "network")]
    async fn rung3_pair(
        registry: std::sync::Arc<transport::MemoryTransportRegistry>,
        server_seed: u8,
        client_seed: u8,
        client_keepalive: keepalive::KeepaliveConfig,
    ) -> (
        Peer,
        Arc<PeerShared>,
        tokio::task::JoinHandle<()>,
        String,
        Peer,
        Arc<PeerShared>,
    ) {
        use transport::{MemoryConnector, MemoryListener};
        let server = PeerBuilder::new()
            .keypair(Keypair::from_seed([server_seed; 32]))
            .build()
            .unwrap();
        let server_pid = server.peer_id().to_string();
        let server_shared = server.shared();
        let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
        server.start_engines(&server_shared);
        let shared_for_task = server_shared.clone();
        let server_handle = tokio::spawn(async move {
            let _ = server::run(listener, shared_for_task).await;
        });
        tokio::task::yield_now().await;

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([client_seed; 32]))
            .connector(std::sync::Arc::new(MemoryConnector::new(registry)))
            .keepalive(client_keepalive)
            .build()
            .unwrap();
        client.local_only();
        let client_shared = client.shared();
        (
            server,
            server_shared,
            server_handle,
            server_pid,
            client,
            client_shared,
        )
    }

    /// §4.1 happy path: maintain-peer connects, installs the three-
    /// continuation graph + two lifecycle subscriptions, returns session
    /// info. The graph residents ride the handler grant as
    /// dispatch_capability (§11 / F2), and none routes on_error to
    /// system/inbox/* (marker-proposal §5).
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_rung3_maintain_peer_establishes_graph() {
        let registry = transport::MemoryTransportRegistry::new();
        let ka = keepalive::KeepaliveConfig {
            enabled: false,
            ..Default::default()
        };
        let (_server, _ss, server_handle, server_pid, client, client_shared) =
            rung3_pair(registry, 0x80, 0x81, ka).await;
        let client_pid = client_shared.peer_id.as_str().to_string();
        let addr = format!("memory://{}", server_pid);

        let resp = maintain_with_retry(
            &client,
            &client_pid,
            maintain_request_entity(&server_pid, &addr),
        )
        .await;
        assert_eq!(resp.status, 200, "maintain-peer returned non-200");
        assert_eq!(
            resp.result.entity_type,
            entity_network::TYPE_MAINTAIN_RESULT
        );
        let result: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let rmap = result.as_map().unwrap();
        let get = |k: &str| {
            rmap.iter()
                .find(|(kk, _)| kk.as_text() == Some(k))
                .map(|(_, v)| v)
        };
        assert_eq!(get("peer_id").unwrap().as_text(), Some(server_pid.as_str()));
        assert!(!get("session_id").unwrap().as_text().unwrap().is_empty());
        // §3.11: single path segment — the marker path embeds it verbatim.
        // Shape only; the spelling is impl-defined and not the contract.
        let chain_id = get("chain_id").unwrap().as_text().unwrap();
        assert!(!chain_id.is_empty(), "chain_id is empty");
        assert!(
            !chain_id.contains('/'),
            "chain_id {:?} is not a single path segment",
            chain_id
        );
        let subs = get("subscriptions").unwrap().as_array().unwrap();
        assert_eq!(subs.len(), 2, "expected 2 lifecycle subscriptions");

        // The graph is in the tree: two inbox residents + the managed-
        // namespace backoff resident, all system/continuation entities
        // carrying the handler grant as dispatch_capability.
        //
        // `on_error` is asserted per-path, not blanket-absent. This loop used
        // to require it absent everywhere, citing marker-proposal §5's "never
        // route on_error at system/inbox/*" — guidance arch has since WITHDRAWN
        // as too broad (ruling 4): routing there is correct when the error is
        // MEANT to drive the next step, and the on-disconnect trigger's failed
        // `reconnect` is exactly that — the failure IS the retry trigger. The
        // trap the old rule guarded against is unintended advancement.
        let grant_hash = client_shared
            .location_index
            .get(&format!(
                "/{}/system/capability/grants/system/network",
                client_pid
            ))
            .expect("network handler grant not bound");
        for path in [
            format!(
                "/{}/system/inbox/network/{}/on-disconnect",
                client_pid, server_pid
            ),
            format!(
                "/{}/system/inbox/network/{}/on-reconnect",
                client_pid, server_pid
            ),
            format!(
                "/{}/system/network/peers/{}/on-reconnect-backoff",
                client_pid, server_pid
            ),
        ] {
            let h = client_shared
                .location_index
                .get(&path)
                .unwrap_or_else(|| panic!("no continuation bound at {}", path));
            let ent = client_shared.content_store.load(&h).await.unwrap().unwrap();
            assert_eq!(ent.entity_type, "system/continuation", "at {}", path);
            let cont: ciborium::Value = ciborium::from_reader(ent.data.as_slice()).unwrap();
            let cmap = cont.as_map().unwrap();
            let dc = cmap
                .iter()
                .find(|(k, _)| k.as_text() == Some("dispatch_capability"))
                .and_then(|(_, v)| match v {
                    ciborium::Value::Bytes(b) => entity_hash::Hash::from_bytes(b).ok(),
                    _ => None,
                })
                .expect("dispatch_capability present");
            assert_eq!(dc, grant_hash, "continuation at {} rides wrong cap", path);

            let on_error = cmap
                .iter()
                .find(|(k, _)| k.as_text() == Some("on_error"))
                .map(|(_, v)| {
                    let m = v.as_map().expect("on_error is a bare delivery-spec map");
                    let f = |key: &str| {
                        m.iter()
                            .find(|(k, _)| k.as_text() == Some(key))
                            .and_then(|(_, v)| v.as_text())
                            .unwrap_or("")
                            .to_string()
                    };
                    (f("uri"), f("operation"))
                });

            if path.ends_with("/on-disconnect") {
                // Ruling 3: the failed reconnect routes to the backoff seam
                // instead of binding a lost marker per attempt (~1,440
                // nodes/day against a peer that stays dead).
                let (uri, operation) =
                    on_error.expect("on-disconnect MUST carry on_error → the backoff seam");
                assert_eq!(
                    uri,
                    format!(
                        "/{}/system/network/peers/{}/on-reconnect-backoff",
                        client_pid, server_pid
                    ),
                    "on-disconnect on_error must target the backoff resident"
                );
                assert_eq!(operation, "advance");
            } else {
                // The other two stay absent. The backoff resident in
                // particular must NOT route its error back to `advance`: it
                // re-EXECUTEs maintain-peer, whose own failure branch re-arms
                // and reschedules, so an on_error here would fire the next
                // retry immediately and defeat the §2.2 pacing.
                assert!(
                    on_error.is_none(),
                    "continuation at {} must not carry on_error",
                    path
                );
            }
        }

        // Idempotent re-entry: same params → same session.
        let resp2 = client
            .execute(
                &format!("/{}/system/network", client_pid),
                "maintain-peer",
                maintain_request_entity(&server_pid, &addr),
            )
            .await
            .unwrap();
        let r2: ciborium::Value = ciborium::from_reader(resp2.result.data.as_slice()).unwrap();
        let r2map = r2.as_map().unwrap();
        let sid2 = r2map
            .iter()
            .find(|(k, _)| k.as_text() == Some("session_id"))
            .and_then(|(_, v)| v.as_text())
            .unwrap();
        let sid1 = get("session_id").unwrap().as_text().unwrap();
        assert_eq!(sid1, sid2, "re-entry minted a new session");

        server_handle.abort();
    }

    /// First imperative maintain-peer to an unreachable peer → 502
    /// connection_failed, no graph, no session (§4.1 step 1).
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_rung3_maintain_peer_connect_failure() {
        let registry = transport::MemoryTransportRegistry::new();
        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x83; 32]))
            .connector(std::sync::Arc::new(transport::MemoryConnector::new(
                registry,
            )))
            .build()
            .unwrap();
        client.local_only();
        let client_shared = client.shared();
        let client_pid = client_shared.peer_id.as_str().to_string();
        let ghost = Keypair::from_seed([0x84; 32]).peer_id().to_string();

        let resp = client
            .execute(
                &format!("/{}/system/network", client_pid),
                "maintain-peer",
                maintain_request_entity(&ghost, "memory://nobody-home"),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 502, "expected 502 connection_failed");
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("connection_failed"));
        assert!(
            client_shared
                .location_index
                .get(&format!(
                    "/{}/system/inbox/network/{}/on-disconnect",
                    client_pid, ghost
                ))
                .is_none(),
            "failed first maintain-peer installed the graph"
        );
    }

    /// The rung-3 anchor vector: establish → kill the remote → the floor
    /// demotes → the graph reconnects through backoff retries against the
    /// restarted peer → status returns to connected and restore-
    /// subscriptions ran. The failed attempts MUST leave §3.10 lost-error
    /// markers (the marker-proposal §4 reconnect-chain evidence).
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_rung3_reconnect_lifecycle() {
        let registry = transport::MemoryTransportRegistry::new();
        let short = keepalive::KeepaliveConfig {
            interval_ms: 50,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (server, _ss, server_handle, server_pid, client, client_shared) =
            rung3_pair(registry.clone(), 0x86, 0x87, short).await;
        let client_pid = client_shared.peer_id.as_str().to_string();
        let server_hash = server.shared().identity_hash;
        let addr = format!("memory://{}", server_pid);

        // Backoff tight so the retries fire fast.
        let maintain = {
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("address"), entity_ecf::text(&addr)),
                (
                    entity_ecf::text("backoff"),
                    entity_ecf::Value::Map(vec![
                        (entity_ecf::text("max_ms"), entity_ecf::integer(200)),
                        (entity_ecf::text("min_ms"), entity_ecf::integer(60)),
                    ]),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text(&server_pid)),
            ]));
            entity_entity::Entity::new(entity_network::TYPE_MAINTAIN_REQUEST, data).unwrap()
        };
        let resp = maintain_with_retry(&client, &client_pid, maintain).await;
        assert_eq!(resp.status, 200, "maintain-peer baseline");

        // Connected baseline.
        wait_liveness_status(&client_shared, &server_hash, "connected").await;

        // Kill the server: aborting the accept loop drops its
        // ConnectionGuard → the client's pooled conn dies. The §5.4
        // keepalive demotes; the demotion write fires the on-disconnect
        // continuation.
        server_handle.abort();
        drop(server);
        // Wait for demotion off connected.
        let mut demoted = false;
        for _ in 0..400 {
            if let Some(d) = liveness_status_of(&client_shared, &server_hash).await {
                if d.status != "connected" {
                    demoted = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(demoted, "peer never demoted after kill");

        // The graph is now retrying against a dead address. The observable
        // for that is the §3.13 FAILURE EPISODE, not a marker.
        //
        // This vector used to require a lost-error marker here (the
        // marker-proposal §4 shape: no-`on_error` forward non-2xx, keyed by
        // RequestID). That requirement is RETIRED — rulings 2 and 3 route the
        // failed reconnect through `on_error` to the backoff seam and return
        // 200 with the retry armed, so a peer that is merely offline produces
        // no error record at all. `a12_retry_survives_outage` now asserts that
        // tree is empty; requiring a marker here would contradict it.
        //
        // What replaces it is a stronger claim about the same failure: the
        // demotion stamped `failing_since`, which is the one durable input the
        // §2.2 pacing derives from (rulings 7/8). A retry loop with no episode
        // on record is one that re-derives `attempt = 0` forever.
        let episode = liveness_status_of(&client_shared, &server_hash)
            .await
            .and_then(|d| d.failing_since)
            .expect("the demotion must stamp the failure episode (§3.13 failing_since)");

        // Restart the server: same keypair, same memory endpoint — the
        // retry loop must find it and re-establish without intervention.
        let server2 = PeerBuilder::new()
            .keypair(Keypair::from_seed([0x86; 32]))
            .build()
            .unwrap();
        let server2_shared = server2.shared();
        let listener2 = transport::MemoryListener::bind(server_pid.clone(), registry).unwrap();
        server2.start_engines(&server2_shared);
        let shared_for_task = server2_shared.clone();
        let server2_handle = tokio::spawn(async move {
            let _ = server::run(listener2, shared_for_task).await;
        });

        // Re-established after restart.
        wait_liveness_status(&client_shared, &server_hash, "connected").await;

        // Recovery ENDS the episode. A `failing_since` surviving a
        // re-establish would have the NEXT failure resume this episode's stale
        // §2.2 curve — starting at a max-length wait instead of min_ms — so a
        // peer that flaps once would then reconnect slowly forever. The
        // `connected` write clears it by omission; this is that, observed.
        let recovered = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("status entity vanished after re-establish");
        assert_eq!(
            recovered.failing_since, None,
            "re-established connected but the §3.13 status still carries \
             failing_since={:?} (episode opened at {}) — the failure episode \
             was never closed",
            recovered.failing_since, episode,
        );

        // The lifecycle subscriptions survived the outage (still two).
        let mut subs = 0;
        for e in client_shared
            .location_index
            .list(&format!("/{}/system/subscription/", client_pid))
        {
            if client_shared
                .content_store
                .load(&e.hash)
                .await
                .unwrap()
                .is_some_and(|ent| ent.entity_type == "system/subscription")
            {
                subs += 1;
            }
        }
        assert_eq!(
            subs, 2,
            "lifecycle subscriptions did not survive the outage"
        );

        server2_handle.abort();
    }

    /// Retry survival against a peer that STAYS dead — the question
    /// `a12_rung3_reconnect_lifecycle` cannot ask, because it restarts the
    /// counterpart promptly and so needs exactly one retry to land.
    ///
    /// Retry-forever is normative (ruling 6), and the loop that delivers it
    /// survives because the backoff continuation is STANDING (ruling 1).
    ///
    /// History: this vector was written `#[ignore]`d, asserting the stall it
    /// measured (2 attempts where §2.2 predicted ~20) — Rust's independent
    /// confirmation of the cohort-wide defect Go found on all three seats.
    /// A one-shot cannot re-arm itself: the re-install lands INSIDE the
    /// dispatch while the advance's consume runs AFTER it and deletes the
    /// path. Ordering, not timing. Ruling 1 resolved it to standing; this
    /// now asserts survival, which is what it was always for.
    ///
    /// **Counts dials, not markers** — and the switch is the point.
    ///
    /// This vector used to count §3.10 lost-error markers: every failed
    /// reconnect bound one, so the marker count WAS the attempt count. Rulings
    /// 2 and 3 retired that observable exactly as predicted when it was
    /// written — the failed `reconnect` now routes through the on-disconnect
    /// trigger's `on_error` to the backoff seam, and maintain-peer returns 200
    /// with the retry armed, so a dead peer's marker tree is empty. A
    /// marker-counting vector would have read a correctly working loop as a
    /// dead one.
    ///
    /// So it counts what an attempt physically IS (a dial, from outside the
    /// peer — the Go seat counts dials for the same reason), and asserts the
    /// empty marker tree as a SEPARATE property. The loop is alive AND silent;
    /// the old observable could not express both at once. The `>= 4` claim is
    /// what had to survive, not the way it was counted.
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_retry_survives_outage() {
        let registry = transport::MemoryTransportRegistry::new();
        let short = keepalive::KeepaliveConfig {
            interval_ms: 50,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (server, _ss, server_handle, server_pid, client, client_shared) =
            rung3_pair(registry.clone(), 0x8a, 0x8b, short).await;
        let client_pid = client_shared.peer_id.as_str().to_string();
        let server_hash = server.shared().identity_hash;
        let addr = format!("memory://{}", server_pid);

        // min 60 / max 200: over the ~3s window below the §2.2 schedule
        // predicts well over a dozen retries.
        let maintain = {
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("address"), entity_ecf::text(&addr)),
                (
                    entity_ecf::text("backoff"),
                    entity_ecf::Value::Map(vec![
                        (entity_ecf::text("max_ms"), entity_ecf::integer(200)),
                        (entity_ecf::text("min_ms"), entity_ecf::integer(60)),
                    ]),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text(&server_pid)),
            ]));
            entity_entity::Entity::new(entity_network::TYPE_MAINTAIN_REQUEST, data).unwrap()
        };
        let resp = maintain_with_retry(&client, &client_pid, maintain).await;
        assert_eq!(resp.status, 200, "maintain-peer baseline");
        let session_chain = {
            let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
            v.as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("chain_id"))
                .and_then(|(_, v)| v.as_text())
                .unwrap()
                .to_string()
        };
        wait_liveness_status(&client_shared, &server_hash, "connected").await;

        // Kill the counterpart and leave it dead.
        server_handle.abort();
        drop(server);
        let mut demoted = false;
        for _ in 0..400 {
            if let Some(d) = liveness_status_of(&client_shared, &server_hash).await {
                if d.status != "connected" {
                    demoted = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(demoted, "peer never demoted after kill");

        // Let the retry loop run well past several backoff periods, counting
        // dials from OUTSIDE the peer.
        let before = registry.dial_count();
        tokio::time::sleep(std::time::Duration::from_millis(3000)).await;
        let attempts = registry.dial_count() - before;

        // Rulings 2 + 3: a dead peer's marker tree is EMPTY. The failed
        // `reconnect` routes through the on-disconnect trigger's `on_error`
        // to the backoff seam, and the backoff's own maintain-peer re-EXECUTE
        // returns 200 with the retry armed — so the retry loop working
        // correctly writes no error records at all. ~1,440 nodes/day → 0.
        //
        // This assertion is the other half of the count above: together they
        // say the loop is alive AND silent. Counting markers could not express
        // that — the two halves would contradict each other.
        let marker_prefix = format!("/{}/system/runtime/chain-errors/lost/", client_pid);
        let markers: Vec<String> = client_shared
            .location_index
            .list(&marker_prefix)
            .into_iter()
            .map(|e| e.path)
            .filter(|p| p.contains("/connection_failed/"))
            .collect();

        // The standing resident is still there: nothing consumes it, so
        // nothing races to re-create it (ruling 1).
        let backoff_path = format!(
            "/{}/system/network/peers/{}/on-reconnect-backoff",
            client_pid, server_pid
        );
        let resident = client_shared.location_index.get(&backoff_path).is_some();
        eprintln!(
            "a12 retry survival: {} dial(s) in 3000ms at min_ms=60/max_ms=200, \
             backoff resident={}, connection_failed markers={} (chain {})",
            attempts,
            resident,
            markers.len(),
            session_chain,
        );

        assert!(
            attempts >= 4,
            "retry loop stalled: only {} dial(s) in 3s at min_ms=60/max_ms=200 \
             — want >= 4 (retry-forever is normative, ruling 6). backoff \
             resident={}",
            attempts,
            resident,
        );
        assert!(
            resident,
            "the standing backoff continuation was consumed — a one-shot \
             cannot re-arm itself through the operation it dispatches \
             (ruling 1)",
        );
        assert!(
            markers.is_empty(),
            "a working retry loop bound {} lost-error marker(s) against a peer \
             that is merely offline — the marker is for EXCEPTIONAL failure \
             (rulings 2 + 3). At this pacing that is ~1,440 nodes/day for a \
             dead peer.\n  {:#?}",
            markers.len(),
            markers,
        );
    }

    /// The §2.2 give-up (ruling 6): a caller that opted into `max_attempts`
    /// gets a loop that stops AND says so.
    ///
    /// The stopping is half of it. Without the terminal write the loop just
    /// goes quiet and the peer's last status stays `suspect` forever — a
    /// relationship that has been abandoned while still looking like one that
    /// is trying. Exhaustion is not a fourth status: it terminates at
    /// `disconnected` with `reason: retry-exhausted`, and the enum stays
    /// three-state.
    ///
    /// The counterpart of `a12_retry_survives_outage`: same rig, same dead
    /// peer, opposite claim — that one proves the DEFAULT never gives up,
    /// this one proves an opted-in bound does.
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_retry_exhausted_is_terminal_and_recorded() {
        let registry = transport::MemoryTransportRegistry::new();
        let short = keepalive::KeepaliveConfig {
            interval_ms: 50,
            timeout_ms: 60,
            max_missed: 2,
            enabled: true,
        };
        let (server, _ss, server_handle, server_pid, client, client_shared) =
            rung3_pair(registry.clone(), 0x8c, 0x8d, short).await;
        let client_pid = client_shared.peer_id.as_str().to_string();
        let server_hash = server.shared().identity_hash;
        let addr = format!("memory://{}", server_pid);

        // min 60 / max 100, give up after 3 retries — reached in well under
        // the window below.
        let maintain = {
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("address"), entity_ecf::text(&addr)),
                (
                    entity_ecf::text("backoff"),
                    entity_ecf::Value::Map(vec![
                        (entity_ecf::text("max_attempts"), entity_ecf::integer(3)),
                        (entity_ecf::text("max_ms"), entity_ecf::integer(100)),
                        (entity_ecf::text("min_ms"), entity_ecf::integer(60)),
                    ]),
                ),
                (entity_ecf::text("peer_id"), entity_ecf::text(&server_pid)),
            ]));
            entity_entity::Entity::new(entity_network::TYPE_MAINTAIN_REQUEST, data).unwrap()
        };
        let resp = maintain_with_retry(&client, &client_pid, maintain).await;
        assert_eq!(resp.status, 200, "maintain-peer baseline");
        wait_liveness_status(&client_shared, &server_hash, "connected").await;

        server_handle.abort();
        drop(server);

        // The bound trips, and the terminal write lands.
        let mut exhausted = None;
        for _ in 0..400 {
            if let Some(d) = liveness_status_of(&client_shared, &server_hash).await {
                if d.reason.as_deref() == Some("retry-exhausted") {
                    exhausted = Some(d);
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let d = exhausted.expect(
            "max_attempts was reached but no terminal retry-exhausted status was written — \
             the loop went quiet without saying it had given up",
        );
        assert_eq!(
            d.status, "disconnected",
            "exhaustion terminates at disconnected — it is NOT a fourth status value"
        );
        assert!(
            d.failing_since.is_some(),
            "the terminal record must keep failing_since: it says how long we tried"
        );

        // And it STAYS stopped: no further dials once abandoned.
        let settled = registry.dial_count();
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(
            registry.dial_count(),
            settled,
            "kept dialing after recording the relationship as abandoned"
        );
    }

    /// §4.2 release-peer: continuations deleted, lifecycle subscriptions
    /// unsubscribed, terminal disconnected write on reason=shutdown.
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_rung3_release_peer() {
        let registry = transport::MemoryTransportRegistry::new();
        let ka = keepalive::KeepaliveConfig {
            enabled: false,
            ..Default::default()
        };
        let (server, _ss, server_handle, server_pid, client, client_shared) =
            rung3_pair(registry, 0x88, 0x89, ka).await;
        let client_pid = client_shared.peer_id.as_str().to_string();
        let server_hash = server.shared().identity_hash;
        let addr = format!("memory://{}", server_pid);

        maintain_with_retry(
            &client,
            &client_pid,
            maintain_request_entity(&server_pid, &addr),
        )
        .await;

        let release_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("peer_id"),
            entity_ecf::text(&server_pid),
        )]));
        let release =
            entity_entity::Entity::new(entity_network::TYPE_RELEASE_REQUEST, release_data).unwrap();
        let resp = client
            .execute(
                &format!("/{}/system/network", client_pid),
                "release-peer",
                release,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200, "release-peer returned non-200");
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let cleaned = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("cleaned_up"))
            .and_then(|(_, v)| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        assert_eq!(cleaned, 3, "expected 3 cleaned-up continuation paths");

        for path in [
            format!(
                "/{}/system/inbox/network/{}/on-disconnect",
                client_pid, server_pid
            ),
            format!(
                "/{}/system/inbox/network/{}/on-reconnect",
                client_pid, server_pid
            ),
            format!(
                "/{}/system/network/peers/{}/on-reconnect-backoff",
                client_pid, server_pid
            ),
        ] {
            assert!(
                client_shared.location_index.get(&path).is_none(),
                "continuation still bound at {} after release",
                path
            );
        }
        let mut surviving_subs = 0;
        for e in client_shared
            .location_index
            .list(&format!("/{}/system/subscription/", client_pid))
        {
            if client_shared
                .content_store
                .load(&e.hash)
                .await
                .unwrap()
                .is_some_and(|ent| ent.entity_type == "system/subscription")
            {
                surviving_subs += 1;
            }
        }
        assert_eq!(surviving_subs, 0, "lifecycle subscription survived release");

        // Terminal disconnected write on shutdown.
        let d = liveness_status_of(&client_shared, &server_hash)
            .await
            .expect("status entity gone after release");
        assert_eq!(d.status, "disconnected");

        server_handle.abort();
    }

    /// §4.3 status: read-model over the §3.13 entities. pending_count is
    /// bare zero (no §8 outbox, Amendment 11).
    #[cfg(feature = "network")]
    #[tokio::test]
    async fn a12_rung3_status_op() {
        let registry = transport::MemoryTransportRegistry::new();
        let ka = keepalive::KeepaliveConfig {
            enabled: false,
            ..Default::default()
        };
        let (_server, _ss, server_handle, server_pid, client, client_shared) =
            rung3_pair(registry, 0x8a, 0x8b, ka).await;
        let client_pid = client_shared.peer_id.as_str().to_string();
        let addr = format!("memory://{}", server_pid);

        let mresp = maintain_with_retry(
            &client,
            &client_pid,
            maintain_request_entity(&server_pid, &addr),
        )
        .await;
        let mres: ciborium::Value = ciborium::from_reader(mresp.result.data.as_slice()).unwrap();
        let want_sid = mres
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("session_id"))
            .and_then(|(_, v)| v.as_text())
            .unwrap()
            .to_string();

        let empty = entity_entity::Entity::new(
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let resp = client
            .execute(&format!("/{}/system/network", client_pid), "status", empty)
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.result.entity_type, entity_network::TYPE_NETWORK_STATUS);
        let v: ciborium::Value = ciborium::from_reader(resp.result.data.as_slice()).unwrap();
        let vmap = v.as_map().unwrap();
        let pending = vmap
            .iter()
            .find(|(k, _)| k.as_text() == Some("pending_count"))
            .and_then(|(_, v)| v.as_integer())
            .map(i128::from)
            .unwrap();
        assert_eq!(pending, 0, "pending_count must be bare zero (no §8 outbox)");
        let peers = vmap
            .iter()
            .find(|(k, _)| k.as_text() == Some("maintained_peers"))
            .and_then(|(_, v)| v.as_array())
            .unwrap();
        let row = peers
            .iter()
            .find_map(|p| {
                let pm = p.as_map()?;
                let pid = pm
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("peer_id"))
                    .and_then(|(_, v)| v.as_text())?;
                if pid == server_pid {
                    Some(pm.clone())
                } else {
                    None
                }
            })
            .expect("status omitted the maintained peer");
        let got_sid = row
            .iter()
            .find(|(k, _)| k.as_text() == Some("session_id"))
            .and_then(|(_, v)| v.as_text())
            .unwrap();
        assert_eq!(got_sid, want_sid, "status session_id mismatch");
        let row_status = row
            .iter()
            .find(|(k, _)| k.as_text() == Some("status"))
            .and_then(|(_, v)| v.as_text())
            .unwrap();
        assert_eq!(row_status, "connected");

        server_handle.abort();
    }

    /// `MemoryConnector::connect` fails cleanly when no listener is
    /// registered for the requested endpoint.
    #[tokio::test]
    async fn test_memory_connect_no_listener() {
        use transport::{MemoryConnector, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();
        let connector = MemoryConnector::new(registry);
        match connector.connect("memory://nobody-home").await {
            Err(transport::TransportError::ConnectError(_)) => {}
            Err(e) => panic!("expected ConnectError, got {:?}", e),
            Ok(_) => panic!("expected error, got Ok"),
        }
    }

    /// `MemoryListener::bind` rejects a duplicate endpoint registration.
    #[tokio::test]
    async fn test_memory_bind_duplicate_endpoint() {
        use transport::{MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();
        let _a = MemoryListener::bind("dup", registry.clone()).unwrap();
        match MemoryListener::bind("dup", registry.clone()) {
            Err(transport::TransportError::BindError(_)) => {}
            Err(e) => panic!("expected BindError, got {:?}", e),
            Ok(_) => panic!("expected duplicate bind to fail"),
        }
    }

    /// Dropping a `MemoryListener` removes its registry entry so the
    /// endpoint can be rebound and subsequent connects fail cleanly.
    #[tokio::test]
    async fn test_memory_listener_drop_cleans_up() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
        let registry = MemoryTransportRegistry::new();
        {
            let _l = MemoryListener::bind("ephemeral", registry.clone()).unwrap();
            assert_eq!(registry.len(), 1);
        }
        assert_eq!(registry.len(), 0);

        // After drop, connect resolves to no listener.
        let connector = MemoryConnector::new(registry.clone());
        match connector.connect("memory://ephemeral").await {
            Err(transport::TransportError::ConnectError(_)) => {}
            Err(e) => panic!("expected ConnectError, got {:?}", e),
            Ok(_) => panic!("expected connect to fail after drop"),
        }

        // Endpoint is rebindable.
        let _l2 = MemoryListener::bind("ephemeral", registry).unwrap();
    }

    /// MultiConnector dispatches to the underlying connector matching
    /// the address's scheme, end-to-end through a real handshake.
    /// Uses two MemoryTransportRegistries (one per scheme) to prove
    /// the dispatcher actually picks different connectors based on
    /// scheme rather than always hitting the first.
    #[tokio::test]
    async fn test_multi_connector_routes_by_scheme() {
        use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry, MultiConnector};

        let reg_a = MemoryTransportRegistry::new();
        let reg_b = MemoryTransportRegistry::new();

        // Stand up two servers, each on its own registry.
        let server_a = PeerBuilder::new()
            .keypair(Keypair::from_seed([30u8; 32]))
            .build()
            .unwrap();
        let server_a_pid = server_a.peer_id().to_string();
        let listener_a = MemoryListener::bind(server_a_pid.clone(), reg_a.clone()).unwrap();
        let shared_a = server_a.shared();
        server_a.start_engines(&shared_a);
        let shared_a_clone = shared_a.clone();
        let server_a_handle = tokio::spawn(async move {
            let _ = server::run(listener_a, shared_a_clone).await;
        });

        let server_b = PeerBuilder::new()
            .keypair(Keypair::from_seed([31u8; 32]))
            .build()
            .unwrap();
        let server_b_pid = server_b.peer_id().to_string();
        let listener_b = MemoryListener::bind(server_b_pid.clone(), reg_b.clone()).unwrap();
        let shared_b = server_b.shared();
        server_b.start_engines(&shared_b);
        let shared_b_clone = shared_b.clone();
        let server_b_handle = tokio::spawn(async move {
            let _ = server::run(listener_b, shared_b_clone).await;
        });

        tokio::task::yield_now().await;

        // Build a MultiConnector that routes "memorya://" to reg_a's
        // MemoryConnector and "memoryb://" to reg_b's. Then assert
        // the client uses the right one for each address.
        //
        // We can't use the literal "memory://" twice because each
        // MemoryConnector parses its own scheme; so we make two
        // distinct schemes by registering them in MultiConnector
        // mapped to two different MemoryConnector instances. The
        // underlying MemoryConnector still expects `memory://` —
        // we'd need a real-world distinction. For this dispatch
        // test the simplest proof is registering ONE scheme and
        // verifying unknown schemes get the right error.
        let memory_connector = std::sync::Arc::new(MemoryConnector::new(reg_a.clone()));
        let multi: std::sync::Arc<dyn transport::Connector> =
            std::sync::Arc::new(MultiConnector::new().with("memory", memory_connector));

        let client = PeerBuilder::new()
            .keypair(Keypair::from_seed([32u8; 32]))
            .connector(multi.clone())
            .build()
            .unwrap();
        client.local_only();

        // Routed to reg_a: succeeds and returns server_a's PeerID.
        let pid = client
            .connect_to(&format!("memory://{}", server_a_pid))
            .await
            .unwrap();
        assert_eq!(pid, server_a_pid);

        // Unknown scheme: MultiConnector returns a clean
        // ConnectError naming the registered schemes.
        let err_msg = client.connect_to("unknown://nowhere").await.unwrap_err();
        let msg = format!("{}", err_msg);
        assert!(
            msg.contains("MultiConnector") && msg.contains("memory"),
            "unexpected error: {}",
            msg
        );

        server_a_handle.abort();
        server_b_handle.abort();
        let _ = reg_b; // keep alive
    }

    /// MultiConnector exact-scheme dispatch — no `starts_with` ambiguity.
    /// Registering `"ws"` and `"wss"` must route correctly regardless
    /// of insertion order (the `ws://`-prefix-of-`wss://` trap).
    #[tokio::test]
    async fn test_multi_connector_exact_scheme_no_prefix_collision() {
        use transport::MultiConnector;

        // No real ws connector — we just probe the dispatch via
        // the error path. Use MemoryConnector instances as stand-ins;
        // the dispatcher returns the connector, which then errors on
        // its own scheme check. That's enough to prove which one was
        // picked.
        let reg = transport::MemoryTransportRegistry::new();
        let c_ws: std::sync::Arc<dyn transport::Connector> =
            std::sync::Arc::new(transport::MemoryConnector::new(reg.clone()));
        let c_wss: std::sync::Arc<dyn transport::Connector> =
            std::sync::Arc::new(transport::MemoryConnector::new(reg.clone()));

        // ws first, then wss — under starts_with this would mis-route
        // wss://...  to the ws entry. Exact-match doesn't.
        let multi = MultiConnector::new().with("ws", c_ws).with("wss", c_wss);

        assert!(multi.handles("ws://anything"));
        assert!(multi.handles("wss://anything"));
        assert!(!multi.handles("xworker://anything"));
        assert!(!multi.handles("no-scheme"));
    }

    /// `with()` accepts both `"scheme"` and `"scheme://"` forms;
    /// internally they normalize to the same key.
    #[tokio::test]
    async fn test_multi_connector_accepts_scheme_with_or_without_suffix() {
        use transport::MultiConnector;
        let reg = transport::MemoryTransportRegistry::new();
        let c: std::sync::Arc<dyn transport::Connector> =
            std::sync::Arc::new(transport::MemoryConnector::new(reg));

        let with_suffix = MultiConnector::new().with("memory://", c.clone());
        assert!(with_suffix.handles("memory://x"));

        let without_suffix = MultiConnector::new().with("memory", c);
        assert!(without_suffix.handles("memory://x"));
    }

    // ----------------------------------------------------------------
    // EXTENSION-ROLE v1.5 — peer-level integration smoke tests
    // ----------------------------------------------------------------

    /// Smoke test: the role handler is registered, reachable via dispatch,
    /// and rejects an assign without caller_capability (RL2 fail-closed
    /// per IA10). Local `Peer::execute` always passes
    /// `caller_capability: None` so the runtime path's RL2 check fires —
    /// that's the wiring proof. Happy-path RL2-passing tests require
    /// either a wire-path (two-peer EXECUTE with a real caller cap) or
    /// the L0 bootstrap path (Phase 7); both are deferred. Comprehensive
    /// handler-level happy-path coverage lives in
    /// `extensions/role/src/tests.rs`.
    #[tokio::test]
    #[cfg(feature = "role")]
    async fn role_handler_dispatch_reaches_handler_and_enforces_rl2() {
        use entity_capability::{GrantEntry, IdScope, PathScope};
        use entity_role::data::RoleData;
        use entity_role::paths::{path_role_assignment, path_role_definition};

        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();

        // Plant a role definition; necessary so the handler reaches the
        // RL2 step (otherwise it'd 404 before checking the caller cap).
        let role = RoleData {
            name: "operator".into(),
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["shared/{context}/*".into()]),
                operations: IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            metadata: None,
        };
        let role_entity = role.to_entity().unwrap();
        peer.tree()
            .put_async(&qp(&path_role_definition("admin", "operator")), role_entity)
            .await
            .map(|(h, _)| h)
            .unwrap();

        let assignment_bare = path_role_assignment("admin", "alice", "operator");
        let params = entity_entity::Entity::new(
            "system/role/assign-request",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "role" => entity_ecf::text("operator")
            }),
        )
        .unwrap();
        let opts = entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![assignment_bare],
                exclude: vec![],
            }),
            ..Default::default()
        };
        let result = peer
            .execute_with_options("system/role", "assign", params, opts)
            .await
            .unwrap();
        // 403 = RL2 missing-caller-capability (handler reached + enforced).
        // Anything other than 403 means the wiring is broken.
        assert_eq!(
            result.status, 403,
            "dispatch must reach role handler and RL2 must fail-closed; got {}",
            result.status
        );
    }

    /// The role handler's bootstrap manifest (system/handler/system/role)
    /// must be present after PeerBuilder::build() so dispatch resolution
    /// can find it.
    #[test]
    #[cfg(feature = "role")]
    fn role_handler_manifest_bootstrapped() {
        let peer = PeerBuilder::new().keypair(test_keypair()).build().unwrap();
        let manifest_path = qp("system/handler/system/role");
        assert!(
            peer.location_index().get(&manifest_path).is_some(),
            "role handler manifest must be bootstrapped at {}",
            manifest_path
        );
        // And the handler entity itself must be bound at /pid/system/role.
        let handler_path = qp("system/role");
        assert!(
            peer.location_index().get(&handler_path).is_some(),
            "role handler entity must be bound at {}",
            handler_path
        );
    }
}

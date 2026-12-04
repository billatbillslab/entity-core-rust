//! EXTENSION-NETWORK §5 — application-level keepalive (Amendment 12
//! rung 2; completes the §A3 liveness floor with rung 1).
//!
//! ⛔ **§5.0 `[MUST]` (`EXTENSION-NETWORK` 1.12) — BOTH ends run the loop.**
//! *"A peer MUST run §5.4's keepalive loop on every established connection it
//! holds open on a full-duplex transport — inbound or outbound, whichever side
//! dialed it — from the moment the connection is established for as long as it
//! holds it."* The loop is owed **for holding the connection, not for using
//! it**, so whether this peer also reuses an accepted connection for its own
//! outbound dispatch is irrelevant to the obligation.
//!
//! **The accepting end used to run none, and that was the defect rather than
//! an alternative design.** The reasoning it rested on — *the serve loop sees
//! an inbound connection die as a read error* — is true only of a counterpart
//! that closes. A counterpart that **stops without closing** (a dropped NAT
//! mapping, a frozen host, a stalled event loop) produces no read error on an
//! idle connection, so this end's `system/peer/status/{peer}` — which is its
//! own view — stayed `connected` forever, §5.4a's escalation was never opened,
//! and §4.1's reconnect never fired. §9.2 (*"The responder detects connection
//! loss via keepalive failure (§5)"*) relies on this.
//!
//! One loop per **binding** — a pooled outbound endpoint or a registered
//! inbound one ([`Role`]) — spawned when the endpoint takes its slot; the loop
//! exits when the endpoint stops being the binding for that peer. Each tick
//! (§5.4): skip the ping when the connection
//! exchanged messages within the last interval (§12.2 adaptive
//! suppression — any successful exchange resets the missed counter);
//! otherwise EXECUTE `ping` on `system/protocol/connect` (§5.1) with a
//! `system/network/ping` payload and a `timeout_ms` deadline. On
//! `max_missed` consecutive misses: write `suspect`, wait the
//! `timeout_ms` grace, and if the peer hasn't recovered write
//! `disconnected` (reason `keepalive-miss`) and evict — the §5.4
//! escalation the rung-1 transport-error demotion defers to.
//!
//! §5.1 pins that transport-level pings (e.g. WebSocket RFC 6455) do
//! NOT replace this loop — a peer can be TCP-alive but
//! protocol-unresponsive; implementations MUST NOT disable app-level
//! keepalive because transport pings are active.
//!
//! **Ownership:** the loop holds the pool and its own endpoint WEAKLY.
//! The pool (`Arc<RemoteState>`) is owned by the `Peer`; when the peer
//! is dropped the upgrade fails and the loop exits — a keepalive task
//! must never keep a dropped peer's connection (or stores) alive.
//!
//! **§5.4a — the escalation outlives the binding, `[MUST]`.** What the
//! loop must NOT do is treat "my binding is gone" as "nothing is owed".
//! The §A1 transport-error demotion evicts the binding *as* it writes
//! `suspect` — one event — so a loop that returns on sight of a missing
//! binding destroys the §5.4 `suspect → disconnected` escalation at the
//! moment it becomes owed: the peer stays `suspect` forever, the
//! disconnect subscription never fires, and §4.1 reconnect never
//! triggers on the transport-error-first path (the common one). On an
//! unbound tick the loop therefore takes §5.4's own grace step first
//! and escalates from [`escalate_unbound_suspect`].
//!
//! **Liveness criterion:** any EXECUTE_RESPONSE that arrives counts as
//! protocol-liveness even if its status is non-200 — the peer
//! demonstrably received, processed, and answered a frame. Only a
//! transport error / deadline miss increments `missed`. (Keeps the
//! floor honest against peers that haven't built the ping op yet;
//! flagged for the cross-impl convergence pass.)
//!
//! **§A4 write discipline (rung-2 ruling 1):** the status entity is
//! TRANSITION-written only — keepalive successes update impl-internal
//! freshness (`RemoteEndpoint::last_activity_ms`, which §5.4 adaptive
//! suppression already needs) and MUST NOT rewrite the tree entity.
//! `last_seen` is a snapshot taken at a transition write (on a
//! demotion, the demotion's evidence — the last moment we actually
//! heard from the peer), never a cadence refresh.

use std::sync::{Arc, Weak};

use entity_hash::Hash;
use entity_store::ContentStore;

use crate::liveness::{
    demote_peer_on_keepalive_miss, episode_failing_since, now_ms, read_peer_status,
    write_peer_status,
};
use crate::peer_status::PEER_STATUS_REASON_KEEPALIVE_MISS;
use crate::peer_status::{
    PeerStatusData, PEER_STATUS_CONNECTED, PEER_STATUS_DISCONNECTED, PEER_STATUS_SUSPECT,
};
use crate::remote::{RemoteEndpoint, RemoteState};
use crate::PeerShared;

/// §2.3 keepalive configuration (spec defaults; §12.4 makes effective
/// values impl-defined). `enabled: false` is a test/embedder escape
/// hatch only — a NETWORK-conformant peer keeps it on (§12.1).
#[derive(Debug, Clone)]
pub struct KeepaliveConfig {
    /// Ping interval, ms (§2.3 default 30000).
    pub interval_ms: u64,
    /// Pong timeout, ms (§2.3 default 10000).
    pub timeout_ms: u64,
    /// Missed pongs before failure (§2.3 default 3).
    pub max_missed: u32,
    /// Run the loop at all. Defaults to true.
    pub enabled: bool,
}

impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            interval_ms: 30_000,
            timeout_ms: 10_000,
            max_missed: 3,
            enabled: true,
        }
    }
}

impl KeepaliveConfig {
    /// §5.4.1's detection bound `[MUST]`: the time from the last answered
    /// exchange within which §5.4's loop writes `suspect` —
    /// `(max_missed + 1) × interval_ms + max_missed × timeout_ms`
    /// (`EXTENSION-NETWORK` 1.15 ③). `disconnected` follows one grace period
    /// (`timeout_ms`) later.
    ///
    /// ⚠ **150 s at the defaults, where 1.11–1.14 said ≈ 100 s.** The old
    /// figure came from `interval_ms × max_missed + timeout_ms`, which
    /// under-counts twice: adaptive suppression lets the first ping wait up to
    /// **two** intervals after the last exchange, and each miss costs a sleep
    /// **plus** a `timeout_ms` wait rather than one `timeout_ms` at the end.
    /// 1.15 corrected the stated bound to what the loop already computed, so
    /// this is arithmetic the implementation always obeyed and never named.
    ///
    /// Exposed because *"an implementation MUST demote within this bound;
    /// consumers MAY rely on it"* — a bound a consumer may rely on and cannot
    /// read is a bound stated twice, in prose, in two repos.
    pub fn detection_bound_ms(&self) -> u64 {
        (self.max_missed as u64 + 1)
            .saturating_mul(self.interval_ms)
            .saturating_add((self.max_missed as u64).saturating_mul(self.timeout_ms))
    }

    /// The `disconnected` escalation bound: [`Self::detection_bound_ms`] plus
    /// one grace period — 160 s at the defaults (§5.4.1).
    pub fn disconnect_bound_ms(&self) -> u64 {
        self.detection_bound_ms().saturating_add(self.timeout_ms)
    }
}

/// Which binding this loop watches — the two registries `RemoteState` keeps
/// (§6.5.1b's dial/accept asymmetry), not two behaviours.
///
/// §5.0 makes the loop identical on both: *"inbound or outbound, whichever side
/// dialed it."* All this selects is **which map the loop re-reads each tick to
/// decide whether it is still the binding** — `conns` for a dialed connection,
/// `inbound` for an accepted one. A loop that checked only `conns` would exit on
/// its first tick when spawned for an accepted connection, which is the shape a
/// naive "just call `spawn_keepalive` there too" produces: silently no loop, and
/// indistinguishable from the bug it was meant to fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// This peer dialed; the endpoint is the pooled outbound binding.
    Dialed,
    /// The counterpart dialed; the endpoint is the registered
    /// `InboundReentryEndpoint` for this accepted connection (§6.11(b)).
    Accepted,
}

/// §5.0 `[SHOULD]` — draw each sleep uniformly at random from
/// `[0.75 × interval_ms, interval_ms]`.
///
/// **Why it is not cosmetic.** Two loops started together at establishment —
/// which is exactly what both-ends keepalive produces — stay in lockstep
/// forever on a fixed interval, so each tick has both ends pinging within
/// microseconds of each other and the idle cost is two pings per interval
/// indefinitely. Jitter makes them drift apart, after which the end that wakes
/// shortly **after** answering the other's ping observes recent activity (§5.4)
/// and sends nothing: *"typically one per interval in total once the two loops
/// have desynchronized."*
///
/// **The detection bound is unchanged by jitter** — jitter only ever
/// *shortens* a sleep, so a missed-pong escalation cannot be pushed out past
/// the envelope §A3 promises a consumer.
///
/// ⚠ **The bound itself is `(max_missed + 1) × interval_ms + max_missed ×
/// timeout_ms` — 150 s at the defaults, not 100 s (`EXTENSION-NETWORK` §5.4.1,
/// 1.15 ③).** This comment read `interval_ms × max_missed + timeout_ms`, which
/// is what 1.11–1.14 stated and is **not what §5.4's loop computes**: adaptive
/// suppression lets the first ping wait up to two intervals after the last
/// exchange, and each miss costs up to one sleep **plus** one `timeout_ms`
/// wait, not one `timeout_ms` once at the end. 1.15 restates the bound as the
/// pseudocode actually computes it rather than changing any behaviour — so
/// nothing here moves, and the number a consumer may rely on does. Getting
/// this wrong in a doc comment is how a conformance claim is made against the
/// wrong envelope, which is why it is corrected rather than left as prose
/// nobody executes. [`KeepaliveConfig::detection_bound_ms`] computes it, and
/// `the_detection_bound_is_150s_at_defaults` pins it.
/// **The floor is clamped to 1ms for any non-zero interval**, because the
/// arithmetic floor is not: `0.75 × 1ms` truncates to 0 in integer milliseconds,
/// and a zero-length sleep is a hot loop — a worse failure than a cadence that is
/// one millisecond off. The clamp cannot push a draw above `interval_ms` (it only
/// raises a floor that is already below it), so the upper bound the detection
/// envelope depends on is untouched.
fn jittered_interval_ms(interval_ms: u64) -> u64 {
    if interval_ms == 0 {
        return 0;
    }
    let floor = (interval_ms.saturating_mul(3) / 4).max(1);
    let span = interval_ms.saturating_sub(floor);
    if span == 0 {
        return interval_ms;
    }
    floor + (rand::random::<u64>() % (span + 1))
}

/// Cross-platform sleep (native tokio timer / WASM gloo timer).
#[cfg(not(target_arch = "wasm32"))]
async fn sleep_ms(ms: u64) {
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
}
#[cfg(target_arch = "wasm32")]
async fn sleep_ms(ms: u64) {
    gloo_timers::future::TimeoutFuture::new(ms as u32).await;
}

/// Await `fut` with a deadline; `None` on timeout.
#[cfg(not(target_arch = "wasm32"))]
async fn with_deadline<F: std::future::Future>(ms: u64, fut: F) -> Option<F::Output> {
    tokio::time::timeout(std::time::Duration::from_millis(ms), fut)
        .await
        .ok()
}
#[cfg(target_arch = "wasm32")]
async fn with_deadline<F: std::future::Future>(ms: u64, fut: F) -> Option<F::Output> {
    use futures::future::{select, Either};
    let timer = gloo_timers::future::TimeoutFuture::new(ms as u32);
    futures::pin_mut!(timer);
    futures::pin_mut!(fut);
    match select(timer, fut).await {
        Either::Left(_) => None,
        Either::Right((out, _)) => Some(out),
    }
}

/// Everything one keepalive loop needs, with the pool + endpoint held
/// weakly (see the module doc's ownership rule). Stores/keypair are
/// cheap shared handles; they don't keep the peer "running".
struct KeepaliveCtx {
    pool: Weak<RemoteState>,
    endpoint: Weak<dyn RemoteEndpoint>,
    content_store: Arc<dyn ContentStore>,
    pipeline: Arc<dyn entity_store::WritePipeline>,
    local_peer_id: String,
    peer_id: String,
    /// The remote's `system/peer` content hash — the positional key of
    /// its status entity. Captured at spawn, when the endpoint is still
    /// alive, because the §5.4a escalation writes status precisely when
    /// the endpoint is gone and cannot be asked for it.
    remote_identity_hash: Hash,
    /// Which registry holds this loop's binding (§6.5.1b). See [`Role`].
    role: Role,
    cfg: KeepaliveConfig,
}

impl KeepaliveCtx {
    /// Upgrade the weak pair and confirm `endpoint` is still the binding for
    /// `peer_id` **in its own registry**. `None` ⇒ the loop must exit (peer
    /// dropped, endpoint dropped, or binding replaced/evicted).
    fn live_binding(&self) -> Option<(Arc<RemoteState>, Arc<dyn RemoteEndpoint>)> {
        let pool = self.pool.upgrade()?;
        let endpoint = self.endpoint.upgrade()?;
        let bound = match self.role {
            Role::Dialed => pool.get(&self.peer_id)?,
            Role::Accepted => pool.get_inbound(&self.peer_id)?,
        };
        if !Arc::ptr_eq(&bound, &endpoint) {
            return None;
        }
        Some((pool, endpoint))
    }
}

/// Spawn the §5 keepalive loop for one freshly-bound endpoint — **the dialed
/// and the accepted case alike (§5.0; `EXTENSION-NETWORK` 1.12)**.
///
/// For [`Role::Dialed`] call ONLY for the endpoint that won its pool slot (the
/// race loser's endpoint is dropped and must not ping). For [`Role::Accepted`]
/// call at `register_inbound`, once the handshake has established. Either way
/// the loop exits by itself when the endpoint stops being the binding for
/// `peer_id` in its registry.
///
/// **`http` is not a caller of this `[MUST]` (§5.0).** On a half-duplex-per-
/// connection transport the accepting end cannot send a request on the
/// connection it accepted, so *"the loop is run by the end that originates
/// requests on it, and the accepting end runs none on that connection"*;
/// `http-poll` has no session and carries no EXECUTE, so neither end runs one.
/// This is why the accepted-side call site is `connection::handle_connection` —
/// the stream-transport accept loop — and not a shared dispatch entry point that
/// the http session path also reaches.
pub(crate) fn spawn_keepalive(
    shared: &PeerShared,
    peer_id: String,
    endpoint: &Arc<dyn RemoteEndpoint>,
    role: Role,
) {
    if !shared.config.keepalive.enabled {
        return;
    }
    let ctx = KeepaliveCtx {
        pool: Arc::downgrade(&shared.remote),
        endpoint: Arc::downgrade(endpoint),
        content_store: shared.content_store.clone(),
        pipeline: shared.pipeline.clone(),
        local_peer_id: shared.peer_id.as_str().to_string(),
        peer_id,
        remote_identity_hash: endpoint.remote_identity_hash(),
        role,
        cfg: shared.config.keepalive.clone(),
    };
    crate::runtime::spawn(keepalive_loop(ctx));
}

/// §5.4 adaptive suppression — *"Any successful message exchange in the last
/// `interval_ms` suppresses the ping and resets the missed counter"* — with the
/// exclusion that sentence carries.
///
/// ⛔ **A loop's own ping is NOT activity for that loop `[MUST]` (§5.4).** *"A
/// ping proves liveness only at the instant it is answered, and counting it
/// would let the end that pings skip every other tick — so the end that pings
/// keeps its cadence, and the other end, observing those pings, stays silent."*
///
/// `own_ping_mark` is the value `last_activity_ms` held immediately after this
/// loop's own last ping. Every successful dispatch stamps `last_activity_ms`,
/// and this loop's ping is one of them, so without the `!=` the loop reads its
/// own pong back as traffic.
///
/// **The exclusion is load-bearing only once the sleep is jittered, which is why
/// the two landed together.** On a fixed interval `now - last_activity` came out
/// a hair ABOVE `interval_ms` and the suppression missed by luck; a jittered
/// sleep is `≤ interval_ms` by construction, so EVERY tick would have suppressed
/// and the loop would have gone permanently silent after its first ping — a
/// keepalive that stops pinging, which is worse than the gap §5.0 closes.
///
/// An **inbound** ping this peer answered is activity and does suppress — §5.4
/// names it explicitly — and reaches this through a stamp the loop did not make.
fn should_suppress_ping(
    last_activity_ms: u64,
    own_ping_mark: u64,
    now: u64,
    interval_ms: u64,
) -> bool {
    last_activity_ms != 0
        && last_activity_ms != own_ping_mark
        && now.saturating_sub(last_activity_ms) < interval_ms
}

/// §5.4 `keepalive_loop`.
async fn keepalive_loop(ctx: KeepaliveCtx) {
    let cfg = ctx.cfg.clone();
    let mut missed: u32 = 0;
    let mut sequence: u64 = 0;
    // The stamp this loop's own last ping left — see `should_suppress_ping`.
    let mut own_ping_mark: u64 = 0;

    loop {
        sleep_ms(jittered_interval_ms(cfg.interval_ms)).await;

        // The loop's own no-clobber discipline: only the current pooled
        // binding pings and writes liveness. Peer dropped or binding
        // replaced/evicted → a newer connection (with its own loop) owns
        // liveness now.
        //
        // §5.4a: losing the binding does NOT end the failure episode.
        // Take §5.4's grace step before concluding anything (see
        // [`escalate_after_grace`]), then hand off or escalate.
        let Some((_pool, endpoint)) = ctx.live_binding() else {
            escalate_after_grace(&ctx).await;
            if ctx.live_binding().is_some() {
                // Our own endpoint was re-bound during the grace —
                // §5.4's `reconnected(peer_id)` branch, and nobody else
                // spawned a loop for it. Keep watching.
                missed = 0;
                continue;
            }
            return;
        };

        // §5.4 adaptive suppression: skip ping during active exchange;
        // any successful exchange resets the missed counter. Observed
        // activity is impl-internal freshness only (§A4) — the tree
        // entity is written solely on a suspect→connected recovery.
        //
        // The predicate carries §5.4's exclusion — see `should_suppress_ping`.
        // ⭐ **1.15 ①: the accepting end does not ping a client-style
        // initiator `[MUST]`** (`EXTENSION-NETWORK` §5.0). A ping is a request,
        // and core §4.1 forbids a responder to send an unsolicited request to
        // an initiator that has not shown it accepts inbound dispatch — such a
        // peer does not read inbound EXECUTEs, and the request **corrupts its
        // next read**. So this is not politeness: pinging a browser or a CLI
        // that only dials actively breaks it.
        //
        // ⛔ **`continue` — NOT a miss.** The loop keeps its cadence and keeps
        // re-checking the gate (the initiator may ping at any time), but it
        // counts nothing: *"until then the accepting end detects the loss of
        // that connection by transport failure alone."* Incrementing `missed`
        // here would demote every client-style initiator to `suspect` within
        // the detection bound and close a connection that was never broken —
        // the exact harm 1.14 removed from the core-only-dialer case, re-made
        // one rule over.
        //
        // The gate lives on the endpoint rather than on `Role` because the
        // answer is a property of the COUNTERPART, not of which side dialed:
        // `may_originate_keepalive` is `true` for every dialed endpoint by
        // default and is flipped on an accepted one by the initiator's own
        // first ping.
        if !endpoint.may_originate_keepalive() {
            tracing::trace!(
                remote_peer = %ctx.peer_id,
                "keepalive gated: initiator has not shown it serves inbound requests (1.15 ①)"
            );
            continue;
        }

        let last_activity = endpoint.last_activity_ms();
        if should_suppress_ping(last_activity, own_ping_mark, now_ms(), cfg.interval_ms) {
            missed = 0;
            recover_connected(&ctx, &endpoint, last_activity).await;
            continue;
        }

        sequence += 1;
        if ping_scoped(&ctx, &endpoint, sequence, cfg.timeout_ms).await {
            missed = 0;
            // Read the stamp our own ping just left, so the next tick can tell
            // it apart from somebody else's traffic.
            own_ping_mark = endpoint.last_activity_ms();
            recover_connected(&ctx, &endpoint, now_ms()).await;
            continue;
        }

        missed += 1;
        tracing::debug!(
            remote_peer = %ctx.peer_id,
            missed = missed,
            max_missed = cfg.max_missed,
            "keepalive miss"
        );
        if missed < cfg.max_missed {
            continue;
        }

        // §5.4 escalation: suspect → grace → disconnected. The suspect
        // write happens only while we are still the bound connection —
        // but if we lost the binding between the ping and here, the §A1
        // seam demoted underneath us and §5.4a still owes the follow-up.
        if ctx.live_binding().is_none() {
            escalate_after_grace(&ctx).await;
            return;
        }
        let mut data = PeerStatusData::bare(endpoint.remote_peer_id(), PEER_STATUS_SUSPECT);
        data.reason = Some(PEER_STATUS_REASON_KEEPALIVE_MISS.to_string());
        data.last_error = Some(format!("{} consecutive keepalive misses", missed));
        data.last_seen = last_seen_snapshot(endpoint.as_ref());
        data.failing_since = episode_failing_since(
            ctx.content_store.as_ref(),
            ctx.pipeline.as_ref(),
            &ctx.local_peer_id,
            &endpoint.remote_identity_hash(),
        )
        .await;
        write_peer_status(
            ctx.content_store.as_ref(),
            ctx.pipeline.as_ref(),
            &ctx.local_peer_id,
            &endpoint.remote_identity_hash(),
            &data,
        )
        .await;

        let grace_start = now_ms();
        sleep_ms(cfg.timeout_ms).await;

        // reconnected(peer_id)? Either a re-dial replaced the binding
        // (the new connection wrote its own `connected` and runs its own
        // loop — we just exit), or traffic resumed on THIS connection
        // during the grace (recover to connected and keep looping).
        //
        // Losing the binding here means the §A1 seam evicted during our
        // grace. The grace has already elapsed, so §5.4a's escalation is
        // owed NOW — with no second sleep, and with whatever `reason`
        // opened the episode.
        let Some((pool, endpoint)) = ctx.live_binding() else {
            escalate_unbound_suspect(&ctx).await;
            return;
        };
        if endpoint.last_activity_ms() > grace_start {
            missed = 0;
            recover_connected(&ctx, &endpoint, endpoint.last_activity_ms()).await;
            continue;
        }

        // Connection failed: disconnected (reason keepalive-miss) +
        // guarded eviction. The write fires the disconnect subscription
        // → the §4.1 reconnect continuation (rung 3) composes here.
        demote_peer_on_keepalive_miss(
            pool.as_ref(),
            ctx.content_store.as_ref(),
            ctx.pipeline.as_ref(),
            &ctx.local_peer_id,
            &ctx.peer_id,
            &endpoint,
        )
        .await;
        return;
    }
}

/// §5.4's `escalate_after_grace(peer_id, timeout_ms)` for the entry
/// point the pseudocode reaches with `not bound(peer_id)`: sleep the
/// grace, then escalate if the episode is still open.
///
/// **The sleep comes first, and that ordering is normative (§5.4a).**
/// The §A1 eviction and its `suspect` write are not one atomic event —
/// the eviction lands under the pool lock and the status write follows
/// it — so a status read taken at eviction time can still see
/// `connected` and wrongly conclude nothing is owed.
async fn escalate_after_grace(ctx: &KeepaliveCtx) {
    sleep_ms(ctx.cfg.timeout_ms).await;
    escalate_unbound_suspect(ctx).await;
}

/// §5.4a `[MUST]` — complete the `suspect → disconnected` escalation for
/// a peer whose connection is already gone. Returns whether it fired.
///
/// This is the write the §A1 transport-error demotion leaves owed: that
/// seam evicts the binding as it writes `suspect`, so by the time the
/// escalation comes due there is no connection to escalate *on*. The
/// escalation belongs to the failure EPISODE, not to the connection.
///
/// **The guard is the status entity, not the binding** — deliberately,
/// because there is no binding here — and §5.4a pins it as scope, not
/// defensive coding: escalate ONLY from `suspect`, i.e. only where a
/// failure episode is genuinely open. That is what keeps this off the
/// ordinary teardown paths. The §10.2 dispatch fallback and the RELAY
/// terminal hop evict WITHOUT demoting (liveness.rs, ruling E), so those
/// bindings are still `connected`; a released or shut-down peer is
/// already `disconnected`. Neither is `suspect`, so neither escalates.
/// *"An implementation that escalates on any unbound peer rather than on
/// any `suspect` peer converts this rule into a new defect."*
///
/// **`reason` is carried, not chosen (§5.4a `[MUST]`)** — the escalating
/// write repeats whatever the demotion that OPENED the episode wrote:
/// `transport-error` from the §A1 seam, `keepalive-miss` from an idle
/// miss. Re-stamping to `keepalive-miss` on the seam path would assert
/// pings that were never sent (the connection was gone before the loop
/// could send one) and would erase the only signal that distinguishes
/// the transport-first path. An absent `reason` is preserved as absent:
/// §A2 leaves it OPTIONAL to emit, and inventing one here is the same
/// overclaim in the other direction.
async fn escalate_unbound_suspect(ctx: &KeepaliveCtx) -> bool {
    let Some(pool) = ctx.pool.upgrade() else {
        // The peer itself is gone; there is no tree to write a liveness
        // observation into that anyone will read.
        return false;
    };
    // §5.4's `reconnected(peer_id)`: ANY live binding (a re-dialed
    // outbound, or a §6.11(b) inbound reentry) means the peer is back
    // and whoever bound it owns liveness — it wrote its own `connected`
    // and, on the outbound path, runs its own loop.
    if pool.get(&ctx.peer_id).is_some() || pool.get_inbound(&ctx.peer_id).is_some() {
        return false;
    }

    // ⛔ A status that could not be READ escalates nothing (logged): the
    // guard is the record, and an episode this peer cannot see is not one it
    // may close.
    let prev = match read_peer_status(
        ctx.content_store.as_ref(),
        ctx.pipeline.as_ref(),
        &ctx.local_peer_id,
        &ctx.remote_identity_hash,
    )
    .await
    {
        Ok(Some(prev)) => prev,
        Ok(None) => return false,
        Err(e) => {
            tracing::warn!(
                remote_peer = %ctx.peer_id,
                error = %e,
                "keepalive: the peer-status could not be read; the §5.4a escalation is not written"
            );
            return false;
        }
    };
    if prev.status != PEER_STATUS_SUSPECT {
        return false;
    }

    let mut data = PeerStatusData::bare(&ctx.peer_id, PEER_STATUS_DISCONNECTED);
    data.reason = prev.reason.clone();
    data.last_error = Some(format!(
        "connection gone and no reconnect within the {}ms §5.4 grace",
        ctx.cfg.timeout_ms
    ));
    // §A4: the demotion snapshot the opening write already took — the
    // endpoint that observed it is gone, so there is nothing fresher.
    data.last_seen = prev.last_seen;
    data.failing_since = episode_failing_since(
        ctx.content_store.as_ref(),
        ctx.pipeline.as_ref(),
        &ctx.local_peer_id,
        &ctx.remote_identity_hash,
    )
    .await;
    write_peer_status(
        ctx.content_store.as_ref(),
        ctx.pipeline.as_ref(),
        &ctx.local_peer_id,
        &ctx.remote_identity_hash,
        &data,
    )
    .await;
    // No `mark_connection_closed` here, unlike the two demotion seams:
    // whoever evicted the binding was a demotion path (that is what the
    // `suspect` guard just established) and it already flipped the §3.13
    // record. A second write would be a redundant transition on an
    // entity whose discipline is write-on-transition.
    true
}

/// One §5.1 ping EXECUTE with a `timeout_ms` deadline. Returns whether
/// the peer demonstrated protocol-liveness (any response arrived).
///
/// ⛔ **The ping is sent as a BARE connect-path EXECUTE — no `author`, no
/// `capability` `[MUST]` (§4.2; §3.3's connect exception).** Connect is
/// pre-authorized *"in any connection state — before and after establishment"*,
/// and the exception *"exempts the path from carrying `author` and
/// `capability`"*. So the canonical shape of a `ping` is the bare one, and the
/// authenticated form this function used to send was an accident of routing it
/// through `send_execute`.
///
/// **It was not a harmless accident, and §5.0 is what made it fatal.**
/// `send_execute` resolves an **originating capability** and refuses locally
/// when the endpoint holds none. On an ACCEPTED connection that capability is
/// the §6.5 reciprocal grant the dialer mints for us after channel-open — and a
/// dialer that never mints one (every `perform_connect` caller: `srflx.rs`'s
/// reflexive probes, `carrier.rs`'s signaling carrier, any conformance client)
/// leaves the acceptor permanently unable to **construct** its ping. Every tick
/// then failed before a byte left the host, counted as a miss, and after
/// `max_missed` the acceptor demoted and EVICTED a connection that was alive,
/// readable and writable in both directions.
///
/// That is a failure the §5.0 unit introduced and nothing in the ruling warns
/// about: the loop was the new part, and the ping it reused had been correct for
/// as long as only dialers ran it. Measured by
/// `a12_a_context_free_dialer_answers_the_acceptors_ping`, which reddened at
/// `disconnected` / `keepalive-miss` against a healthy connection.
///
/// One shape for both roles, rather than a bare form for acceptors and an
/// authenticated one for dialers: a conditional here would mean the two roles
/// send different bytes for one operation, and the cohort already has the
/// unauthenticated form as the measured one (`entity-core-go`'s
/// `pingServedOnceEstablished` control pings unauthenticated, and 0.8.2.6 is why
/// we serve it).
/// ⛔ **One ping, in its own write scope** (K-48). A ping writes nothing and
/// depends on no write, so its frame waits for nothing. Unscoped, the frame's
/// `commit_now` waited for every write any road took outside a scope, and one
/// such write refused for quota failed every ping: a full disk demoted every
/// peer it was connected to.
async fn ping_scoped(
    ctx: &KeepaliveCtx,
    endpoint: &Arc<dyn RemoteEndpoint>,
    sequence: u64,
    timeout_ms: u64,
) -> bool {
    let (pinged, kept) = entity_store::scope::run(ping(ctx, endpoint, sequence, timeout_ms)).await;
    pinged && kept.is_ok()
}

async fn ping(
    ctx: &KeepaliveCtx,
    endpoint: &Arc<dyn RemoteEndpoint>,
    sequence: u64,
    timeout_ms: u64,
) -> bool {
    // §5.2 ping params; alphabetic key order (ECF determinism).
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("sequence"),
            entity_ecf::Value::Integer(sequence.into()),
        ),
        (
            entity_ecf::text("timestamp"),
            entity_ecf::Value::Integer(now_ms().into()),
        ),
    ]));
    let Ok(params) = entity_entity::Entity::new("system/network/ping", data) else {
        return false;
    };
    // The fully-qualified §4.3 spelling, which is what an established peer uses.
    let uri = format!("/{}/{}", ctx.peer_id, entity_protocol::CONNECT_PATH);
    let request_id = endpoint.next_request_id();
    let Ok(execute) = entity_protocol::build_connect_execute_at(
        &uri,
        &request_id,
        "ping",
        &params,
        endpoint.active_hash_format(),
    ) else {
        return false;
    };
    let frame = entity_wire::encode_envelope(&entity_entity::Envelope::new(execute));
    let sent = endpoint.dispatch_raw(request_id, frame);
    match with_deadline(timeout_ms, sent).await {
        Some(Ok(resp)) => {
            if resp.status != 200 {
                // Alive but not answering ping properly (e.g. an impl
                // that hasn't built §5 yet). Counts as liveness — see
                // the module doc's liveness criterion.
                tracing::debug!(
                    remote_peer = %ctx.peer_id,
                    status = resp.status,
                    "keepalive ping answered with non-200; counting response as liveness"
                );
            }
            true
        }
        Some(Err(e)) => {
            tracing::debug!(remote_peer = %ctx.peer_id, error = %e, "keepalive ping transport error");
            false
        }
        None => {
            tracing::debug!(remote_peer = %ctx.peer_id, timeout_ms = timeout_ms, "keepalive ping timed out");
            false
        }
    }
}

/// §A4 transition guard: pong success / observed activity writes the
/// status entity ONLY when it is a genuine suspect→connected recovery
/// ("reconnection returns to connected", §3.13) — e.g. traffic resumed
/// during the grace window, or a pong answered after a rung-1
/// transport-error suspect. When the entity already says `connected`,
/// this is a no-op: no cadence rewrite, no subscriber fan-out, no CAS
/// accretion on an idle healthy connection (rung-2 ruling 1; per-tick
/// freshness lives in `RemoteEndpoint::last_activity_ms`).
///
/// The recovery write preserves `connected_at` and snapshots
/// `last_seen = seen_ms` — the observed activity that proved recovery.
///
/// ⛔ **A status this peer could not READ is not rewritten** (logged; the next
/// tick retries): written over as if absent, it dropped `connected_at` and the
/// `connection` ref.
async fn recover_connected(ctx: &KeepaliveCtx, endpoint: &Arc<dyn RemoteEndpoint>, seen_ms: u64) {
    let remote_hash = endpoint.remote_identity_hash();
    let path = format!(
        "/{}/{}",
        ctx.local_peer_id,
        PeerStatusData::relative_path(&remote_hash)
    );
    let read = match ctx.pipeline.lookup(&path).await {
        Ok(Some(h)) => ctx.content_store.load(&h).await,
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    let existing = match read {
        Ok(found) => found.and_then(|e| PeerStatusData::from_entity(&e).ok()),
        Err(e) => {
            tracing::warn!(
                path = %path,
                error = %e,
                "keepalive: the peer status could not be read; recovery not written"
            );
            return;
        }
    };
    if existing
        .as_ref()
        .is_some_and(|d| d.status == PEER_STATUS_CONNECTED)
    {
        return;
    }

    let mut data = PeerStatusData::bare(endpoint.remote_peer_id(), PEER_STATUS_CONNECTED);
    data.connected_at = existing.as_ref().and_then(|d| d.connected_at);
    data.connection = existing.as_ref().and_then(|d| d.connection.clone());
    data.last_seen = Some(seen_ms);
    write_peer_status(
        ctx.content_store.as_ref(),
        ctx.pipeline.as_ref(),
        &ctx.local_peer_id,
        &remote_hash,
        &data,
    )
    .await;
}

/// §A4 `last_seen` transition snapshot: the endpoint's impl-internal
/// freshness mark, as demotion evidence ("when I last heard from this
/// peer as of this transition"). Absent (`None`) when no successful
/// exchange was ever recorded — optional fields encode as absence.
pub(crate) fn last_seen_snapshot(endpoint: &dyn RemoteEndpoint) -> Option<u64> {
    match endpoint.last_activity_ms() {
        0 => None,
        ms => Some(ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §5.0 `[SHOULD]` — every sleep is drawn from `[0.75 × interval, interval]`,
    /// and the **upper** bound is the half that matters for conformance.
    ///
    /// *"jitter only shortens a sleep"*, which is what leaves §5.4.1's detection
    /// envelope (`interval_ms × max_missed + timeout_ms`) intact — the bound §A3
    /// promises a consumer it may rely on. A draw that ever exceeded `interval_ms`
    /// would push a missed-pong escalation out past that envelope, silently, on
    /// some runs and not others.
    #[test]
    fn jitter_stays_inside_the_section_5_0_window() {
        for interval in [1_000u64, 30_000, 7] {
            let floor = interval * 3 / 4;
            for _ in 0..512 {
                let drawn = jittered_interval_ms(interval);
                assert!(
                    drawn >= floor && drawn <= interval,
                    "§5.0: a sleep of {drawn}ms is outside [{floor}, {interval}]"
                );
            }
        }
        // A degenerate interval must still produce a usable sleep rather than 0:
        // a zero-length sleep is a hot loop, which is a worse failure than a
        // cadence that is one millisecond off. `0.75 × 1ms` truncates to 0 in
        // integer milliseconds, so the floor is clamped.
        assert_eq!(jittered_interval_ms(0), 0, "zero in, zero out — no panic");
        assert_eq!(
            jittered_interval_ms(1),
            1,
            "a 1ms interval must never sleep 0ms — the arithmetic floor truncates \
             to 0 and that is a hot loop"
        );
        for _ in 0..512 {
            assert!(jittered_interval_ms(2) >= 1, "nor a 2ms one");
        }
    }

    /// ⛔ §5.4 `[MUST]` — **a loop's own ping is not activity for that loop**, and
    /// an inbound ping this peer answered is.
    ///
    /// The four rows are the whole rule, and three of them are what a naive
    /// `now - last_activity < interval` test gets wrong once the sleep is
    /// jittered. Row 2 is the defect: it is the state the loop is in on **every**
    /// tick after its first successful ping, so a peer that suppresses there pings
    /// exactly once and then goes quiet for the life of the connection — while
    /// reporting itself as running a keepalive.
    #[test]
    fn a_loops_own_ping_is_not_activity_for_that_loop() {
        const INTERVAL: u64 = 1_000;
        // Row 1 — nothing has ever happened: ping.
        assert!(
            !should_suppress_ping(0, 0, 5_000, INTERVAL),
            "no recorded activity → ping (the always-ping path for endpoints that \
             do not track activity at all)"
        );
        // Row 2 — the only activity is our OWN last ping, well inside the
        // interval: ping anyway. This is the row.
        assert!(
            !should_suppress_ping(4_800, 4_800, 5_000, INTERVAL),
            "§5.4: our own pong is not activity for this loop — suppressing here \
             'would let the end that pings skip every other tick', and under a \
             jittered sleep it skips EVERY tick"
        );
        // Row 3 — somebody else's traffic inside the interval: suppress. Includes
        // an inbound ping this end answered, which §5.4 names explicitly.
        assert!(
            should_suppress_ping(4_800, 1_000, 5_000, INTERVAL),
            "§5.4: a successful exchange this loop did not make — an answered \
             inbound ping, or ordinary traffic — DOES suppress"
        );
        // Row 4 — somebody else's traffic, but stale: ping. Without this row the
        // suppression has no time bound and an idle connection is never probed.
        assert!(
            !should_suppress_ping(1_000, 500, 5_000, INTERVAL),
            "activity older than one interval does not suppress"
        );
    }

    /// A deferred store whose unscoped writes cannot be kept: what a write
    /// refused for quota, behind its back-off, looks like to `commit_now`.
    struct StuckQueue;

    impl entity_store::scope::Deferred for StuckQueue {
        fn commit(&self, _: entity_store::scope::ScopeId) -> entity_store::scope::CommitFuture {
            Box::pin(std::future::ready(Ok(())))
        }
        fn discard(&self, _: entity_store::scope::ScopeId) {}
        fn checkpoint(&self) -> entity_store::scope::CommitFuture {
            Box::pin(std::future::ready(Err(entity_store::StoreError::Full(
                "storage_full: a test's stuck queue".into(),
            ))))
        }
    }

    /// Records whether a frame got past `commit_now`, as every real
    /// endpoint's `dispatch_raw` calls it first.
    struct WireProbe {
        reached: std::sync::atomic::AtomicBool,
        capability: entity_entity::Entity,
        included: std::collections::HashMap<Hash, entity_entity::Entity>,
    }

    impl RemoteEndpoint for WireProbe {
        fn active_hash_format(&self) -> u8 {
            entity_hash::default_hash_format()
        }
        fn remote_peer_id(&self) -> &str {
            "probe"
        }
        fn remote_identity_hash(&self) -> Hash {
            Hash::zero()
        }
        fn capability(&self) -> &entity_entity::Entity {
            &self.capability
        }
        fn auth_included(&self) -> &std::collections::HashMap<Hash, entity_entity::Entity> {
            &self.included
        }
        fn next_request_id(&self) -> String {
            "req-probe".into()
        }
        fn transport_type(&self) -> &'static str {
            "probe"
        }
        fn dispatch_raw<'a>(
            &'a self,
            _request_id: String,
            _frame: Vec<u8>,
        ) -> crate::remote::DispatchFuture<'a> {
            Box::pin(async move {
                entity_store::scope::commit_now().await?;
                self.reached
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                Err(crate::PeerError::ConnectionError(
                    "the probe has no wire".into(),
                ))
            })
        }
    }

    /// ⛔ K-48: a write some other road took outside a scope, stuck on quota,
    /// must not stop a ping leaving. The ping writes nothing, so in its own
    /// scope it waits for nothing; unscoped (the mutation) it never reaches
    /// the wire, and liveness demotes the peer.
    #[tokio::test]
    async fn a_stuck_unscoped_write_does_not_stop_a_ping_leaving() {
        let stuck: Arc<dyn entity_store::scope::Deferred> = Arc::new(StuckQueue);
        entity_store::scope::register(&stuck);
        let probe = Arc::new(WireProbe {
            reached: std::sync::atomic::AtomicBool::new(false),
            capability: entity_entity::Entity::new("test/cap", b"\xa0".to_vec()).unwrap(),
            included: Default::default(),
        });
        let endpoint: Arc<dyn RemoteEndpoint> = probe.clone();
        let ctx = KeepaliveCtx {
            pool: Weak::new(),
            endpoint: Arc::downgrade(&endpoint),
            content_store: Arc::new(entity_store::MemoryContentStore::new()),
            pipeline: entity_store::Unhooked::over(Arc::new(
                entity_store::MemoryLocationIndex::new(),
            )),
            local_peer_id: "local".into(),
            peer_id: "probe".into(),
            remote_identity_hash: Hash::zero(),
            role: Role::Dialed,
            cfg: KeepaliveConfig::default(),
        };
        // The instrument moves: the same frame, unscoped, is held back.
        assert!(!ping(&ctx, &endpoint, 1, 1_000).await);
        assert!(
            !probe.reached.load(std::sync::atomic::Ordering::Relaxed),
            "unscoped, the frame waits on the stuck queue"
        );
        ping_scoped(&ctx, &endpoint, 2, 1_000).await;
        assert!(
            probe.reached.load(std::sync::atomic::Ordering::Relaxed),
            "a ping depends on no write, so it leaves"
        );
        drop(stuck);
    }
}

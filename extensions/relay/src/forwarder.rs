//! Mode F outbound-delivery seam (§3.1.1, §6.2.1).
//!
//! The [`RelayHandler`](crate::RelayHandler) owns the relay *logic* — `ttl_hops`
//! decrement and reject-at-zero, the terminal-vs-intermediate decision,
//! envelope opacity, and the Mode-S fallback — but actual network delivery is
//! delegated to an injected [`RelayForwarder`]. This keeps the relay extension
//! depending only on `core/*` (DAG discipline): the concrete forwarder that
//! touches the connection pool is wired in `core/peer`, where transport lives.
//!
//! **Envelope opacity is a hard contract on this seam (§9 / §10.4).** The
//! forwarder receives the inner envelope as an opaque [`Entity`] whose `data`
//! the wire codec preserves byte-for-byte. The forwarder MUST NOT decode,
//! re-encode, or substitute those bytes:
//! - **Intermediate hop:** carry the (ttl-decremented) `forward-request` to
//!   `next_hop` with the *same* inner entity in the outbound `included` set.
//! - **Terminal hop:** deliver the **bare inner envelope** to the destination
//!   as a normal inbound EXECUTE — exactly the bytes a direct connection would
//!   have carried. The destination needs no RELAY extension to receive it.
//!
//! When no forwarder is injected, the handler treats every destination as
//! unreachable and takes the §6.2.1 Mode-S fallback — the fully-local floor
//! that needs no live transport (and exercises the fallback conformance
//! vector).

use entity_entity::Entity;

/// The outcome of an attempted Mode-F delivery.
#[derive(Debug, Clone, PartialEq)]
pub enum ForwardOutcome {
    /// Delivered toward the destination via `next_hop` (terminal hop:
    /// `next_hop == destination`). Maps to `forward-result {status: forwarded}`.
    Forwarded { next_hop: String },
    /// No live session/route to the destination. The handler stores the inner
    /// envelope via the Mode-S fallback at the destination's peer-id namespace
    /// and returns `forward-result {status: queued-fallback}` (§6.2.1).
    Unreachable,
    /// ⛔ **A REFUSED HOP IS NOT AN UNREACHABLE ONE `[MUST]`**
    /// (`EXTENSION-RELAY` **1.8** §3.1.1; arch `ROUTING-2026-10-19-c` item 2).
    ///
    /// > *"A next relay that grants this relay nothing refuses the hop
    /// > `capability_denied`/403 (§5.4). **A refused hop is not an unreachable
    /// > one:** §6.2.1's fallback store is for a destination with no live
    /// > session and does not fire on a refusal."*
    ///
    /// ⛔ **THIS VARIANT DID NOT EXIST, AND ITS ABSENCE WAS A WRONG ANSWER IN
    /// BOTH DIRECTIONS.** `PeerRelayForwarder` matched `Ok(_resp) =>
    /// Forwarded` on **both** hops, so a next hop's `403` reached the caller
    /// as **`200 forwarded`** — the relay reporting success for a message
    /// nobody accepted. go had the identical defect and found it building
    /// `G-M-5` (*"a remote `403` decodes as a response, not an error"*); py's
    /// was the same shape written as `next_reachable = result.ok or
    /// result.result is not None`.
    ///
    /// ⚠ **py's grep, addressed to this seat: the tell is a reachability
    /// predicate written as a NEGATION OF SUCCESS.** The question is not *do
    /// you have a fallback condition* but *can a locally-generated refusal
    /// reach it?* With only two variants, `Unreachable` was the sole way to
    /// say *"not forwarded"*, so any refusal that did get noticed would have
    /// been **stored** — reinstating §6.2.1's fallback on a refusal, which
    /// 1.8 forbids in terms. The type is what keeps the two facts apart.
    ///
    /// ⚠ **Both legal shapes produce this** (go's refused row accepts either):
    /// sending the forward and passing the next hop's refusal back, or
    /// refusing at this relay's own gate after connecting on the grant it
    /// received. This tree does the latter where PD-2 denies and the former
    /// where the next hop does.
    Refused {
        /// The status to answer the caller with — `401` or `403` only from an
        /// intermediate hop (see `PeerRelayForwarder` for why a hop does not
        /// relay every status); any refusal of a terminal hop's carried
        /// `system/inbox:receive`, whose steps 1–4 are about this hop's deposit
        /// (`EXTENSION-INBOX` §3.2a).
        status: u32,
        /// §3.3's code for it, `capability_denied` for the PD-2 refusal.
        code: String,
        /// Diagnostic for the caller; names the hop, never the inner request.
        message: String,
    },
}

/// What the forwarder needs to deliver one hop. The inner envelope is opaque.
///
/// The handler is the single place that determines routing (the §3.1.1 per-hop
/// algorithm — source route / `next_hop` / route table); the forwarder only
/// transmits the determined hop. For an **intermediate** hop the handler hands
/// over the already-popped onward path in [`ForwardCtx::onward_route`] so the
/// forwarder re-encodes the outbound `forward-request` without re-deriving any
/// routing decision.
pub struct ForwardCtx<'a> {
    /// Terminal recipient — Base58 peer-id (§3.0).
    pub destination: &'a str,
    /// Resolved next hop to dial — Base58 peer-id (the handler computed it).
    pub next_hop: &'a str,
    /// True when `next_hop` resolves to `destination` itself — deliver the bare
    /// inner envelope (§3.1.1). False → forward a `forward-request` onward.
    pub is_terminal: bool,
    /// The `ttl_hops` value to carry onward (already decremented for this hop).
    pub ttl_hops: u32,
    /// **v1.1 source route, head already popped** (§3.1.1): the `route'` slice
    /// the intermediate-hop `forward-request` MUST carry (`route[1:]`). Empty for
    /// a single-hop / `next_hop`-only / table-routed hop. The forwarder sets the
    /// outbound `route` to this and `next_hop'` to its first element (or none),
    /// so a downstream receiver that reads `next_hop` first still resolves
    /// (cross-impl trap #3). Ignored on the terminal hop.
    pub onward_route: &'a [String],
    /// **v1.3 (§3.1)** — the originator's `expires_at`, carried onward
    /// UNCHANGED on an intermediate hop.
    ///
    /// This is a deadline the originator set, and §3.1 says a relay MUST NOT
    /// extend one. Dropping it is the same failure in slow motion: the next hop
    /// receives a request with no deadline, so if IT takes the §6.2.1 store
    /// fallback it holds the message under its own ceiling — or forever — and
    /// the originator's bound silently stops existing one hop in. The §8.1
    /// clamp is a *storage-side* decision made by whichever relay ends up
    /// holding the entry; it is not applied here, because clamping in transit
    /// would let each hop ratchet the deadline down by its own ceiling.
    /// Ignored on the terminal hop (nothing is stored there).
    pub expires_at: Option<i64>,
    /// The opaque inner envelope — `data` is the raw inner bytes; MUST NOT be
    /// decoded/re-encoded (§9).
    pub inner: &'a Entity,
    /// ⛔ **THE EXECUTING HANDLER'S OWN GRANT — PD-2's CEILING, AND THE
    /// FORWARDER CANNOT GET IT ANY OTHER WAY `[MUST]`** (§1.4 PD-2: *"The
    /// executing handler's grant is the gate, on all four dimensions"*;
    /// `EXTENSION-RELAY` 1.8 §3.1.1).
    ///
    /// ⭐ **Carried on the seam because only the handler knows it.** The
    /// forwarder is injected transport — it holds a connection pool, not a
    /// dispatch stack — so it has no way to read `ctx.handler_grant`, and a
    /// forwarder that re-derived *"the relay's grant"* from the tree itself
    /// would be answering a different question (*what grant exists* rather
    /// than *what grant is executing*). §1.4 is explicit that scope is decided
    /// by **authority provenance**: this dispatch spends `system/relay`'s
    /// grant, and this field is that grant.
    ///
    /// ⚠ **`None` is DENY, not ambient.** PD-2: *"A credential is not a grant
    /// — with no handler grant there is nothing to supply Dimensions 1-3 and
    /// the sub-dispatch is refused."* It is spelled as an `Option` rather than
    /// defaulted because a relay whose own grant is missing is exactly py's
    /// defect in reverse (theirs declared an **empty** own grant and PD-2 then
    /// refused every intermediate hop before the dial — five of their six
    /// PASS-7 route rows, for eleven rounds).
    ///
    /// ⚠ **The forward is gated AFTER the connect, never before** (arch
    /// `-19-b` §1, carried into 1.8): the relay connects, the next hop's
    /// policy delivers a grant in the `authenticate` response (§4.4), and
    /// *then* PD-2 runs with that grant as the presented credential.
    /// Connecting spends no handler's grant, so it is outside PD-2's scope.
    pub handler_grant: Option<&'a entity_capability::CapabilityToken>,
    /// ⛔ **v1.6 (§3.1.1, §3.5) — the destination's declared inbox, which makes
    /// the terminal hop a `system/inbox:receive` THIS relay authors** there,
    /// carrying the inner envelope's bytes unaltered as its content, admitted by
    /// the destination's carried admission (`EXTENSION-INBOX` §3.2a) — never
    /// the originator's request written onto this relay's session.
    ///
    /// The handler fills it from the destination's verified inbox-relay
    /// declaration ([`crate::InboxRelayResolver`]), on the terminal hop only.
    /// `None` — no declaration, or one naming no `inbox` — keeps the raw
    /// delivery, which a session admits on the request's own signature
    /// (core §4.2a); that interim is go's too, and is recorded in
    /// `docs/SPEC-AMBIGUITIES.md`.
    pub carried_inbox: Option<&'a str>,
}

/// Pluggable outbound delivery for Mode F. Implemented in `core/peer` over the
/// connection pool; absent → handler falls back to Mode S (§6.2.1).
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait RelayForwarder: Send + Sync {
    async fn forward(&self, ctx: ForwardCtx<'_>) -> ForwardOutcome;
}

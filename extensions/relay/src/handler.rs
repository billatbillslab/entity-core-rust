//! The `system/relay` handler (§4) — `:forward`, `:put`, `:poll`, `:advertise`.
//!
//! Capability gating (§5.2 `relay-forward` / `relay-put` / `relay-poll` /
//! `relay-advertise`) is enforced at the dispatch layer against the envelope
//! capability, exactly as for every other handler — the handler body carries no
//! cap checks (matches REGISTRY / DISCOVERY). The relay constructs **no**
//! cap-chain link (§5.1); the carried inner envelope's signature + chain are
//! verified by the *destination*, never here.
//!
//! Envelope opacity (§9): the inner envelope rides in the EXECUTE's `included`
//! set as an [`Entity`] referenced by `envelope_inner`. Its `data` is the raw
//! inner bytes, preserved byte-for-byte by the wire codec. The handler stores
//! and forwards it **without decoding it** — Mode-F delivery goes through the
//! injected [`RelayForwarder`] which carries the opaque bytes onward.

use std::collections::HashMap;
use std::sync::Arc;

use entity_ecf::Value;
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_NOT_SUPPORTED,
};
use entity_hash::Hash;
use entity_store::{ContentStore, EmitContext, LocationIndex, StoreError, WritePipeline};

use crate::data::{ForwardRequest, ForwardResult, PollRequest, PollResult, PutResult, StoreEntry};
use crate::forwarder::{ForwardCtx, ForwardOutcome, RelayForwarder};
use crate::resolver::{InboxRelayResolver, NopInboxRelayResolver};
use crate::result::{error, ok_result};
use crate::store::ModeStore;
use crate::{
    advertise_path, inner_store_path, is_valid_namespace, store_entry_path,
    CODE_EXPIRED_ON_ARRIVAL, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST, CODE_NAMESPACE_INVALID,
    CODE_NO_INBOX_RELAY, CODE_NO_ROUTE, CODE_PUT_BY_MISMATCH, CODE_STORAGE_FULL,
    CODE_TTL_EXHAUSTED, CODE_UNSUPPORTED_OPERATION, FORWARD_STATUS_FORWARDED,
    FORWARD_STATUS_QUEUED_FALLBACK,
};

const STATUS_BAD_GATEWAY: u32 = 502;
/// §4.3 / §8.2 — `storage_full` is a 507 (Insufficient Storage).
const STATUS_INSUFFICIENT_STORAGE: u32 = 507;

pub struct RelayHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler binds through ([`Self::with_pipeline`]);
    /// until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` — on a peer the dispatcher, whose synchronous write
    /// runs the consumers (the awaited write polled once).
    pipeline: Arc<dyn WritePipeline>,
    peer_id: String,
    qualified_pattern: String,
    store: ModeStore,
    /// Mode-F outbound delivery. `None` → every destination is treated as
    /// unreachable and takes the §6.2.1 Mode-S fallback (the local floor).
    forwarder: Option<Arc<dyn RelayForwarder>>,
    /// §3.5 inbox-relay resolver (the MX lookup). Default is a no-op → the
    /// fallback uses the default convention (or `no_inbox_relay` if disabled).
    inbox_relay_resolver: Arc<dyn InboxRelayResolver>,
    /// §9.5 "MX-required" posture. When `true`, the §6.2.1 fallback returns
    /// `no_inbox_relay`/502 instead of using the default-convention namespace.
    /// Default `false` (default convention on).
    disable_default_fallback: bool,
    /// **v1.3 §8.1** — the Mode-S retention CEILING in ms (`relay_store_retention`).
    /// `None` = enforce no ceiling (hold to the entry's own `expires_at`).
    /// When set it MUST also be published as `limits.max_retention_ms` (§4.1).
    store_retention_ms: Option<u64>,
    /// **v1.3 §8.2** — the relay-wide Mode-S store bound in bytes. `None` =
    /// unbounded. When set it MUST also be published as
    /// `limits.max_storage_bytes` (§4.1).
    max_storage_bytes: Option<u64>,
}

impl RelayHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/relay", local_peer_id);
        Self {
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            location_index,
            peer_id: local_peer_id,
            qualified_pattern,
            store: ModeStore::new(),
            forwarder: None,
            inbox_relay_resolver: Arc::new(NopInboxRelayResolver),
            disable_default_fallback: false,
            store_retention_ms: None,
            max_storage_bytes: None,
        }
    }

    /// ⭐ Bind through the awaited write pipeline (PLAN-2026-11-18-a step 4):
    /// a write that does not land answers its refusal's own pair (`500
    /// storage_error`, `409 cascade_depth_exceeded`, ...), never a stored
    /// entry. The pipeline is also the index this handler reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.location_index = pipeline.clone();
        self.pipeline = pipeline;
        self
    }

    /// Bind `path` → `hash`: `Some(refusal)` when the write did not land. A
    /// halt (committed, a consumer stopped the chain) answers as before.
    async fn bind(&self, path: &str, hash: Hash, what: &str) -> Option<HandlerResult> {
        let cascade = self
            .pipeline
            .set_async(path, hash, EmitContext::default())
            .await;
        entity_handler::write_refusal_result(&cascade, what)
    }

    /// Configure the §8.1 retention ceiling (`relay_store_retention`, ms).
    /// `0` is read as "no ceiling", matching the operator flag's 0-default.
    pub fn with_store_retention_ms(mut self, ms: u64) -> Self {
        self.store_retention_ms = (ms > 0).then_some(ms);
        self
    }

    /// Configure the §8.2 relay-wide store bound in bytes. `0` = unbounded.
    pub fn with_max_storage_bytes(mut self, bytes: u64) -> Self {
        self.max_storage_bytes = (bytes > 0).then_some(bytes);
        self
    }

    /// The §4.1 `limits` this relay actually enforces — what the self-advertise
    /// MUST publish. §8.1: "A Mode S relay that enforces a retention ceiling
    /// MUST publish it here"; §8.2's bound is published for the same reason.
    /// A limit that is enforced but unpublished configures behaviour no
    /// counterparty can observe before depending on it (§4.1).
    pub fn configured_limits(&self) -> crate::data::AdvertiseLimits {
        crate::data::AdvertiseLimits {
            max_envelope_size: None,
            max_storage_bytes: self.max_storage_bytes,
            max_retention_ms: self.store_retention_ms,
            forward_rate_limit: None,
        }
    }

    /// The §8.2 live byte total this relay is currently holding — the quantity
    /// `max_storage_bytes` bounds. Operator/observability accessor (core-go's
    /// `totalStoredBytes`); see [`ModeStore::live_bytes`](crate::store::ModeStore::live_bytes)
    /// for the metric and the note that it is not yet ruled.
    pub fn live_store_bytes(&self, now_ms: i64) -> u64 {
        self.store.live_bytes(now_ms)
    }

    /// **The §8.1 ceiling, and the ONLY implementation of it.**
    ///
    /// Called from BOTH store-write producers — the wire `:put` and the §6.2.1
    /// Mode-F fallback — because the two are one bound applied in two places,
    /// and a second copy is how they drift. core-go shipped exactly that drift:
    /// its fallback wrote `ExpiresAt: 0` while its `:put` clamped, so the
    /// §6.2.1 path had neither the ceiling nor a deadline.
    ///
    /// Semantics, all three arms stated because `min(x, ceiling)` has no arm
    /// for null:
    /// - **no ceiling** → identity. A deadline survives verbatim, a null stays
    ///   null. This is why the fallback can call it unconditionally.
    /// - **`Some(t)` beyond the ceiling** → CLAMPED to `now + ceiling`, never
    ///   refused. Refusing a long-lived put converts an operator's capacity
    ///   policy into a delivery failure the sender cannot distinguish from an
    ///   outage (§8.1).
    /// - **`None` under a ceiling** → takes the ceiling as its lifetime (§8.1
    ///   states this rather than deriving it).
    ///
    /// Never extends: the result is `min` of the input and the ceiling, so a
    /// deadline shorter than the ceiling is untouched (§3.1 — "a relay MUST NOT
    /// extend a deadline the originator set").
    fn clamp_expiry(&self, now_ms: i64, expires_at: Option<i64>) -> Option<i64> {
        let Some(ceiling_ms) = self.store_retention_ms else {
            return expires_at;
        };
        let ceiling = now_ms.saturating_add(ceiling_ms as i64);
        match expires_at {
            Some(t) => Some(t.min(ceiling)),
            None => Some(ceiling),
        }
    }

    /// Inject the Mode-F outbound forwarder (wired in `core/peer` over the
    /// connection pool). Without it, Mode F falls back to Mode S (§6.2.1).
    pub fn with_forwarder(mut self, forwarder: Arc<dyn RelayForwarder>) -> Self {
        self.forwarder = Some(forwarder);
        self
    }

    /// Inject the §3.5 inbox-relay resolver (REGISTRY-backed in production).
    pub fn with_inbox_relay_resolver(mut self, resolver: Arc<dyn InboxRelayResolver>) -> Self {
        self.inbox_relay_resolver = resolver;
        self
    }

    /// Adopt the §9.5 "MX-required" posture: the §6.2.1 fallback surfaces
    /// `no_inbox_relay`/502 rather than using the default-convention namespace.
    pub fn with_disable_default_fallback(mut self, disable: bool) -> Self {
        self.disable_default_fallback = disable;
        self
    }

    // -----------------------------------------------------------------------
    // Mode S — :put (§3.2, §4.2)
    // -----------------------------------------------------------------------

    async fn handle_put(&self, ctx: &HandlerContext) -> HandlerResult {
        let entry = match StoreEntry::from_params(&ctx.params.data) {
            Ok(e) => e,
            Err(e) => return error(STATUS_BAD_REQUEST, CODE_INVALID_PARAMS, &e.to_string()),
        };

        if !is_valid_namespace(&entry.namespace) {
            return error(
                STATUS_BAD_REQUEST,
                CODE_NAMESPACE_INVALID,
                &format!("malformed namespace path: {:?}", entry.namespace),
            );
        }

        // §2.2 / §3.2 put_by is placement-identity: on a wire :put it MUST equal
        // the **authenticated connection peer** (the session peer), NOT the
        // wire-author — on a cross-peer relay dispatch the placer is whoever
        // connected, not whoever signed the inner request. Authorship (the
        // inner-envelope signature) is never consulted here.
        //
        // Carve-out (matches Go §4.2): when there is no session peer (in-process
        // / internal dispatch, e.g. the §6.2.1 fallback's direct store), the
        // check is skipped — the literal-spec rule binds "on a wire :put."
        match ctx.session_peer_id.as_deref() {
            Some(caller) if caller == entry.put_by => {}
            Some(caller) => {
                return error(
                    STATUS_BAD_REQUEST,
                    CODE_PUT_BY_MISMATCH,
                    &format!(
                        "put_by ({}) != authenticated connection peer ({})",
                        entry.put_by, caller
                    ),
                );
            }
            None => {} // no session peer → internal/in-process; carve-out
        }

        // §4.3 expired_on_arrival is 400 (creation-side dead-on-arrival), not
        // 410 — nothing was ever stored, so no resource is Gone. Evaluated on
        // the SUBMITTED value, before the clamp: the clamp only ever lowers a
        // deadline toward `now + ceiling`, which is in the future whenever a
        // ceiling is configured, so it can never manufacture this rejection.
        let now = now_ms();
        if matches!(entry.expires_at, Some(e) if e <= now) {
            return error(
                STATUS_BAD_REQUEST,
                CODE_EXPIRED_ON_ARRIVAL,
                "expires_at already past at put time",
            );
        }

        // §8.1 — store-write producer 1 of 2. Clamped BEFORE the store-entry
        // entity is built, so the clamped deadline is what is hashed, what is
        // stored, and what the put-result echoes. A clamp applied after the
        // entity was authored would return a value the relay is not holding.
        let mut entry = entry;
        entry.expires_at = self.clamp_expiry(now, entry.expires_at);

        self.store_entry(ctx, &entry, &entry.namespace).await
    }

    /// Store the inner envelope (opaque) + the store-entry, index at the §3.2
    /// path, and append to the relay-owned poll log. Shared by `:put` and the
    /// §6.2.1 Mode-F fallback. Returns a `put-result`.
    async fn store_entry(
        &self,
        ctx: &HandlerContext,
        entry: &StoreEntry,
        namespace: &str,
    ) -> HandlerResult {
        // Author the store-entry and measure the cost BEFORE anything is
        // written. §4.3 makes every relay op fail-closed — "on any error the op
        // performs no partial effect (no forward, no store, no dequeue)" — so a
        // §8.2 refusal must not leave the inner envelope or the entry bound at
        // a namespace path. Authoring is pure; the writes all happen after the
        // bound is cleared.
        //
        // The stored entry IS the request entity (§4.2 — request IS a
        // store-entry); encoding it here reproduces the caller's bytes, so
        // `entry_hash` is the caller's hash. For the fallback path the relay
        // authors a fresh store-entry (put_by = relay, §3.2).
        let store_entry_entity = match entry.to_entity() {
            Ok(e) => e,
            Err(e) => {
                return error(
                    entity_handler::STATUS_INTERNAL_ERROR,
                    "store_entry_encode_failed",
                    &e.to_string(),
                )
            }
        };
        let entry_hash = store_entry_entity.content_hash;
        let inner = ctx.included.get(&entry.envelope_inner);
        let cost = entry_cost(&store_entry_entity, inner);

        // §8.2 (v1.3) — a full store REFUSES; it does not evict.
        //
        // The no-evict half is the load-bearing one, and it is a MUST. A silent
        // eviction discards a message the sender was already told was `stored`
        // — the deliver-or-signal failure §4.3's posture exists to prevent,
        // arriving after the operation returned. A 507 instead tells the sender
        // its message was not taken, so it can try another relay from the
        // destination's §3.5 declaration. Nothing in this handler removes an
        // accepted entry; the only reclamation anywhere is expiry, in
        // `ModeStore::put`, which is time and not pressure.
        //
        // Checked in the path BOTH producers share, so the §6.2.1 fallback is
        // bounded by the same number as a wire `:put` rather than being an
        // unmetered second door into the same store.
        //
        // The idempotency gate: a re-put of a hash-equal entry adds no bytes,
        // so it is never refused on a full store.
        let now = now_ms();
        if let Some(max) = self.max_storage_bytes {
            if !self.store.contains(namespace, &entry_hash)
                && self.store.live_bytes(now).saturating_add(cost) > max
            {
                return error(
                    STATUS_INSUFFICIENT_STORAGE,
                    CODE_STORAGE_FULL,
                    &format!(
                        "store full: accepting {} bytes would exceed max_storage_bytes {} \
                         (§8.2 — the relay refuses and does not evict)",
                        cost, max
                    ),
                );
            }
        }

        // --- Past the bound: everything below writes. ---

        // Persist the opaque inner envelope so the poller can fetch it (§4.2
        // two-hop fetch). It rides in the EXECUTE `included` set, held as raw
        // bytes — stored verbatim, never decoded (§9).
        if let Some(inner) = inner {
            let inner_hash = match self.content_store.put(inner.clone()) {
                Ok(h) => h,
                Err(e) => {
                    return error(
                        entity_handler::STATUS_INTERNAL_ERROR,
                        "inner_store_failed",
                        &e.to_string(),
                    );
                }
            };
            // Relay receive-side fetch-surface ruling (§3.2): tree-bind
            // the inner under the same namespace subtree as the store-entry so the
            // receiver fetches it with `tree:get` — `system/content` is NOT a relay
            // receive-side dependency, and the namespace-scoped tree-read cap (§5)
            // governs both reads. path→hash; the bytes still live once in the
            // content store (dedup preserved across namespaces).
            let inner_path = inner_store_path(&self.peer_id, namespace, &inner_hash.to_hex());
            if let Some(refused) = self.bind(&inner_path, inner_hash, "relay put").await {
                return refused;
            }
        }

        if let Err(e) = self.content_store.put(store_entry_entity) {
            return error(
                entity_handler::STATUS_INTERNAL_ERROR,
                "store_failed",
                &e.to_string(),
            );
        }

        let path = store_entry_path(&self.peer_id, namespace, &entry_hash.to_hex());
        if let Some(refused) = self.bind(&path, entry_hash, "relay put").await {
            return refused;
        }
        self.store
            .put(namespace, entry_hash, entry.expires_at, cost, now);

        let result = PutResult {
            stored_at: path,
            entry_hash,
            expires_at: entry.expires_at,
        };
        match result.to_entity() {
            Ok(e) => ok_result(e, HashMap::new()),
            Err(e) => error(
                entity_handler::STATUS_INTERNAL_ERROR,
                "result_encode_failed",
                &e.to_string(),
            ),
        }
    }

    // -----------------------------------------------------------------------
    // Mode S — :poll (§4.2)
    // -----------------------------------------------------------------------

    async fn handle_poll(&self, ctx: &HandlerContext) -> HandlerResult {
        let req = match PollRequest::from_params(&ctx.params.data) {
            Ok(r) => r,
            Err(e) => return error(STATUS_BAD_REQUEST, CODE_INVALID_PARAMS, &e.to_string()),
        };
        if !is_valid_namespace(&req.namespace) {
            return error(
                STATUS_BAD_REQUEST,
                CODE_NAMESPACE_INVALID,
                &format!("malformed namespace path: {:?}", req.namespace),
            );
        }

        // Opaque relay-owned cursor: 8-byte BE seq. A malformed cursor restarts
        // from the beginning rather than erroring (lenient; the cursor is ours).
        let since = req.since.as_deref().map(crate::data::parse_cursor);
        let limit = req.limit.map(|l| l as usize);

        let page = self.store.poll(&req.namespace, since, limit, now_ms());
        let result = PollResult::new(page.entries, page.cursor, page.has_more);
        match result.to_entity() {
            Ok(e) => ok_result(e, HashMap::new()),
            Err(e) => error(
                entity_handler::STATUS_INTERNAL_ERROR,
                "result_encode_failed",
                &e.to_string(),
            ),
        }
    }

    // -----------------------------------------------------------------------
    // Mode F — :forward (§3.1, §3.1.1, §6.2.1)
    // -----------------------------------------------------------------------

    /// EXTENSION-ROUTE §3 table read — fires **only** when a `forward-request`
    /// has no source route and no `next_hop` (precedence: source route > table >
    /// direct; cross-impl trap #5 — consulting the table when a path is given
    /// would override the originator's intent). The relay performs the read
    /// (enumerate the local `system/route/*` subtree, decode each entity); ROUTE
    /// owns the match semantics ([`entity_route::resolve`]). Returns the chosen
    /// next-hop peer-id (the destination itself for a `deliver` route → terminal),
    /// or `None` on no match → the caller surfaces `no_route`/502.
    ///
    /// ⛔ **A route that cannot be READ is `Err`, never skipped**: skipping one
    /// changes which route wins, so a failed read became a less specific route
    /// and a different next hop. The caller answers `500 storage_error`. A route
    /// whose body is not held, or that does not decode as a route, is not a
    /// route here and is skipped, as before.
    async fn resolve_from_table(&self, destination: &str) -> Result<Option<String>, StoreError> {
        let prefix = format!("/{}/{}", self.peer_id, entity_route::ROUTE_PREFIX);
        let listed = entity_store::scan_all(self.location_index.as_ref(), &prefix).await?;
        if listed.is_empty() {
            return Ok(None);
        }
        let mut routes: Vec<entity_route::RouteData> = Vec::with_capacity(listed.len());
        for e in listed {
            let Some(ent) = self.content_store.load(&e.hash).await? else {
                continue;
            };
            if let Ok(route) = entity_route::RouteData::from_entity(&ent) {
                routes.push(route);
            }
        }

        Ok(
            match entity_route::resolve(&routes, destination, now_ms()) {
                None => None,
                // A `deliver` route makes this relay terminal: name the destination
                // as `next` so the §3.1.1 `next == destination` gate dispatches the
                // bare inner envelope.
                Some(entity_route::RouteResolution::Deliver) => Some(destination.to_string()),
                Some(entity_route::RouteResolution::Forward(via)) => Some(via),
            },
        )
    }

    async fn handle_forward(&self, ctx: &HandlerContext) -> HandlerResult {
        let req = match ForwardRequest::from_params(&ctx.params.data) {
            Ok(r) => r,
            Err(e) => return error(STATUS_BAD_REQUEST, CODE_INVALID_PARAMS, &e.to_string()),
        };

        // §3.1: reject (fail-closed) if ttl_hops is 0 on receipt.
        if req.ttl_hops == 0 {
            return error(STATUS_BAD_REQUEST, CODE_TTL_EXHAUSTED, "ttl_hops reached 0");
        }
        let onward_ttl = req.ttl_hops - 1;

        // §3.1.1 per-hop next-hop algorithm — precedence:
        //   1. source route (`route`, non-empty)  → next = route[0], remaining = route[1:]
        //   2. `next_hop` shorthand                → next = next_hop, remaining = []
        //   3. route table (`EXTENSION-ROUTE` §3)  → exact/`*` match, metric, expiry
        //   4. else                                → no_route/502 (direct-or-no_route floor)
        // Cross-field invariant: when both `route` and `next_hop` are set,
        // `next_hop` MUST equal route[0] — else invalid_request/400 PRE-DISPATCH.
        let route = req.route.clone().unwrap_or_default();
        let (next_hop, remaining): (String, Vec<String>) = if !route.is_empty() {
            let head = route[0].clone();
            if let Some(nh) = &req.next_hop {
                if nh != &head {
                    return error(
                        STATUS_BAD_REQUEST,
                        CODE_INVALID_REQUEST,
                        &format!(
                            "next_hop ({}) MUST equal route[0] ({}) when both are set (§3.1.1)",
                            nh, head
                        ),
                    );
                }
            }
            (head, route[1..].to_vec())
        } else if let Some(nh) = req.next_hop.clone() {
            (nh, Vec::new())
        } else {
            // No source route, no explicit next_hop — consult the local route
            // table (EXTENSION-ROUTE §3). A `deliver` route yields the
            // destination itself (terminal); a `forward` route yields `via`.
            match self.resolve_from_table(&req.destination).await {
                Ok(Some(next)) => (next, Vec::new()),
                Err(e) => {
                    return entity_handler::store_refusal_result(
                        &e,
                        "relay:forward: the route table",
                    )
                }
                Ok(None) => {
                    return error(
                        STATUS_BAD_GATEWAY,
                        CODE_NO_ROUTE,
                        "no source route, no next_hop, and no matching system/route entry (§3.1.1)",
                    );
                }
            }
        };

        // The inner envelope MUST ride in `included` to be forwardable (§9).
        let Some(inner) = ctx.included.get(&req.envelope_inner).cloned() else {
            return error(
                STATUS_BAD_REQUEST,
                CODE_INVALID_PARAMS,
                "envelope_inner not present in included set",
            );
        };

        // §3.1.1: terminal hop when next resolves to the destination.
        let is_terminal = next_hop == req.destination;

        // ⛔ **v1.6 §3.1.1 / §3.5: on the terminal hop, the destination's
        // declared `inbox` decides the delivery's SHAPE** — a
        // `system/inbox:receive` this relay authors there. Read from the
        // destination's verified declaration; a declaration this peer could not
        // READ is `500`, never a delivery in the other shape.
        let carried_inbox = if is_terminal {
            match self.inbox_relay_resolver.resolve(&req.destination).await {
                Ok(declared) => declared.and_then(|d| d.inbox),
                Err(e) => {
                    return entity_handler::store_refusal_result(
                        &e,
                        "relay:forward: the destination's inbox-relay declaration",
                    )
                }
            }
        } else {
            None
        };

        let outcome = match &self.forwarder {
            Some(fwd) => {
                fwd.forward(ForwardCtx {
                    destination: &req.destination,
                    next_hop: &next_hop,
                    is_terminal,
                    ttl_hops: onward_ttl,
                    onward_route: &remaining,
                    // §3.1 v1.3: the originator's deadline travels with the
                    // envelope. Verbatim — not clamped in transit (see the
                    // field's doc), and not dropped (see `handler_tests`'
                    // multi-hop row).
                    expires_at: req.expires_at,
                    inner: &inner,
                    // §1.4 PD-2 / RELAY 1.8 §3.1.1 — the ceiling for this
                    // outbound sub-dispatch is `system/relay`'s own grant,
                    // and this is the only place it is in scope. See the
                    // field.
                    handler_grant: ctx.handler_grant.as_ref(),
                    carried_inbox: carried_inbox.as_deref(),
                })
                .await
            }
            // No live transport wired → destination is unreachable; fall back.
            None => ForwardOutcome::Unreachable,
        };

        match outcome {
            ForwardOutcome::Forwarded { next_hop } => {
                let result = ForwardResult {
                    status: FORWARD_STATUS_FORWARDED.into(),
                    next_hop: Some(next_hop),
                    stored_at: None,
                };
                self.forward_result(result)
            }
            // ⛔ **A REFUSED HOP IS ANSWERED, AND NOTHING IS STORED `[MUST]`**
            // (`EXTENSION-RELAY` **1.8** §3.1.1; arch `-19-c` item 2).
            //
            // > *"A refused hop is not an unreachable one: §6.2.1's fallback
            // > store is for a destination with no live session and does not
            // > fire on a refusal."*
            //
            // ⚠ **Placed ABOVE the `Unreachable` arm's store, not beside it,
            // and that ordering is the rule.** The whole defect class here is
            // a refusal falling into the reachability branch: py's reached it
            // through `next_reachable = result.ok or result.result is not
            // None`, and ours could not reach it at all because the type had
            // no third state. With one, the refusal must still not drift into
            // the fallback — so it returns before any `store_entry` call is
            // in scope.
            //
            // ⚠ **The caller gets the hop's own status, not a synthesised
            // one**, so a `403 capability_denied` from the next relay and one
            // from this relay's PD-2 gate read alike to the originator —
            // which is 1.8's point: *"A relay holding no grant from the next
            // hop already knows it has none, and the answer is `403
            // capability_denied` either way."*
            ForwardOutcome::Refused {
                status,
                code,
                message,
            } => error(status, &code, &message),
            // §6.2.1 + §3.5 fallback resolution order:
            //   1. declared inbox-relay → highest-priority entry targeting us,
            //   2. default convention (namespace = destination peer_id), unless
            //      the MX-required posture disabled it,
            //   3. else no_inbox_relay/502 (fail-closed, never silent).
            // put_by = the relay (placement-identity); authorship stays the
            // inner-envelope signature (§3.2 — the two diverge here by design).
            ForwardOutcome::Unreachable => {
                // ⛔ A declaration this peer could not READ is not an absent one:
                // falling back on it places the mail where the destination did
                // not say. `500`, and nothing stored.
                let declared = match self.inbox_relay_resolver.resolve(&req.destination).await {
                    Ok(declared) => declared,
                    Err(e) => {
                        return entity_handler::store_refusal_result(
                            &e,
                            "relay:forward: the destination's inbox-relay declaration",
                        )
                    }
                };
                let namespace =
                    match declared.and_then(|decl| decl.namespace_for_relay(&self.peer_id)) {
                        Some(ns) => ns, // (1) declared, targets us
                        None if !self.disable_default_fallback => req.destination.clone(), // (2)
                        None => {
                            // (3) MX-required + no declaration targeting us.
                            return error(
                                STATUS_BAD_GATEWAY,
                                CODE_NO_INBOX_RELAY,
                                "destination unreachable and no usable inbox-relay declaration",
                            );
                        }
                    };

                // §3.1 v1.3 + §8.1 — store-write producer 2 of 2, and the
                // reason `expires_at` exists on the OUTER forward-request at
                // all. The originator's real deadline is `bounds.ttl_absolute`
                // inside the inner envelope, which §9 forbids the relay to
                // decode — so before v1.3 the relay constructed this entry with
                // NO deadline and held someone else's message forever. The
                // request's `expires_at` carries the deadline where the relay
                // may read it; `clamp_expiry` honors it, lowers it to the
                // ceiling, and never extends it. Where the request carries
                // none, the ceiling applies as if it were null — which is
                // exactly `clamp_expiry(now, None)`.
                let fallback_entry = StoreEntry {
                    namespace: namespace.clone(),
                    expires_at: self.clamp_expiry(now_ms(), req.expires_at),
                    put_by: self.peer_id.clone(),
                    envelope_inner: req.envelope_inner,
                };
                // store_entry returns a put-result; we re-shape to a
                // forward-result {queued-fallback}. Reuse the storage path so
                // the inner envelope + log entry land identically to a wire :put.
                let put = self.store_entry(ctx, &fallback_entry, &namespace).await;
                if put.status != entity_handler::STATUS_OK {
                    return put; // surface the storage error fail-closed
                }
                let result = ForwardResult {
                    status: FORWARD_STATUS_QUEUED_FALLBACK.into(),
                    next_hop: None,
                    stored_at: Some(namespace),
                };
                self.forward_result(result)
            }
        }
    }

    fn forward_result(&self, result: ForwardResult) -> HandlerResult {
        match result.to_entity() {
            Ok(e) => ok_result(e, HashMap::new()),
            Err(e) => error(
                entity_handler::STATUS_INTERNAL_ERROR,
                "result_encode_failed",
                &e.to_string(),
            ),
        }
    }

    // -----------------------------------------------------------------------
    // All — :advertise (§4.1)
    // -----------------------------------------------------------------------

    async fn handle_advertise(&self, ctx: &HandlerContext) -> HandlerResult {
        // The advertise request params ARE the advertise data. The relay stores
        // the entity at system/relay/advertise/{relay_peer_id} (= self). The
        // V7 §5.2 signature is the operator's authoring concern (reachable at
        // the invariant pointer); the handler persists + indexes the entity.
        let advertise = match crate::data::AdvertiseData::from_entity(&ctx.params) {
            Ok(a) => a,
            Err(e) => return error(STATUS_BAD_REQUEST, CODE_INVALID_PARAMS, &e.to_string()),
        };
        let entity = match advertise.to_entity() {
            Ok(e) => e,
            Err(e) => {
                return error(
                    entity_handler::STATUS_INTERNAL_ERROR,
                    "advertise_encode_failed",
                    &e.to_string(),
                )
            }
        };
        let hash = match self.content_store.put(entity) {
            Ok(h) => h,
            Err(e) => {
                return error(
                    entity_handler::STATUS_INTERNAL_ERROR,
                    "store_failed",
                    &e.to_string(),
                )
            }
        };
        let path = advertise_path(&self.peer_id, &self.peer_id);
        if let Some(refused) = self.bind(&path, hash, "relay advertise").await {
            return refused;
        }

        let fields = vec![
            (entity_ecf::text("advertised"), Value::Bool(true)),
            (
                entity_ecf::text("advertise_hash"),
                Value::Bytes(hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("path"), entity_ecf::text(&path)),
        ];
        let result = entity_entity::Entity::new(
            entity_types::TYPE_PROTOCOL_STATUS,
            entity_ecf::to_ecf(&Value::Map(fields)),
        )
        .expect("status entity");
        ok_result(result, HashMap::new())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Handler for RelayHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "forward" => Ok(self.handle_forward(ctx).await),
            "put" => Ok(self.handle_put(ctx).await),
            "poll" => Ok(self.handle_poll(ctx).await),
            "advertise" => Ok(self.handle_advertise(ctx).await),
            other => Ok(error(
                STATUS_NOT_SUPPORTED,
                CODE_UNSUPPORTED_OPERATION,
                &format!("unknown relay op: {}", other),
            )),
        }
    }

    /// ⛔ **THE RELAY'S OWN GRANT — PD-2's DIMENSIONS 1–3 FOR THE FORWARD
    /// `[MUST]`** (§1.4 PD-2; §6.9's handler self-grant; `EXTENSION-RELAY`
    /// 1.8 §3.1.1).
    ///
    /// ⛔ **DECLARED BECAUSE THE FORWARD NOW GOES THROUGH THE GATE, AND A
    /// HANDLER THAT DECLARES NOTHING GETS AN EMPTY GRANT.** Revision 14 made
    /// the fallback `[]` — *"a grant no one asked for is fail-open"* — so
    /// before this the relay's own grant admitted nothing. That cost nothing
    /// while the forwarder bypassed PD-2 entirely; with the gate wired, an
    /// empty grant refuses **every** hop.
    ///
    /// ⚠ **This is py's defect read forwards, and it is worth the margin.**
    /// `entity_core.capability.builtin_scopes` declared `system/relay` with an
    /// empty own grant and a reason that was *true of the terminal hop* —
    /// *"the terminal hop re-enters the destination's own inbound EXECUTE
    /// entrypoint; it authors nothing"* — and wrong about the intermediate
    /// one. PD-2 then refused every intermediate hop **before the dial**, for
    /// eleven rounds, costing five of six PASS-7 route rows. **Every word of
    /// their note was correct about one of the handler's two hops**, which is
    /// exactly why a note is not evidence.
    ///
    /// ⚠ **`peers: None` IS THE CORRECT VALUE HERE, and `AGENTS.md`'s rule
    /// that it means *no cross-peer authority* is what makes it correct.** The
    /// relay is not meant to hold standing authority at other peers: Dimension
    /// 4 is relaxed, per hop, by the credential the next hop delivered on
    /// connect. arch's admitted row says so in terms — *"a relay whose own
    /// grant declares no `peers`, forwarding to a next hop that grants it
    /// `relay-forward` on connect → forwarded"*. Writing `/*/*` here would
    /// hand the relay blanket cross-peer reach and make the next hop's policy
    /// decorative.
    ///
    /// ⚠ **`forward` only.** `put`, `poll` and `advertise` write through the
    /// store directly — a built-in's *own authorized effect*, bounded by its
    /// operation's text (§6.9a) — and sub-dispatch nothing, so they need no
    /// entry. A wider grant here would be the `system/tree` trap keystone
    /// caught: a serve bound written as authority.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/relay".to_string()]),
                // The hop names no resource (§9 keeps the inner opaque), so
                // Dimension 3 must admit the absent case; `*` is the explicit
                // unconstrained spelling, never `None`.
                resources: entity_capability::PathScope::new(vec!["*".to_string()]),
                operations: entity_capability::IdScope::new(vec!["forward".to_string()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            // ⛔ **v1.6 §3.1.1: the terminal hop to a destination that declares
            // an inbox is a `system/inbox:receive` this relay authors**, an
            // outbound sub-dispatch through PD-2 like the forward. This entry
            // answers WHAT (Dimensions 1–3); the grant the destination
            // delivered on connect answers WHERE (§3.5: `receive` on exactly
            // the declared path). No resource is gated, as for the forward.
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/inbox".to_string()]),
                resources: entity_capability::PathScope::new(vec!["*".to_string()]),
                operations: entity_capability::IdScope::new(vec!["receive".to_string()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ])
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "relay"
    }

    fn operations(&self) -> &[&str] {
        &["forward", "put", "poll", "advertise"]
    }
}

/// The §8.2 byte cost of one stored entry: the two entity `data` payloads the
/// relay holds on the putter's behalf. Matches core-go's `entryCost`, so both
/// seats bound the same quantity.
///
/// **The metric is not ruled** — §8.2 says a full store refuses and never says
/// what `max_storage_bytes` counts. core-go filed spec-issue `2026-09-01-a` and
/// deliberately shipped no storage-full wire row for exactly that reason: a
/// cross-impl check here would gate one seat's reading. Written down so this is
/// a stated interim rather than a silent choice. See [`ModeStore::live_bytes`].
fn entry_cost(store_entry: &entity_entity::Entity, inner: Option<&entity_entity::Entity>) -> u64 {
    store_entry.data.len() as u64 + inner.map(|i| i.data.len() as u64).unwrap_or(0)
}

fn now_ms() -> i64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

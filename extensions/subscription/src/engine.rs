//! Subscription engine — processes tree change events and delivers notifications.
//!
//! Architecture: The Phase-1 hook (`on_tree_change_async`, position 8) performs all
//! matching, limit checking, token validation, and notification entity
//! construction synchronously.  Pre-built `DeliveryWork` items are sharded
//! by `subscription_id` across `DELIVERY_SHARD_COUNT` mpsc channels.  The
//! async `start()` spawns one delivery worker per shard so cross-subscription
//! deliveries run in parallel while within-subscription FIFO ordering is
//! preserved (EXTENSION-SUBSCRIPTION v3.15 §5.2: within-sub deliveries MUST
//! arrive in tree-change order; cross-sub parallelism is impl-defined and
//! shard-by-`subscription_id` is the recommended shape per workbench-go's
//! K=4 → 3.8× saturation measurement).

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::future::Future;
use std::hash::{Hash as _, Hasher};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use web_time::Instant;

use entity_capability::CapabilityToken;
use entity_entity::Entity;
use entity_handler::HandlerError;
use entity_hash::Hash;
use entity_store::{
    ChangeType, ContentStore, ExecutionContext, PipelineFuture, SyncTreeHook, TreeChangeEvent,
};

// Platform-aware task spawning: tokio::spawn on native, wasm_bindgen_futures::spawn_local on WASM.
// On native, the start() method uses tokio::spawn directly for JoinHandle return type,
// so this function is only called from the WASM cfg path.
#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
fn spawn_task<F: std::future::Future<Output = ()> + Send + 'static>(f: F) {
    tokio::spawn(f);
}
#[cfg(target_arch = "wasm32")]
fn spawn_task<F: std::future::Future<Output = ()> + 'static>(f: F) {
    wasm_bindgen_futures::spawn_local(f);
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A request to deliver a notification via inbox.
#[derive(Debug, Clone)]
pub struct DeliveryRequest {
    pub request_id: String,
    pub deliver_uri: String,
    pub deliver_token: Entity,
    pub params: Entity,
    pub resource: Option<entity_capability::ResourceTarget>,
    /// Entities to bundle into the delivery envelope's `included` map.
    /// Populated when the subscription opted in via `include_payload` and
    /// the changed entity is locally available — collapses the mirror recipe
    /// from a 3-hop chain (notify → cross-peer GET → response) to a single hop.
    /// See PROPOSAL-CONVERGENT-MIRRORING §2.
    pub included: HashMap<Hash, Entity>,
}

/// Internal work item queued from the sync hook to the async delivery loop.
pub(crate) struct DeliveryWork {
    subscription_id: String,
    request: DeliveryRequest,
    /// Chain causality from the source tree change (per EXTENSION-SUBSCRIPTION
    /// §4.5). Carried so that terminal delivery failures can bind a chain-error
    /// marker at the spec'd path per §4.7. Empty when the originating tree
    /// change carried no chain context.
    chain_id: String,
    /// W6 attribution captured from the triggering tree-change context at
    /// enqueue time (ruling 18). The async delivery worker has no
    /// `ExecutionContext` of its own, so a terminal-failure marker it binds
    /// would otherwise record nothing about who caused the substrate write.
    author: Option<Hash>,
    caller_capability: Option<Hash>,
    request_id: Option<String>,
}

/// The delivery function type — injected by peer setup.
#[cfg(not(target_arch = "wasm32"))]
pub type DeliverFn = Arc<
    dyn Fn(DeliveryRequest) -> Pin<Box<dyn Future<Output = Result<(), HandlerError>> + Send>>
        + Send
        + Sync,
>;

#[cfg(target_arch = "wasm32")]
pub type DeliverFn = Arc<
    dyn Fn(DeliveryRequest) -> Pin<Box<dyn Future<Output = Result<(), HandlerError>>>>
        + Send
        + Sync,
>;

/// Subscription data stored in the engine.
#[derive(Debug, Clone)]
pub struct SubscriptionData {
    pub subscription_id: String,
    pub pattern: String,
    pub events: Vec<String>,
    pub deliver_uri: String,
    pub deliver_operation: String,
    pub subscriber_identity: Hash,
    pub deliver_token: Hash,
    pub created_at: u64,
    pub limits: Option<SubscriptionLimits>,
    /// Subscriber-opt-in: when true, the server bundles the changed entity
    /// into the delivery envelope's `included` map so the subscriber has the
    /// bytes atomically with the notification (no separate cross-peer GET).
    /// PROPOSAL-CONVERGENT-MIRRORING §2.
    pub include_payload: bool,
    /// ⛔ **The content hash of the capability the subscriber presented to
    /// `subscribe`** — A-67 DRAFT 3 Amendment 2 §14.1's stored member
    /// `subscriber_capability`, whose entity (and chain) `subscribe` keeps.
    ///
    /// It is **not authority**: a stored record is input a `tree:put` could
    /// have written (SUBSCRIPTION §1.1), so [`Engine::load_async`] re-decides
    /// from it and arms nothing when it is absent or fails. `None` on the wire
    /// for a record written before the member existed, or by a `subscribe` that
    /// served no principal — such a record is live until restart and is never
    /// re-armed; its subscriber subscribes again.
    pub subscriber_capability: Option<Hash>,
    /// ⛔ **What this subscription's notifications may carry** — A-67 DRAFT 3
    /// Amendment 2 §14.1's stored verdict `disclosure`, decided at `subscribe`
    /// from the subscriber's capability ([`Disclosure::decide`]).
    ///
    /// Like `subscriber_capability` it is **not authority**: the load
    /// re-derives it and arms the narrower ([`Disclosure::narrower`]). `None`
    /// is a record that names none (written before the member, or planted) —
    /// never armed at load, and built as [`Disclosure::Event`] if it is ever
    /// delivered from ([`SubscriptionData::effective_disclosure`]).
    pub disclosure: Option<Disclosure>,
}

impl SubscriptionData {
    /// The level a notification is built at: the stored verdict, and the
    /// narrowest level when there is none (fail-closed).
    pub fn effective_disclosure(&self) -> Disclosure {
        self.disclosure.unwrap_or(Disclosure::Event)
    }
}

/// ⛔ **A subscription's disclosure level** (A-67 DRAFT 3 Amendment 2 §14.1,
/// ruling G-20d-3 in arch `ROUTING-2026-11-21-r` §2): **two levels, and no
/// third.** A notification names a hash only to a subscriber whose capability
/// covers tree `get` over the pattern — checked at `subscribe` as
/// `include_payload`'s read is (SUBSCRIPTION §2.3, row 1 under the declared
/// `max_scope`) — and otherwise carries `subscription_id` and `event` only.
///
/// ⚠ **There is no `paths` level and no `list`**: the tree handler has `get`
/// and `put`, and a listing is a `get` whose entries carry their hash (core
/// §3.9), so no capability reveals a path without its hash. A path is a read
/// wherever a hash is (a content namespace or a signature slot ends in one),
/// so `event` omits the `uri` too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disclosure {
    /// `get` over the pattern: `uri`, `hash` and `previous_hash`.
    Hashes,
    /// Neither: `subscription_id` and `event` only.
    Event,
}

impl Disclosure {
    /// The stored member's spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Disclosure::Hashes => "hashes",
            Disclosure::Event => "event",
        }
    }

    /// The stored member read back. Any other spelling (go's withdrawn
    /// `paths` among them) is no verdict, and arms nothing.
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "hashes" => Some(Disclosure::Hashes),
            "event" => Some(Disclosure::Event),
            _ => None,
        }
    }

    /// ⛔ **The ONE statement of the rule**, for `subscribe` and the load
    /// alike: `may_get` is whether the subscriber's capability covers tree
    /// `get` over the whole pattern under the handler's serve bound (partial
    /// coverage is a `false`, which takes the narrower level).
    pub const fn decide(may_get: bool) -> Self {
        if may_get {
            Disclosure::Hashes
        } else {
            Disclosure::Event
        }
    }

    /// The narrower of two verdicts — §14.1's *"the narrower of stored and
    /// re-derived is armed"*.
    pub const fn narrower(self, other: Self) -> Self {
        match (self, other) {
            (Disclosure::Hashes, Disclosure::Hashes) => Disclosure::Hashes,
            _ => Disclosure::Event,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SubscriptionLimits {
    pub max_events: Option<u64>,
    pub max_duration_ms: Option<u64>,
    pub rate_limit: Option<u64>,
}

struct ActiveSubscription {
    data: SubscriptionData,
    delivered_count: u64,
    last_delivery: Option<Instant>,
    created_at: Instant,
}

/// Fact-tuple captured when the engine matches a subscription against a
/// tree change and constructs a notification entity. Per GUIDE-INSPECTABILITY
/// v1.2 §2.1 #6 ("Notification-emission event").
///
/// Observer-only: hooks MUST NOT retain `&EmitEvent` past return.
#[derive(Debug, Clone)]
pub struct EmitEvent {
    pub subscription_id: String,
    pub source_change_uri: String,
    pub notification_hash: Hash,
    pub timestamp_ms: u64,
}

/// Fact-tuple captured at the outcome of a delivery dispatch attempt.
/// Per GUIDE-INSPECTABILITY v1.2 §2.1 #7 ("Notification-delivery event").
///
/// `status` is `STATUS_OK` on success; the underlying `HandlerError` text
/// is surfaced via `error_code` on failure. Cap-token + signature material
/// is intentionally NOT exposed here (per security audit §2.1 #c).
#[derive(Debug, Clone)]
pub struct DeliverEvent {
    pub subscription_id: String,
    pub notification_hash: Hash,
    pub deliver_uri: String,
    pub status: u32,
    pub error_code: Option<String>,
    pub timestamp_ms: u64,
}

/// Observe-only emit-event callback type.
pub type EmitHookFn = Arc<dyn Fn(&EmitEvent) + Send + Sync>;

/// Observe-only deliver-event callback type.
pub type DeliverHookFn = Arc<dyn Fn(&DeliverEvent) + Send + Sync>;

/// Outcome of `check_limits`. Failure variants carry the §4.7 `{reason}`
/// code so the sync hook can bind a chain-error marker.
#[derive(Debug, Clone, Copy)]
enum LimitAction {
    Allow,
    /// Single delivery suppressed (e.g. `rate_limited`); subscription persists.
    Deny(&'static str),
    /// Subscription terminates (e.g. `max_events_reached`, `max_duration_reached`).
    Terminate(&'static str),
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

/// Number of delivery worker shards. Deliveries are routed to a shard by
/// `hash(subscription_id) % DELIVERY_SHARD_COUNT`, so within-subscription
/// FIFO ordering is preserved (single mpsc queue per shard, single worker
/// consuming) while cross-subscription deliveries run concurrently across
/// shards. Matches workbench-go's K=4 measurement (3.8× scaling on cross-
/// peer saturation per EXTENSION-SUBSCRIPTION v3.15 §5.2 routing).
pub const DELIVERY_SHARD_COUNT: usize = 4;

/// The subscription engine that processes events and delivers notifications.
///
/// Matching and notification construction happen synchronously in
/// `on_tree_change_async()` (SyncTreeHook position 8).  Delivery happens
/// asynchronously in `start()` via a pool of `DELIVERY_SHARD_COUNT`
/// workers, each draining an independent mpsc receiver. Work items are
/// routed to a shard by `hash(subscription_id) % DELIVERY_SHARD_COUNT`,
/// so a given subscription's deliveries are always serialized through
/// the same worker (preserves within-sub ordering) while distinct
/// subscriptions hash-distribute across workers (enables cross-sub
/// parallelism). See v3.15 §5.2.
pub struct Engine {
    subscriptions: RwLock<HashMap<String, ActiveSubscription>>,
    path_index: RwLock<HashMap<String, Vec<String>>>,
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    pub deliver: RwLock<Option<DeliverFn>>,
    local_peer_id: String,
    /// One sender per shard. The sync hook computes `shard_for(sub_id)` and
    /// sends to the corresponding sender.
    delivery_txs: Vec<tokio::sync::mpsc::UnboundedSender<DeliveryWork>>,
    /// One receiver per shard, taken once by `start()`. Protected by
    /// Mutex<Option<>> so that only one `start()` call owns them.
    delivery_rxs: Mutex<Option<Vec<tokio::sync::mpsc::UnboundedReceiver<DeliveryWork>>>>,
    /// Observe-only emit hooks per GUIDE-INSPECTABILITY v1.2 §2.1 #6.
    /// Fired synchronously inside `on_tree_change` after the notification
    /// entity is built and before the `DeliveryWork` is enqueued.
    emit_hooks: RwLock<Vec<(String, EmitHookFn)>>,
    /// Observe-only deliver hooks per GUIDE-INSPECTABILITY v1.2 §2.1 #7.
    /// Fired inside the async delivery worker around `deliver_fn.await`,
    /// once per outcome (Ok or Err).
    deliver_hooks: RwLock<Vec<(String, DeliverHookFn)>>,
    /// The peer's declared retentions (companion DRAFT 8 item 20): a
    /// subscription retains its `deliver_token`'s chain under its
    /// bound-authority generation at the subscription's path
    /// ([`delivery_authority`]), and the retention ends when that authority
    /// is no longer bound there (DRAFT 9 item 6) — `unsubscribe`,
    /// [`Engine::terminate_subscription_async`], a plain `tree:put` removal, or a
    /// renewal that replaces the token.
    retentions: Arc<entity_store::Retentions>,
    /// This peer's own `system/peer` content hash — the frame a stored
    /// subscriber capability verifies in at load ([`Engine::with_identity`]).
    /// `None` re-arms nothing: a load that cannot re-decide does not trust.
    local_identity: Option<Hash>,
}

/// The authority a `system/subscription` binds: its `deliver_token`, and the
/// `subscriber_capability` it was made under. A renewal that keeps both binds
/// the same authority and releases none of their chains; one that replaces
/// either releases what the new chains do not hold (companion DRAFT 9/10
/// item 6).
pub fn delivery_authority(entity: &Entity) -> Option<String> {
    crate::decode_subscription_entity(entity).map(|d| match d.subscriber_capability {
        Some(c) => format!("subscription:{}+{}", d.deliver_token.to_hex(), c.to_hex()),
        None => format!("subscription:{}", d.deliver_token.to_hex()),
    })
}

fn registered(retentions: Arc<entity_store::Retentions>) -> Arc<entity_store::Retentions> {
    retentions.register_authority("subscription", Arc::new(delivery_authority));
    retentions
}

/// The effect a subscription retained its `deliver_token` chain under before
/// companion DRAFT 9. ⚠ No longer retained into: a subscription's effect is
/// its bound-authority generation ([`entity_store::bound_effect`] of its path
/// and [`delivery_authority`]).
pub fn subscription_effect(local_peer_id: &str, subscription_id: &str) -> String {
    entity_store::effect_at(
        "subscription",
        &format!("/{local_peer_id}/system/subscription/{subscription_id}"),
    )
}

/// Compute the shard a subscription_id routes to. Uses std `DefaultHasher`
/// for distribution only — not security-relevant, no need for cryptographic
/// hashing.
fn shard_for(subscription_id: &str) -> usize {
    let mut h = DefaultHasher::new();
    subscription_id.hash(&mut h);
    (h.finish() as usize) % DELIVERY_SHARD_COUNT
}

impl Engine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let mut delivery_txs = Vec::with_capacity(DELIVERY_SHARD_COUNT);
        let mut delivery_rxs = Vec::with_capacity(DELIVERY_SHARD_COUNT);
        for _ in 0..DELIVERY_SHARD_COUNT {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            delivery_txs.push(tx);
            delivery_rxs.push(rx);
        }
        Self {
            subscriptions: RwLock::new(HashMap::new()),
            path_index: RwLock::new(HashMap::new()),
            content_store,
            location_index,
            deliver: RwLock::new(None),
            local_peer_id,
            delivery_txs,
            delivery_rxs: Mutex::new(Some(delivery_rxs)),
            emit_hooks: RwLock::new(Vec::new()),
            deliver_hooks: RwLock::new(Vec::new()),
            retentions: registered(Arc::new(entity_store::Retentions::new())),
            local_identity: None,
        }
    }

    /// This peer's own identity hash: the frame [`Engine::load_async`]
    /// verifies each stored subscriber capability in. Without it the load
    /// re-arms nothing.
    pub fn with_identity(mut self, local_identity: Hash) -> Self {
        self.local_identity = Some(local_identity);
        self
    }

    /// Share the peer's declared retentions (see the field).
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        self.retentions = registered(retentions);
        self
    }

    /// The retention set this engine (and its handler) retains into.
    /// The pipeline the engine writes through — the peer's own, so the
    /// handler's writes run every Phase-1 consumer.
    pub(crate) fn pipeline(&self) -> &Arc<dyn entity_store::WritePipeline> {
        &self.location_index
    }

    pub fn retentions(&self) -> &Arc<entity_store::Retentions> {
        &self.retentions
    }

    /// Register an observe-only emit hook (GUIDE-INSPECTABILITY v1.2 §2.1 #6 /
    /// §2.3 "Subscription tracer"). Fires synchronously inside
    /// `on_tree_change` after the notification entity is constructed and
    /// before the delivery is enqueued, once per matched subscription.
    ///
    /// Hooks live on the engine rather than on `PeerBuilder` per the
    /// DAG-discipline finding in the L1 review §2.5 (mirrors core-go §2).
    pub fn add_emit_hook(
        &self,
        name: impl Into<String>,
        f: impl Fn(&EmitEvent) + Send + Sync + 'static,
    ) {
        self.emit_hooks
            .write()
            .unwrap()
            .push((name.into(), Arc::new(f)));
    }

    /// Register an observe-only deliver hook (GUIDE-INSPECTABILITY v1.2 §2.1 #7).
    /// Fires inside the async delivery worker around `deliver_fn.await`,
    /// once per outcome — `Ok` (status = STATUS_OK, error_code = None) or
    /// `Err` (status = 0, error_code = classified transport code).
    pub fn add_deliver_hook(
        &self,
        name: impl Into<String>,
        f: impl Fn(&DeliverEvent) + Send + Sync + 'static,
    ) {
        self.deliver_hooks
            .write()
            .unwrap()
            .push((name.into(), Arc::new(f)));
    }

    /// Snapshot the emit-hook list for firing. Caller iterates over the
    /// returned Vec; lock is released immediately.
    fn snapshot_emit_hooks(&self) -> Vec<(String, EmitHookFn)> {
        self.emit_hooks.read().unwrap().clone()
    }

    /// Snapshot the deliver-hook list for firing.
    fn snapshot_deliver_hooks(&self) -> Vec<(String, DeliverHookFn)> {
        self.deliver_hooks.read().unwrap().clone()
    }

    /// Rebuild the routing index from durable tree state. Walks the
    /// `/{local_peer_id}/system/subscription/` prefix via the
    /// backend-agnostic `LocationIndex::list` API, decodes each
    /// `system/subscription` entity, and `register`s it.
    ///
    /// Without this call, persistent peers start with an empty routing
    /// index after restart and notifications silently drop until
    /// subscribers re-call subscribe (the bug that triggered the
    /// restart-equivalence work). Peer-builder invokes this once during
    /// construction so the post-restart engine behaves equivalently to
    /// a continuously-running one.
    ///
    /// Idempotent: re-registering an already-known subscription_id
    /// overwrites the engine entry (HashMap::insert semantics) but the
    /// path_index entry is append-only, so subsequent rebuilds would
    /// duplicate. This method is intended to be called once per build,
    /// before any runtime `register()` calls.
    ///
    /// Through the reads that wait and fail: the routing index
    /// rebuilt from the bound subscriptions, and how many it registered.
    ///
    /// ⛔ **A subscription this peer could not READ refuses the load (`Err`),
    /// and NOTHING is registered** — never a subscription skipped, whose
    /// notifications then drop in silence while every other one works. A
    /// failed read is not absence (§6.7.6): the caller refuses the boot
    /// rather than start a peer that has silently forgotten subscriptions.
    /// A bound subscription whose body is not held (`Ok(None)`) is not one,
    /// and is skipped, as before.
    ///
    /// ⛔ **A stored record is NOT authority: each one is re-decided, and one
    /// that fails arms nothing** (A-67 DRAFT 3 Amendment 2 §14.1, ruled in
    /// arch `ROUTING-2026-11-21-r` §4). A `tree:put` under
    /// `system/subscription/` writes the same bytes `subscribe` does
    /// (SUBSCRIPTION §1.1: it *"bypasses the subscribe operation's
    /// validation"*), so before this every record that decoded was armed — a
    /// planter with `put` there and no read anywhere got a change feed of the
    /// whole peer, payload included, after the next restart. Now a record is
    /// armed only when ([`Engine::rearm`]): it names its own slot (go's S-3);
    /// its pattern is absolute; it names a `subscriber_capability` that is
    /// held and decodes; that capability's leaf grantee is the record's
    /// `subscriber_identity`; it grants `subscribe` over the pattern; and it
    /// verifies and is live in this peer's frame
    /// ([`entity_protocol::stored_capability_verifies`], the one statement of
    /// that rule). `include_payload` is re-derived too: armed only when the
    /// same capability grants tree `get` over the pattern under this handler's
    /// declared `max_scope`, else armed WITHOUT payload — §14.1's *"the
    /// narrower of stored and re-derived is armed"*. The stored `disclosure`
    /// is re-derived by the same read and the narrower armed; a record naming
    /// none arms nothing.
    ///
    /// ⚠ **A refused record is skipped and logged by path, never a refused
    /// boot**: one planted record must not deny the peer its start. Only a
    /// failed READ refuses the boot, as above — that is not a verdict about
    /// the record, it is the absence of one.
    pub async fn load_async(&self) -> Result<usize, entity_store::StoreError> {
        let prefix = self.subscription_prefix();
        let entries = entity_store::scan_all(self.location_index.as_ref(), &prefix).await?;
        let mut armed = Vec::with_capacity(entries.len());
        for entry in entries {
            // Named by its path: the operator's question is *which* subscription.
            let named = |e: entity_store::StoreError| {
                entity_store::StoreError::Internal(format!(
                    "the subscription at {} is held and could not be read: {e}",
                    entry.path
                ))
            };
            let body = self.content_store.load(&entry.hash).await.map_err(named)?;
            let Some(entity) = body else {
                continue;
            };
            match self.rearm(&entry.path, &entity).await.map_err(named)? {
                Ok(sub) => armed.push(sub),
                Err(refused) => tracing::warn!(
                    local_peer_id = %self.local_peer_id,
                    path = %entry.path,
                    reason = %refused,
                    "subscription NOT re-armed at load: a stored record is not authority \
                     (A-67 §14.1)"
                ),
            }
        }
        // Registered only once every read has succeeded: a refused load
        // registers nothing.
        let loaded = armed.len();
        for sub in armed {
            self.register(sub);
        }
        tracing::debug!(
            local_peer_id = %self.local_peer_id,
            loaded,
            "subscription engine routing index rebuilt from tree"
        );
        Ok(loaded)
    }

    fn subscription_prefix(&self) -> String {
        format!("/{}/system/subscription/", self.local_peer_id)
    }

    /// ⛔ **The load re-decision for ONE stored record** (A-67 §14.1).
    /// `Ok(Ok(sub))` arms `sub` (its `include_payload` possibly narrowed);
    /// `Ok(Err(reason))` arms nothing, `reason` naming the failed check;
    /// `Err` is a read that failed, which refuses the boot.
    async fn rearm(
        &self,
        path: &str,
        entity: &Entity,
    ) -> Result<Result<SubscriptionData, String>, entity_store::StoreError> {
        let Some(mut sub) = crate::decode_subscription_entity(entity) else {
            return Ok(Err("it does not decode as a system/subscription".into()));
        };
        // S-3 (go `718e3a17`): only `system/subscription/{id}` naming its own
        // `{id}` — one slot cannot arm a second id, nor a nested path one.
        let slot = path.strip_prefix(&self.subscription_prefix());
        if sub.subscription_id.is_empty() || slot != Some(sub.subscription_id.as_str()) {
            return Ok(Err(format!(
                "it names subscription_id {:?}, not its own slot",
                sub.subscription_id
            )));
        }
        // `subscribe` stores only an absolute pattern; the matcher reads one as
        // written, while a grant check reads a bare `*` peer-relative — so a
        // planted bare `*` would pass the check over this peer and then match
        // every peer's paths (go `1ba25560`).
        if !sub.pattern.starts_with('/') {
            return Ok(Err(format!(
                "its pattern {:?} is not absolute",
                sub.pattern
            )));
        }
        let Some(local_identity) = self.local_identity else {
            return Ok(Err(
                "this engine has no local identity to verify the stored capability under".into(),
            ));
        };
        let Some(cap_hash) = sub.subscriber_capability else {
            return Ok(Err(
                "it names no subscriber_capability (written before the member, by a \
                 subscribe that served no principal, or planted)"
                    .into(),
            ));
        };
        let Some(cap_entity) = self.content_store.load(&cap_hash).await? else {
            return Ok(Err(format!(
                "its subscriber_capability {cap_hash} is not held"
            )));
        };
        let cap = match CapabilityToken::from_entity(&cap_entity) {
            Ok(c) => c,
            Err(e) => {
                return Ok(Err(format!(
                    "its subscriber_capability {cap_hash} does not decode: {e}"
                )))
            }
        };
        // The leaf grantee is the subscriber: `subscribe`'s principal is the
        // author's (§5.2 binds the leaf grantee to the author), and
        // `subscriber_identity` IS the author.
        if cap.grantee.is_zero() || cap.grantee != sub.subscriber_identity {
            return Ok(Err(format!(
                "its subscriber_capability's grantee {} is not its subscriber_identity {}",
                cap.grantee, sub.subscriber_identity
            )));
        }
        // The identities the frame and the verifier resolve, from durable
        // state: the granter (whose namespace a peer-relative grant names) and
        // the leaf grantee (§5.5 resolves every link's grantee).
        let mut identities = HashMap::new();
        for h in cap.granter.as_single().into_iter().chain([&cap.grantee]) {
            if let Some(identity) = self.content_store.load(h).await? {
                identities.insert(*h, identity);
            }
        }
        let Some(granter_peer_id) =
            entity_capability::resolve_granter_peer_id(&cap.granter, &self.local_peer_id, |h| {
                identities.get(h)
            })
        else {
            return Ok(Err(format!(
                "its subscriber_capability {cap_hash}'s granter does not resolve"
            )));
        };
        // §325's check asked again of the same immutable token: the dispatch
        // gate `subscribe` ran behind. True by construction for any record
        // `subscribe` wrote.
        if !entity_capability::check_path_permission(
            "subscribe",
            &sub.pattern,
            &cap,
            crate::HANDLER_PATTERN,
            &self.local_peer_id,
            &granter_peer_id,
        ) {
            return Ok(Err(format!(
                "its subscriber_capability {cap_hash} does not grant subscribe over {}",
                sub.pattern
            )));
        }
        if let Err(code) = self.stored_verifies(local_identity, &cap_entity).await? {
            return Ok(Err(format!(
                "its subscriber_capability {cap_hash} does not verify in this peer's frame: {code}"
            )));
        }
        // ⛔ The stored verdict is never authority, and a record naming none
        // arms nothing (A-67 §14.1; §13.1: *"arms no subscription without
        // them"*). Checked after the capability, so a planted record answers
        // its first failed check.
        let Some(stored) = sub.disclosure else {
            return Ok(Err(
                "it names no disclosure (written before the member, or planted)".into(),
            ));
        };
        // ONE re-derived read for both things the record opts into: the tree
        // `get` over the pattern under this handler's declared `max_scope`
        // (§2.3 v3.13's row-1 check, §996's bound) — `include_payload`'s read
        // and the disclosure's verdict are the same question, so they are
        // asked once and the narrower of stored and re-derived armed.
        let ceiling =
            entity_capability::ServeBound::for_handler(Some(crate::subscription_max_scope()), &cap);
        let may_get = entity_capability::check_caller_path(
            "get",
            &sub.pattern,
            &cap,
            &ceiling,
            "system/tree",
            &self.local_peer_id,
            &granter_peer_id,
        );
        let armed = stored.narrower(Disclosure::decide(may_get));
        if armed != stored {
            tracing::warn!(
                path = %path,
                pattern = %sub.pattern,
                stored = stored.as_str(),
                armed = armed.as_str(),
                "subscription re-armed at a NARROWER disclosure: its subscriber_capability \
                 grants no tree get over the pattern (A-67 §14.1, the narrower is armed)"
            );
        }
        sub.disclosure = Some(armed);
        if sub.include_payload && !may_get {
            tracing::warn!(
                path = %path,
                pattern = %sub.pattern,
                "subscription re-armed WITHOUT its payload: its subscriber_capability \
                 grants no tree get over the pattern (A-67 §14.1, the narrower is armed)"
            );
            sub.include_payload = false;
        }
        Ok(Ok(sub))
    }

    /// Register a subscription in the engine.
    pub fn register(&self, sub: SubscriptionData) {
        let id = sub.subscription_id.clone();
        let pattern = sub.pattern.clone();

        self.subscriptions.write().unwrap().insert(
            id.clone(),
            ActiveSubscription {
                data: sub,
                delivered_count: 0,
                last_delivery: None,
                created_at: Instant::now(),
            },
        );

        self.path_index
            .write()
            .unwrap()
            .entry(pattern)
            .or_default()
            .push(id);
    }

    /// Remove a subscription from the engine.
    pub fn remove(&self, subscription_id: &str) {
        self.subscriptions.write().unwrap().remove(subscription_id);

        let mut index = self.path_index.write().unwrap();
        for ids in index.values_mut() {
            ids.retain(|id| id != subscription_id);
        }
        // Clean up empty entries
        index.retain(|_, ids| !ids.is_empty());
    }

    /// Find a renewal candidate: same subscriber + pattern + deliver_uri.
    pub fn find_renewal(
        &self,
        subscriber: Hash,
        pattern: &str,
        deliver_uri: &str,
    ) -> Option<String> {
        let subs = self.subscriptions.read().unwrap();
        for (id, sub) in subs.iter() {
            if sub.data.subscriber_identity == subscriber
                && sub.data.pattern == pattern
                && sub.data.deliver_uri == deliver_uri
            {
                return Some(id.clone());
            }
        }
        None
    }

    /// Start the async delivery worker pool.
    ///
    /// Takes the internal per-shard mpsc receivers (can only be called once)
    /// and spawns `DELIVERY_SHARD_COUNT` worker tasks, one per shard. Each
    /// worker consumes `DeliveryWork` produced by `on_tree_change_async()` for the
    /// subscriptions hashing to its shard, and performs network delivery via
    /// the configured `DeliverFn`. Cross-shard deliveries run concurrently;
    /// within-shard deliveries are FIFO (v3.15 §5.2 within-sub ordering).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn start(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let rxs = self
            .delivery_rxs
            .lock()
            .unwrap()
            .take()
            .expect("subscription engine start() called more than once");
        let mut handles = Vec::with_capacity(rxs.len());
        for (shard, mut rx) in rxs.into_iter().enumerate() {
            let engine = self.clone();
            handles.push(tokio::spawn(async move {
                while let Some(work) = rx.recv().await {
                    engine.deliver_scoped(work).await;
                }
                tracing::info!(shard, "subscription engine: delivery channel closed");
            }));
        }
        handles
    }

    /// [`Self::deliver_notification`] on a worker task, in its own write
    /// scope (`entity_store::scope`, `PLAN-2026-11-18-a` step 1). The worker
    /// is a root: the delivery's dispatch joins this scope, and so does the
    /// `lost` marker a failed delivery binds, which was otherwise written
    /// outside any scope, visible before it was kept.
    async fn deliver_scoped(&self, work: DeliveryWork) {
        let ((), kept) = entity_store::scope::run(self.deliver_notification(work)).await;
        if let Err(e) = kept {
            tracing::warn!(error = %e, "subscription engine: delivery's writes not kept");
        }
    }

    /// Start the async delivery worker pool (WASM). Same sharding shape as
    /// native; WASM has a single-threaded event loop, but the workers'
    /// independent `.await` points still let one shard make progress while
    /// another awaits a network response, restoring within-shard FIFO +
    /// cross-shard interleaving.
    #[cfg(target_arch = "wasm32")]
    pub fn start(self: &Arc<Self>) {
        let rxs = self
            .delivery_rxs
            .lock()
            .unwrap()
            .take()
            .expect("subscription engine start() called more than once");
        for (shard, mut rx) in rxs.into_iter().enumerate() {
            let engine = self.clone();
            spawn_task(async move {
                while let Some(work) = rx.recv().await {
                    engine.deliver_scoped(work).await;
                }
                tracing::info!(shard, "subscription engine: delivery channel closed");
            });
        }
    }
}

// ---------------------------------------------------------------------------
// SyncTreeHook — synchronous emit consumer (SYSTEM-COMPOSITION §2.2, position 8)
// ---------------------------------------------------------------------------

/// Subscription suppression threshold (SYSTEM-COMPOSITION §3.2).
/// At cascade depth >= 8, subscription suppresses same-peer notification delivery.
const CASCADE_DEPTH_SUBSCRIPTION_SUPPRESS: u32 = 8;

impl SyncTreeHook for Engine {
    /// ⛔ **A deliver_token this peer could not READ halts the notifier `500
    /// storage_error`; it is never the §4.7 capability rejection.** Read as
    /// missing, the token's failed read bound a `capability_denied` marker
    /// and TERMINATED the subscription — a destructive act on a precondition
    /// that was never established (§6.7.6). Every read is taken before any
    /// write, so a halt leaves the subscriptions, their markers and their
    /// deliveries as they were; the binding that fired it stays.
    ///
    /// A payload that fails to read is delivered hash-only, as a resolution
    /// miss is: §2.2 makes `include_payload` best-effort (*never fail-stop*),
    /// and the receiver may fall back to a `get`.
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), entity_store::CascadeHalt>> {
        Box::pin(async move {
            let Some((event_name, matched)) = self.matched(event, ctx) else {
                return Ok(());
            };
            // Every read first, so a failed one halts before anything is written.
            let mut read = Vec::with_capacity(matched.len());
            for m in matched {
                read.push(match m {
                    Matched::Marker(marker) => Read::Marker(marker),
                    Matched::Deliver(sub) => {
                        let token =
                            self.content_store
                                .load(&sub.deliver_token)
                                .await
                                .map_err(|e| {
                                    storage_halt(
                                        &e,
                                        &format!(
                                            "the deliver_token of {} could not be read",
                                            sub.subscription_id
                                        ),
                                    )
                                })?;
                        let payload = match payload_hash(&sub, event) {
                            None => None,
                            Some(h) => match self.content_store.load(&h).await {
                                Ok(Some(e)) => Some((h, e)),
                                Ok(None) => {
                                    payload_miss(&sub, event, &h, None);
                                    None
                                }
                                Err(e) => {
                                    payload_miss(&sub, event, &h, Some(&e));
                                    None
                                }
                            },
                        };
                        Read::Deliver(sub, token, payload)
                    }
                });
            }
            let attribution = sync_attribution(ctx);
            let mut to_terminate = Vec::new();
            for r in read {
                let outcome = match r {
                    Read::Marker(marker) => Outcome::Marker(marker),
                    Read::Deliver(sub, token, payload) => {
                        self.decide(event, event_name, ctx, sub, token, payload)
                    }
                };
                match outcome {
                    Outcome::Marker(marker) => {
                        crate::chain_error::write_lost_error_marker_async(
                            self.content_store.as_ref(),
                            self.location_index.as_ref(),
                            &self.local_peer_id,
                            ctx.chain_id.as_deref().unwrap_or(""),
                            &marker.subscription_id,
                            &marker.deliver_uri,
                            marker.reason,
                            marker.status,
                            crate::chain_error::capture_failure_timestamp_ms(),
                            &attribution,
                        )
                        .await
                        .map_err(|e| storage_halt(&e, "a §4.7 lost marker did not land"))?;
                        if marker.terminate {
                            to_terminate.push(marker.subscription_id);
                        }
                    }
                    Outcome::Queue(queued) => self.queue(*queued),
                    Outcome::Skip => {}
                }
            }
            for id in to_terminate {
                self.terminate_subscription_async(&id)
                    .await
                    .map_err(|e| storage_halt(&e, &format!("{id} could not be ended")))?;
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        NOTIFIER
    }

    fn handler_pattern(&self) -> &str {
        "system/subscription"
    }
}

/// The notifier's consumer name (§4.4), on every halt it reports.
const NOTIFIER: &str = "subscription/notifier";

/// A store failure inside the notifier: an ERRORED halt, so the write that
/// fired it answers `207` naming this consumer, never `Ok`.
fn storage_halt(e: &entity_store::StoreError, what: &str) -> entity_store::CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    entity_store::CascadeHalt {
        consumer_name: NOTIFIER.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: format!("{what}: {e}"),
        is_error: true,
    }
}

/// W6 attribution shared by every §4.7 marker the notifier binds (ruling
/// 18). These fire inside the hook with the triggering caller's context still
/// in hand; the delivery worker captures the same fields into `DeliveryWork`.
fn sync_attribution(ctx: &ExecutionContext) -> crate::chain_error::MarkerAttribution {
    crate::chain_error::MarkerAttribution {
        author: ctx.author,
        caller_capability: ctx.caller_capability,
        request_id: ctx.request_id.clone(),
        operation: "notify",
    }
}

/// The changed entity a subscription that opted into `include_payload`
/// bundles (§2.2 v3.14): the direct entity at the new hash only; a remove
/// bundles nothing.
///
/// ⛔ Only at `hashes`: a body is a read wherever its hash is, so a record
/// whose verdict is `event` bundles nothing whatever its `include_payload`
/// says (a planted `event` + `include_payload` pair is exactly that shape).
fn payload_hash(sub: &SubscriptionData, event: &TreeChangeEvent) -> Option<Hash> {
    if sub.include_payload && sub.effective_disclosure() == Disclosure::Hashes {
        event.new_hash
    } else {
        None
    }
}

fn payload_miss(
    sub: &SubscriptionData,
    event: &TreeChangeEvent,
    hash: &Hash,
    failed: Option<&entity_store::StoreError>,
) {
    match failed {
        None => tracing::debug!(
            subscription_id = %sub.subscription_id,
            path = %event.path,
            hash = %hash,
            "include_payload: source-side resolution miss — \
             delivering hash-only (EXTENSION-SUBSCRIPTION v3.14 §2.2)"
        ),
        Some(e) => tracing::warn!(
            subscription_id = %sub.subscription_id,
            path = %event.path,
            hash = %hash,
            error = %e,
            "include_payload: the changed entity could not be read — \
             delivering hash-only (EXTENSION-SUBSCRIPTION v3.14 §2.2)"
        ),
    }
}

/// A §4.7 lost marker the notifier binds, and whether the subscription ends.
struct LostMarker {
    subscription_id: String,
    deliver_uri: String,
    reason: &'static str,
    status: u32,
    terminate: bool,
}

/// What the notifier decided for one matched subscription before any read.
// Transient, one per matched subscription, never stored: boxing buys nothing.
#[allow(clippy::large_enum_variant)]
enum Matched {
    /// Limit suppression (§4.6): a marker, nothing read.
    Marker(LostMarker),
    /// A delivery, pending the deliver_token (and payload) reads.
    Deliver(SubscriptionData),
}

/// With its reads taken (the awaited form reads all first).
#[allow(clippy::large_enum_variant)]
enum Read {
    Marker(LostMarker),
    Deliver(SubscriptionData, Option<Entity>, Option<(Hash, Entity)>),
}

/// What one matched subscription comes to.
enum Outcome {
    Marker(LostMarker),
    Queue(Box<Queued>),
    Skip,
}

/// A notification ready to leave once its write is kept.
struct Queued {
    work: DeliveryWork,
    emit_event: Option<EmitEvent>,
    emit_hooks: Vec<(String, EmitHookFn)>,
}

impl Engine {
    /// ⛔ **ONE notifier decision, both roads** — the part before any read:
    /// suppression, the self-guard, the event filter and the limits. `None`
    /// when nothing matches.
    fn matched(
        &self,
        event: &TreeChangeEvent,
        ctx: &ExecutionContext,
    ) -> Option<(&'static str, Vec<Matched>)> {
        if ctx.cascade_depth >= CASCADE_DEPTH_SUBSCRIPTION_SUPPRESS {
            return None;
        }

        // Self-guard: skip paths under the subscription handler's own prefix.
        // Prevents recursive notifications when subscription entities are written.
        let sub_prefix = format!("/{}/system/subscription/", self.local_peer_id);
        if event.path.starts_with(&sub_prefix) {
            return None;
        }
        // ⛔ **The engine's own §4.7 markers notify nobody** (py `-24-a` §3 item
        // 4). A marker is a tree write through this pipeline: a subscription
        // whose pattern covers it was notified of it, and when that delivery
        // failed too it bound another — a loop, held only while consecutive
        // markers came out identical. Another writer's marker still notifies.
        let lost_prefix = format!("/{}/system/runtime/chain-errors/lost/", self.local_peer_id);
        if event.path.starts_with(&lost_prefix)
            && ctx.handler_pattern.as_deref() == Some("system/subscription")
        {
            return None;
        }

        let event_name = match event.change_type {
            ChangeType::Created => "created",
            ChangeType::Modified => "updated",
            ChangeType::Deleted => "deleted",
        };

        let matching_ids = self.match_subscriptions(&event.path);
        if matching_ids.is_empty() {
            return None;
        }

        tracing::debug!(
            path = %event.path,
            event = event_name,
            matching = matching_ids.len(),
            "subscription sync hook: processing event"
        );

        let mut matched = Vec::new();
        let mut subs = self.subscriptions.write().unwrap();
        for sub_id in matching_ids {
            let Some(sub) = subs.get_mut(&sub_id) else {
                continue;
            };
            if !sub.data.events.contains(&event_name.to_string()) {
                continue;
            }
            let action = check_limits(
                &sub.data.limits,
                sub.delivered_count,
                sub.created_at,
                sub.last_delivery,
            );
            matched.push(match action {
                // EXTENSION-SUBSCRIPTION §4.7: limit-exceeded suppression
                // terminating this subscription binds a chain-error marker
                // so chain_trace can distinguish "terminated by policy"
                // from silent drop.
                LimitAction::Terminate(reason) => Matched::Marker(LostMarker {
                    subscription_id: sub.data.subscription_id.clone(),
                    deliver_uri: sub.data.deliver_uri.clone(),
                    reason,
                    status: 0,
                    terminate: true,
                }),
                // §4.7: this notification is suppressed (e.g. rate_limited)
                // but the subscription continues.
                LimitAction::Deny(reason) => Matched::Marker(LostMarker {
                    subscription_id: sub.data.subscription_id.clone(),
                    deliver_uri: sub.data.deliver_uri.clone(),
                    reason,
                    status: 0,
                    terminate: false,
                }),
                LimitAction::Allow => Matched::Deliver(sub.data.clone()),
            });
        }
        Some((event_name, matched))
    }

    /// ⛔ **ONE notifier decision, both roads** — the part after the reads:
    /// the deliver_token's presence and expiry, then the notification.
    /// `token` is `None` only when it is not held (the awaited road halts on
    /// a failed read before it gets here).
    fn decide(
        &self,
        event: &TreeChangeEvent,
        event_name: &str,
        ctx: &ExecutionContext,
        sub_data: SubscriptionData,
        token: Option<Entity>,
        payload: Option<(Hash, Entity)>,
    ) -> Outcome {
        let sub_id = sub_data.subscription_id.clone();
        let capability_denied = || {
            Outcome::Marker(LostMarker {
                subscription_id: sub_id.clone(),
                deliver_uri: sub_data.deliver_uri.clone(),
                reason: crate::chain_error::REASON_CAPABILITY_DENIED,
                status: 403,
                terminate: true,
            })
        };
        // §4.7 capability rejection: token missing.
        let Some(deliver_token) = token else {
            return capability_denied();
        };

        // ⛔ **A token that is held and does not decode is REFUSED, never
        // skipped** (go `-20-c` §3 item 4; arch `-21-r` SA-PY-138: *"a
        // presented value that does not decode is `403`, never absent"*). This
        // was `if let Ok(cap)`, so an undecodable token passed the expiry check
        // by not being read, and the notification was delivered under it.
        let Ok(cap) = CapabilityToken::from_entity(&deliver_token) else {
            return capability_denied();
        };
        // Check token expiry
        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if let Some(expires) = cap.expires_at {
            if now_ms > expires {
                // §4.7 capability rejection: token expired.
                return capability_denied();
            }
        }

        // Build notification entity
        let Some(notification_entity) = build_notification(
            &sub_data.subscription_id,
            event_name,
            sub_data.effective_disclosure(),
            &event.path,
            &event.hash,
            event.previous_hash.as_ref(),
        ) else {
            return Outcome::Skip;
        };

        // EXTENSION-SUBSCRIPTION §2.2 v3.14: bundle changed entity into
        // the delivery envelope's `included` map for subscribers that
        // opted in via include_payload. Normative semantics:
        //   - direct entity at notification.hash only (no closure)
        //   - removes (event.new_hash is None) bundle nothing
        //   - source-side resolution failure ⇒ deliver hash-only + debug
        //     log (never fail-stop); receiver MAY fall back to GET.
        let delivery_included: HashMap<Hash, Entity> = payload.into_iter().collect();

        let notification_hash = notification_entity.content_hash;
        let request = DeliveryRequest {
            request_id: format!("notif-{}-{}", sub_id, now_nanos()),
            deliver_uri: sub_data.deliver_uri.clone(),
            deliver_token,
            params: notification_entity,
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![sub_data.deliver_uri.clone()],
                exclude: vec![],
            }),
            included: delivery_included,
        };

        // GUIDE-INSPECTABILITY v1.2 §2.1 #6 emit hook. Fires after the
        // notification entity is built and before delivery is queued,
        // observer-only; cannot affect dispatch.
        let emit_hooks = self.snapshot_emit_hooks();
        let emit_event = (!emit_hooks.is_empty()).then(|| EmitEvent {
            subscription_id: sub_id.clone(),
            source_change_uri: event.path.clone(),
            notification_hash,
            timestamp_ms: crate::chain_error::capture_failure_timestamp_ms(),
        });

        tracing::debug!(
            subscription_id = %sub_id,
            deliver_uri = %sub_data.deliver_uri,
            event = event_name,
            path = %event.path,
            "subscription sync hook: queuing notification for delivery"
        );

        Outcome::Queue(Box::new(Queued {
            work: DeliveryWork {
                subscription_id: sub_id,
                request,
                // chain_id is propagated from the source change's
                // ExecutionContext per §4.5 so that terminal delivery
                // failures can bind a §4.7 chain-error marker at the
                // correct path.
                chain_id: ctx.chain_id.clone().unwrap_or_default(),
                // W6 attribution (ruling 18): snapshot the triggering caller's
                // identity/cap/request-id now, while we still hold the context —
                // the async worker binds the marker without it.
                author: ctx.author,
                caller_capability: ctx.caller_capability,
                request_id: ctx.request_id.clone(),
            },
            emit_event,
            emit_hooks,
        }))
    }

    /// Queue for async delivery on the shard owning this subscription_id
    /// (preserves within-sub FIFO ordering per v3.15 §5.2; distributes load
    /// across DELIVERY_SHARD_COUNT workers). If the receiver is dropped
    /// (engine shutting down), silently discard — this is non-critical.
    ///
    /// ⛔ **A notification is output, so it waits for the write it reports
    /// to be kept** (`entity_store::scope::after_commit`, K-47). This runs at
    /// write time, inside the writer's scope: queued directly, the worker
    /// could deliver a change a failed commit then drops. The emit event
    /// rides with it — it says the notification left.
    fn queue(&self, queued: Queued) {
        let Queued {
            work,
            emit_event,
            emit_hooks,
        } = queued;
        let tx = self.delivery_txs[shard_for(&work.subscription_id)].clone();
        entity_store::scope::after_commit(Box::new(move || {
            if let Some(emit_event) = emit_event {
                for (_name, hook) in &emit_hooks {
                    hook(&emit_event);
                }
            }
            let _ = tx.send(work);
        }));
    }
}

impl Engine {
    /// Perform async delivery of a single notification.
    pub(crate) async fn deliver_notification(&self, work: DeliveryWork) {
        let deliver_fn = {
            let guard = self.deliver.read().unwrap();
            match guard.as_ref() {
                Some(f) => f.clone(),
                None => return, // no delivery function configured yet
            }
        };

        if !self.live_at_delivery(&work).await {
            return;
        }

        tracing::debug!(
            subscription_id = %work.subscription_id,
            deliver_uri = %work.request.deliver_uri,
            "subscription engine: delivering notification"
        );

        let deliver_uri = work.request.deliver_uri.clone();
        let notification_hash = work.request.params.content_hash;
        let deliver_hooks = self.snapshot_deliver_hooks();
        match deliver_fn(work.request).await {
            Ok(()) => {
                tracing::debug!(
                    subscription_id = %work.subscription_id,
                    "subscription engine: delivery succeeded"
                );
                let mut subs = self.subscriptions.write().unwrap();
                if let Some(sub) = subs.get_mut(&work.subscription_id) {
                    sub.delivered_count += 1;
                    sub.last_delivery = Some(Instant::now());
                }
                drop(subs);
                // §2.1 #7 deliver hook — success arm.
                if !deliver_hooks.is_empty() {
                    let event = DeliverEvent {
                        subscription_id: work.subscription_id.clone(),
                        notification_hash,
                        deliver_uri: deliver_uri.clone(),
                        status: entity_handler::STATUS_OK,
                        error_code: None,
                        timestamp_ms: crate::chain_error::capture_failure_timestamp_ms(),
                    };
                    for (_name, hook) in &deliver_hooks {
                        hook(&event);
                    }
                }
            }
            Err(e) => {
                let err_text = e.to_string();
                tracing::warn!(
                    subscription_id = %work.subscription_id,
                    error = %err_text,
                    "subscription engine: delivery failed"
                );
                // EXTENSION-SUBSCRIPTION §4.7: bind a `lost` chain-error
                // marker so `chain_trace` can distinguish terminal
                // delivery failure from silent drop. Classification per
                // V7 §6.12; mirrors continuation §3.10.5.
                let (reason, status) = match crate::chain_error::refused_arrival(&err_text) {
                    Some((status, code)) => (code, status),
                    None => (crate::chain_error::classify_transport_failure(&err_text), 0),
                };
                // The worker answers no one: a marker that did not land is
                // logged, loudly, rather than reported written.
                if let Err(e) = crate::chain_error::write_lost_error_marker_async(
                    self.content_store.as_ref(),
                    self.location_index.as_ref(),
                    &self.local_peer_id,
                    &work.chain_id,
                    &work.subscription_id,
                    &deliver_uri,
                    reason,
                    status,
                    crate::chain_error::capture_failure_timestamp_ms(),
                    &crate::chain_error::MarkerAttribution {
                        author: work.author,
                        caller_capability: work.caller_capability,
                        request_id: work.request_id.clone(),
                        operation: "deliver",
                    },
                )
                .await
                {
                    tracing::error!(
                        subscription_id = %work.subscription_id,
                        error = %e,
                        "subscription §4.7: the delivery failure's lost marker did not land"
                    );
                }
                // §2.1 #7 deliver hook — failure arm.
                if !deliver_hooks.is_empty() {
                    let event = DeliverEvent {
                        subscription_id: work.subscription_id.clone(),
                        notification_hash,
                        deliver_uri,
                        status,
                        error_code: Some(reason.to_string()),
                        timestamp_ms: crate::chain_error::capture_failure_timestamp_ms(),
                    };
                    for (_name, hook) in &deliver_hooks {
                        hook(&event);
                    }
                }
            }
        }
    }

    /// [`entity_protocol::stored_capability_verifies`] over a capability this
    /// engine stored, with the granter's and leaf grantee's identities read
    /// from durable state — the ONE call both the load re-arm and delivery
    /// liveness make, so the two cannot ask different questions.
    async fn stored_verifies(
        &self,
        local_identity: Hash,
        cap_entity: &Entity,
    ) -> Result<Result<(), &'static str>, entity_store::StoreError> {
        let mut identities = HashMap::new();
        if let Ok(cap) = CapabilityToken::from_entity(cap_entity) {
            for h in cap.granter.as_single().into_iter().chain([&cap.grantee]) {
                if let Some(identity) = self.content_store.load(h).await? {
                    identities.insert(*h, identity);
                }
            }
        }
        entity_protocol::stored_capability_verifies(
            &self.local_peer_id,
            local_identity,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            cap_entity,
            &identities,
        )
        .await
    }

    /// ⛔ **The stored capability is checked LIVE at each delivery** (A-67
    /// DRAFT 3 Amendment 1 §13.1): a subscriber whose capability was revoked,
    /// lapsed, or whose root's record is gone is delivered nothing more, and
    /// the subscription ends — binding §4.7's `lost` marker with the failed
    /// check's code (Amendment 2 §14.1, *a liveness end*). Without it a
    /// reader whose share was taken back kept receiving every edit, payload
    /// included (browser-rust's teardown leg (b); arch `-28-i` A-28i-1).
    ///
    /// The predicate is [`entity_protocol::stored_capability_verifies`], the
    /// one the load re-arm asks ([`Self::rearm`]) — one rule, one statement.
    ///
    /// - A notification queued for a subscription that has since ended is
    ///   dropped: there is no record left to judge it live by.
    /// - `subscriber_capability: None` is a `subscribe` that served no
    ///   principal — the peer's own authority, live for this process.
    /// - A read that failed establishes nothing: this notification is withheld
    ///   (`lost`, `500 storage_error`) and the subscription is NOT ended — a
    ///   destructive act needs its precondition established (§6.7.6).
    async fn live_at_delivery(&self, work: &DeliveryWork) -> bool {
        let stored = self
            .subscriptions
            .read()
            .unwrap()
            .get(&work.subscription_id)
            .map(|s| s.data.subscriber_capability);
        let Some(subscriber_capability) = stored else {
            tracing::debug!(
                subscription_id = %work.subscription_id,
                "subscription engine: subscription ended; dropping a queued notification"
            );
            return false;
        };
        let Some(cap_hash) = subscriber_capability else {
            return true;
        };
        let verdict = match self.local_identity {
            None => Ok(Err("capability_denied")),
            Some(local_identity) => match self.content_store.load(&cap_hash).await {
                Err(e) => Err(e),
                Ok(None) => Ok(Err("capability_denied")),
                Ok(Some(cap_entity)) => self.stored_verifies(local_identity, &cap_entity).await,
            },
        };
        let (code, status, end) = match verdict {
            Ok(Ok(())) => return true,
            Ok(Err(code)) => (code, 403, true),
            Err(e) => {
                tracing::error!(
                    subscription_id = %work.subscription_id,
                    error = %e,
                    "subscription §13.1: the subscriber capability's liveness could not be \
                     read; this notification is withheld"
                );
                ("storage_error", 500, false)
            }
        };
        tracing::warn!(
            subscription_id = %work.subscription_id,
            subscriber_capability = %cap_hash,
            code,
            "subscription §13.1: the subscriber capability is not live at delivery"
        );
        if let Err(e) = crate::chain_error::write_lost_error_marker_async(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.local_peer_id,
            &work.chain_id,
            &work.subscription_id,
            &work.request.deliver_uri,
            code,
            status,
            crate::chain_error::capture_failure_timestamp_ms(),
            &crate::chain_error::MarkerAttribution {
                author: work.author,
                caller_capability: work.caller_capability,
                request_id: work.request_id.clone(),
                operation: "deliver",
            },
        )
        .await
        {
            tracing::error!(
                subscription_id = %work.subscription_id,
                error = %e,
                "subscription §14.1: the liveness end's lost marker did not land"
            );
        }
        if end {
            if let Err(e) = self
                .terminate_subscription_async(&work.subscription_id)
                .await
            {
                tracing::error!(
                    subscription_id = %work.subscription_id,
                    error = %e,
                    "subscription §13.1: a subscription no longer live could not be ended"
                );
            }
        }
        false
    }

    /// Find subscriptions matching a path.
    fn match_subscriptions(&self, path: &str) -> Vec<String> {
        let index = self.path_index.read().unwrap();
        let mut results = Vec::new();

        for (pattern, ids) in index.iter() {
            if pattern_matches(pattern, path) {
                results.extend(ids.iter().cloned());
            }
        }
        results
    }

    /// Through the awaited unbind. ⛔ An
    /// unbind refused before it unbound is `Err`, and the retention of the
    /// subscription's chain is NOT released: it is still bound.
    async fn terminate_subscription_async(&self, id: &str) -> Result<(), entity_store::StoreError> {
        self.remove(id);
        let path = self.subscription_path(id);
        let (_, cascade) = self
            .location_index
            .remove_async(&path, ExecutionContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, &path)?;
        self.retentions.release_bound_at(&path);
        Ok(())
    }

    fn subscription_path(&self, id: &str) -> String {
        format!("/{}/system/subscription/{}", self.local_peer_id, id)
    }
}

// ---------------------------------------------------------------------------
// Pattern matching
// ---------------------------------------------------------------------------

/// SUBSCRIPTION §4.3: *"the same matching rules as capability patterns"* —
/// so this IS core §5.4's matcher, never a copy of it. ⛔ The copy this
/// replaced stripped `/*` and tested `starts_with` with no segment boundary,
/// so `/P/secret/*` matched `/P/secretive/x` and delivered its payload under
/// a grant of only `/P/secret/*` (go `-20-c` §1, G-20c-1).
fn pattern_matches(pattern: &str, path: &str) -> bool {
    entity_capability::matches_pattern(path, pattern)
}

// ---------------------------------------------------------------------------
// Limit checking
// ---------------------------------------------------------------------------

fn check_limits(
    limits: &Option<SubscriptionLimits>,
    delivered_count: u64,
    created_at: Instant,
    last_delivery: Option<Instant>,
) -> LimitAction {
    let limits = match limits {
        Some(l) => l,
        None => return LimitAction::Allow,
    };

    // max_events
    if let Some(max) = limits.max_events {
        if delivered_count >= max {
            return LimitAction::Terminate(crate::chain_error::REASON_MAX_EVENTS_REACHED);
        }
    }

    // max_duration_ms
    if let Some(max_ms) = limits.max_duration_ms {
        let elapsed = created_at.elapsed().as_millis() as u64;
        if elapsed >= max_ms {
            return LimitAction::Terminate(crate::chain_error::REASON_MAX_DURATION_REACHED);
        }
    }

    // rate_limit (per minute)
    if let Some(rate) = limits.rate_limit {
        if rate > 0 {
            if let Some(last) = last_delivery {
                let min_interval_ms = 60_000 / rate;
                if last.elapsed().as_millis() < min_interval_ms as u128 {
                    return LimitAction::Deny(crate::chain_error::REASON_RATE_LIMITED);
                }
            }
        }
    }

    LimitAction::Allow
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The notification at the subscription's disclosure level (A-67 §14.1):
/// at `hashes`, `uri`, `hash` and `previous_hash`; at `event`,
/// `subscription_id` and `event` and NOTHING else — every other member
/// absent, never null or empty (one value, one encoding).
fn build_notification(
    subscription_id: &str,
    event: &str,
    disclosure: Disclosure,
    uri: &str,
    hash: &Hash,
    previous_hash: Option<&Hash>,
) -> Option<Entity> {
    let mut fields = vec![
        (entity_ecf::text("event"), entity_ecf::text(event)),
        (
            entity_ecf::text("subscription_id"),
            entity_ecf::text(subscription_id),
        ),
    ];
    if disclosure == Disclosure::Hashes {
        fields.push((
            entity_ecf::text("hash"),
            entity_ecf::Value::Bytes(hash.to_bytes().to_vec()),
        ));
        fields.push((entity_ecf::text("uri"), entity_ecf::text(uri)));
        if let Some(prev) = previous_hash {
            fields.push((
                entity_ecf::text("previous_hash"),
                entity_ecf::Value::Bytes(prev.to_bytes().to_vec()),
            ));
        }
    }
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_SUBSCRIPTION_NOTIFICATION, data).ok()
}

fn now_nanos() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    // Rows plant and read fixtures through the index's synchronous primitives
    // (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::LocationIndex;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn make_engine() -> Arc<Engine> {
        Arc::new(Engine::new(
            Arc::new(MemoryContentStore::new()),
            entity_store::Unhooked::over(Arc::new(MemoryLocationIndex::new())),
            "test_peer".to_string(),
        ))
    }

    /// Drain every shard's delivery receiver and return the work items in
    /// shard order. Takes the shard receivers exclusively (engine is no
    /// longer drivable by `start()` afterwards) — single-shot test helper.
    fn drain_all(engine: &Engine) -> Vec<DeliveryWork> {
        let rxs = engine
            .delivery_rxs
            .lock()
            .unwrap()
            .take()
            .expect("delivery_rxs already taken");
        let mut out = Vec::new();
        for mut rx in rxs {
            while let Ok(w) = rx.try_recv() {
                out.push(w);
            }
        }
        out
    }

    fn make_sub_data(id: &str, pattern: &str) -> SubscriptionData {
        SubscriptionData {
            subscription_id: id.to_string(),
            pattern: pattern.to_string(),
            events: vec!["created".into(), "updated".into(), "deleted".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: Hash::zero(),
            created_at: 0,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(Disclosure::Hashes),
        }
    }

    #[test]
    fn test_register_remove() {
        let engine = make_engine();
        engine.register(make_sub_data("sub-1", "app/*"));
        assert!(engine.subscriptions.read().unwrap().contains_key("sub-1"));

        engine.remove("sub-1");
        assert!(!engine.subscriptions.read().unwrap().contains_key("sub-1"));
        assert!(engine.path_index.read().unwrap().get("app/*").is_none());
    }

    #[test]
    fn test_find_renewal() {
        let engine = make_engine();
        let mut sub = make_sub_data("sub-1", "app/data");
        sub.subscriber_identity = Hash::compute("t", b"alice");
        sub.deliver_uri = "alice/inbox".to_string();
        engine.register(sub);

        let found = engine.find_renewal(Hash::compute("t", b"alice"), "app/data", "alice/inbox");
        assert_eq!(found, Some("sub-1".to_string()));

        let not_found = engine.find_renewal(Hash::compute("t", b"bob"), "app/data", "alice/inbox");
        assert!(not_found.is_none());
    }

    #[test]
    fn test_pattern_matching() {
        assert!(pattern_matches("*", "anything"));
        assert!(pattern_matches("app/*", "app/data"));
        assert!(pattern_matches("app/*", "app/data/nested"));
        assert!(!pattern_matches("app/*", "app")); // must have something after prefix
        assert!(pattern_matches("app/data", "app/data"));
        assert!(!pattern_matches("app/data", "app/other"));
    }

    #[test]
    fn test_pattern_matching_absolute() {
        // After leading-slash convention, both patterns and paths are absolute
        assert!(pattern_matches("*", "/peer/system/tree"));
        assert!(pattern_matches("/peer/system/*", "/peer/system/tree"));
        assert!(pattern_matches("/peer/system/*", "/peer/system/tree/foo"));
        assert!(!pattern_matches("/peer/system/*", "/peer/system"));
        assert!(pattern_matches("/peer/system/tree", "/peer/system/tree"));
        assert!(!pattern_matches("/peer/system/tree", "/other/system/tree"));
    }

    #[test]
    fn test_match_subscriptions() {
        let engine = make_engine();
        engine.register(make_sub_data("sub-1", "app/*"));
        engine.register(make_sub_data("sub-2", "app/data"));
        engine.register(make_sub_data("sub-3", "other/*"));

        let matches = engine.match_subscriptions("app/data");
        assert_eq!(matches.len(), 2); // sub-1 (wildcard) + sub-2 (exact)

        let matches2 = engine.match_subscriptions("other/thing");
        assert_eq!(matches2.len(), 1);
    }

    #[test]
    fn test_check_limits_no_limits() {
        let action = check_limits(&None, 0, Instant::now(), None);
        assert!(matches!(action, LimitAction::Allow));
    }

    #[test]
    fn test_check_limits_max_events_terminate() {
        let limits = Some(SubscriptionLimits {
            max_events: Some(5),
            max_duration_ms: None,
            rate_limit: None,
        });
        let action = check_limits(&limits, 5, Instant::now(), None);
        assert!(matches!(action, LimitAction::Terminate(_)));
    }

    /// G-20c-1: a subtree pattern matches on its prefix WITH the trailing `/`
    /// (core §5.4). Driven through `on_tree_change_async`, the delivery entry
    /// point, so a matcher the engine stops calling cannot pass it.
    #[tokio::test]
    async fn a_subtree_subscription_is_not_delivered_a_sibling_name_that_shares_its_prefix() {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));
        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();
        let mut sub = make_sub_data("sub-secret", "/peer1/app/secret/*");
        sub.deliver_token = token_hash;
        engine.register(sub);

        let captured: Arc<std::sync::Mutex<Vec<EmitEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        engine.add_emit_hook("test/emit-observer", move |e| {
            captured_clone.lock().unwrap().push(e.clone());
        });

        for path in ["/peer1/app/secretive/x", "/peer1/app/secret/x"] {
            let changed = Hash::compute("app/data", path.as_bytes());
            let event = TreeChangeEvent {
                path: path.to_string(),
                hash: changed,
                previous_hash: None,
                new_hash: Some(changed),
                change_type: ChangeType::Created,
                context: None,
            };
            let mut ctx = ExecutionContext::default();
            engine.on_tree_change_async(&event, &mut ctx).await.unwrap();
        }

        let evts = captured.lock().unwrap();
        let uris: Vec<&str> = evts.iter().map(|e| e.source_change_uri.as_str()).collect();
        assert_eq!(uris.len(), 1, "one delivery, not two: {uris:?}");
        assert!(
            uris[0].ends_with("/peer1/app/secret/x"),
            "only the path under `/peer1/app/secret/` is delivered; the sibling name is not: {uris:?}"
        );
    }

    #[tokio::test]
    async fn a2_emit_hook_fires_on_matched_subscription() {
        // GUIDE-INSPECTABILITY v1.2 §2.1 #6: emit hook fires once per
        // matched subscription after notification entity is built.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();

        let mut sub = make_sub_data("sub-emit-1", "app/*");
        sub.deliver_token = token_hash;
        engine.register(sub);

        let captured: Arc<std::sync::Mutex<Vec<EmitEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        engine.add_emit_hook("test/emit-observer", move |e| {
            captured_clone.lock().unwrap().push(e.clone());
        });

        let changed = Hash::compute("app/data", b"x");
        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: changed,
            previous_hash: None,
            new_hash: Some(changed),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let evts = captured.lock().unwrap();
        assert_eq!(evts.len(), 1, "exactly one emit event expected");
        assert_eq!(evts[0].subscription_id, "sub-emit-1");
        assert_eq!(evts[0].source_change_uri, "app/data");
    }

    /// A store whose commit is deferred, and refused on demand.
    struct DeferredProbe(bool);

    impl entity_store::scope::Deferred for DeferredProbe {
        fn commit(
            &self,
            _scope: entity_store::scope::ScopeId,
        ) -> entity_store::scope::CommitFuture {
            let fail = self.0;
            Box::pin(async move {
                if fail {
                    Err(entity_store::StoreError::Full("refused by a test".into()))
                } else {
                    Ok(())
                }
            })
        }
        fn discard(&self, _scope: entity_store::scope::ScopeId) {}
    }

    /// ⛔ K-47: the hook runs at write time inside the writer's scope, so a
    /// notification queued there could reach a subscriber for a write the
    /// commit then drops. It leaves once the scope commits, never if it fails —
    /// and the emit event, which says it left, with it.
    #[tokio::test]
    async fn a_notification_leaves_only_once_its_write_is_kept_and_never_if_the_commit_fails() {
        for fail in [false, true] {
            let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
            let engine = Arc::new(Engine::new(
                store.clone(),
                entity_store::Unhooked::over(index),
                "peer1".to_string(),
            ));
            let token = Entity::new(
                "system/capability/token",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("granter"),
                        entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                    ),
                    (
                        entity_ecf::text("grantee"),
                        entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                    ),
                    // A token decodes only with its required `created_at`.
                    (
                        entity_ecf::text("created_at"),
                        entity_ecf::Value::Integer(0.into()),
                    ),
                ])),
            )
            .unwrap();
            let mut sub = make_sub_data("sub-k47", "app/*");
            sub.deliver_token = store.put(token).unwrap();
            engine.register(sub);
            let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let e2 = emitted.clone();
            engine.add_emit_hook("test/k47", move |_| {
                e2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            });

            let changed = Hash::compute("app/data", b"x");
            let event = TreeChangeEvent {
                path: "app/data".to_string(),
                hash: changed,
                previous_hash: None,
                new_hash: Some(changed),
                change_type: ChangeType::Created,
                context: None,
            };
            let deferred: Arc<dyn entity_store::scope::Deferred> = Arc::new(DeferredProbe(fail));
            let (_, kept) = entity_store::scope::run(async {
                entity_store::scope::enlist(&deferred);
                let mut ctx = ExecutionContext::default();
                engine.on_tree_change_async(&event, &mut ctx).await.unwrap();
                assert_eq!(
                    emitted.load(std::sync::atomic::Ordering::Relaxed),
                    0,
                    "nothing is said before the write it reports is kept"
                );
            })
            .await;
            assert_eq!(kept.is_err(), fail);
            let works = drain_all(&engine);
            let said = emitted.load(std::sync::atomic::Ordering::Relaxed);
            if fail {
                assert!(works.is_empty(), "a dropped write is delivered to nobody");
                assert_eq!(said, 0, "nor is it said to have been emitted");
            } else {
                assert_eq!(works.len(), 1, "a kept write is delivered");
                assert_eq!(said, 1);
            }
        }
    }

    /// ⛔ **A delivery worker writes only inside a write scope**
    /// (`PLAN-2026-11-18-a` step 1). Driven through [`Engine::start`]'s
    /// worker, the road's real entry: a write notifies, the delivery fails,
    /// and the worker binds the `lost` marker. Every binding the worker makes
    /// is in a scope. Unscoped, the marker was visible before it was kept.
    #[tokio::test]
    async fn a_failed_deliverys_lost_marker_is_written_in_a_scope() {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(probe.clone()),
            "peer1".to_string(),
        ));
        let token = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let mut sub = make_sub_data("sub-lost", "app/*");
        sub.deliver_token = store.put(token).unwrap();
        engine.register(sub);
        let err_fn: DeliverFn = Arc::new(|_req| {
            Box::pin(async move {
                Err::<(), HandlerError>(HandlerError::Internal("connection broken".to_string()))
            })
        });
        *engine.deliver.write().unwrap() = Some(err_fn);
        let _workers = engine.start();

        let before = probe.writes().len();
        let changed = Hash::compute("app/data", b"x");
        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: changed,
            previous_hash: None,
            new_hash: Some(changed),
            change_type: ChangeType::Created,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .unwrap();
        for _ in 0..500 {
            if probe.writes().len() > before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let worker = probe.writes().split_off(before);
        assert!(!worker.is_empty(), "the failed delivery bound no marker");
        assert!(
            worker.iter().all(|(_, s)| s.is_some()),
            "a delivery worker bound outside any scope: {worker:?}"
        );
    }

    /// ⛔ **The engine's own §4.7 marker notifies nobody** (py `-24-a` §3 item 4,
    /// checked here). A marker is a tree write through the notifying pipeline,
    /// so a subscription whose pattern covers `system/runtime/chain-errors/lost/`
    /// was notified of it; when that delivery failed too, it bound another
    /// marker, and the loop never ended. Since DRAFT 2 a refused delivery is a
    /// failed one, which made this reachable by any subscriber whose token the
    /// inbox's peer refuses. One write, one failing deliverer: one marker.
    #[tokio::test]
    async fn the_engines_own_lost_marker_notifies_no_subscription() {
        use entity_store::WritePipeline;
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let notifying = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(Engine::new(
            store.clone(),
            notifying.clone(),
            PEER.to_string(),
        ));
        notifying.register_hook(engine.clone());
        // A token that DECODES, so the engine reaches the deliverer: one that
        // does not is a sync `capability_denied` marker that ends the
        // subscription, and the row would measure that road instead.
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![],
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
        .unwrap();
        let mut sub = make_sub_data("sub-everything", &format!("/{PEER}/*"));
        sub.deliver_token = store.put(token).unwrap();
        engine.register(sub);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let refused: DeliverFn = Arc::new(move |_req| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Err(crate::delivery_refused(403, "capability_denied")) })
        });
        *engine.deliver.write().unwrap() = Some(refused);
        let _workers = engine.start();

        let h = store
            .put(Entity::new("app/data", b"x".to_vec()).unwrap())
            .unwrap();
        notifying
            .set_async(&format!("/{PEER}/app/x"), h, ExecutionContext::default())
            .await;
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        // ⚠ Assert the DELIVERIES, not the marker count: a second marker with
        // the same body re-binds the same path and fires nothing, so the count
        // stays 1 while the subscription was notified of its own marker
        // (measured: 2 deliveries, 1 marker, before the fix).
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the subscription was notified of the engine's own lost marker"
        );
        assert_eq!(lost_markers(inner.as_ref()).len(), 1);
    }

    #[tokio::test]
    async fn a2_deliver_hook_fires_on_success_and_failure() {
        // GUIDE-INSPECTABILITY v1.2 §2.1 #7: deliver hook fires once per
        // outcome (Ok or Err).
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        let captured: Arc<std::sync::Mutex<Vec<DeliverEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        engine.add_deliver_hook("test/deliver-observer", move |e| {
            captured_clone.lock().unwrap().push(e.clone());
        });

        // Helper to build a DeliveryWork for direct deliver_notification testing.
        let notification = Entity::new("test/notif", b"payload".to_vec()).unwrap();
        let notification_hash = notification.content_hash;
        let make_work = || DeliveryWork {
            subscription_id: "sub-deliver".to_string(),
            request: DeliveryRequest {
                request_id: "req-1".to_string(),
                deliver_uri: "user/inbox".to_string(),
                deliver_token: Entity::new("x", b"x".to_vec()).unwrap(),
                params: notification.clone(),
                resource: None,
                included: HashMap::new(),
            },
            chain_id: String::new(),
            author: None,
            caller_capability: None,
            request_id: None,
        };

        // Delivery is judged against the registered subscription (§13.1); one
        // serving no principal is live for this process.
        engine.register(make_sub_data("sub-deliver", "/peer1/*"));

        // Success case.
        let ok_fn: DeliverFn = Arc::new(|_req| Box::pin(async move { Ok::<(), HandlerError>(()) }));
        *engine.deliver.write().unwrap() = Some(ok_fn);
        engine.deliver_notification(make_work()).await;

        // Failure case.
        let err_fn: DeliverFn = Arc::new(|_req| {
            Box::pin(async move {
                Err::<(), HandlerError>(HandlerError::Internal("connection broken".to_string()))
            })
        });
        *engine.deliver.write().unwrap() = Some(err_fn);
        engine.deliver_notification(make_work()).await;

        let evts = captured.lock().unwrap();
        assert_eq!(evts.len(), 2, "expected one success + one failure event");
        assert_eq!(evts[0].subscription_id, "sub-deliver");
        assert_eq!(evts[0].notification_hash, notification_hash);
        assert_eq!(evts[0].status, entity_handler::STATUS_OK);
        assert!(
            evts[0].error_code.is_none(),
            "success arm has no error_code"
        );

        assert_eq!(evts[1].status, 0, "failure arm uses status=0 sentinel");
        assert_eq!(
            evts[1].error_code.as_deref(),
            Some("connection_broken"),
            "classified transport reason"
        );
    }

    #[tokio::test]
    async fn b1_sync_hook_binds_marker_on_max_events_terminate() {
        // EXTENSION-SUBSCRIPTION §4.7: when limit-suppression terminates a
        // subscription, a `lost`-variant chain-error marker MUST bind at
        // `system/runtime/chain-errors/lost/{chain_id}/{subscription_id}/{reason}/{marker_hash}`.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();

        // max_events=0 → first delivery attempt triggers Terminate.
        let mut sub = make_sub_data("sub-1", "app/*");
        sub.deliver_token = token_hash;
        sub.limits = Some(SubscriptionLimits {
            max_events: Some(0),
            max_duration_ms: None,
            rate_limit: None,
        });
        engine.register(sub);

        let changed = Hash::compute("app/data", b"x");
        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: changed,
            previous_hash: None,
            new_hash: Some(changed),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext {
            chain_id: Some("chain-xyz".to_string()),
            ..Default::default()
        };
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let prefix = "/peer1/system/runtime/chain-errors/lost/chain-xyz/sub-1/max_events_reached/";
        let bound = index.list(prefix);
        assert!(
            !bound.is_empty(),
            "max_events terminate must bind a §4.7 chain-error marker; \
             expected something under {prefix}, got {:?}",
            bound
        );
    }

    #[tokio::test]
    async fn b1_sync_hook_binds_marker_on_missing_token() {
        // EXTENSION-SUBSCRIPTION §4.7 capability-rejection: token referenced
        // by the subscription is not in the content store.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        // deliver_token points at a hash that's NEVER put into the store.
        let mut sub = make_sub_data("sub-missing-token", "app/*");
        sub.deliver_token = Hash::compute("phantom", b"unknown");
        engine.register(sub);

        let changed = Hash::compute("app/data", b"x");
        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: changed,
            previous_hash: None,
            new_hash: Some(changed),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        // No chain_id propagated — marker should fall back to subscription_id
        // as the chain segment per chain_error.rs fallback behavior.
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let prefix = "/peer1/system/runtime/chain-errors/lost/sub-missing-token/sub-missing-token/capability_denied/";
        let bound = index.list(prefix);
        assert!(
            !bound.is_empty(),
            "missing-token capability rejection must bind a §4.7 marker; \
             expected something under {prefix}, got {:?}",
            bound
        );
    }

    #[test]
    fn test_build_notification() {
        let hash = Hash::compute("test", b"data");
        let entity = build_notification(
            "sub-1",
            "created",
            Disclosure::Hashes,
            "app/data",
            &hash,
            None,
        )
        .unwrap();
        assert_eq!(
            entity.entity_type,
            entity_types::TYPE_SUBSCRIPTION_NOTIFICATION
        );
    }

    #[tokio::test]
    async fn test_sync_hook_include_payload_attaches_entity() {
        // PROPOSAL-CONVERGENT-MIRRORING §2: when include_payload is set, the
        // changed entity must be attached to DeliveryRequest.included keyed by
        // the new hash. When not set, included must be empty.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        // deliver_token in store (required by hook)
        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();

        // The actual changed entity that should be bundled.
        let changed_entity = Entity::new("app/data", b"hello".to_vec()).unwrap();
        let changed_hash = store.put(changed_entity.clone()).unwrap();

        // Sub A — opted into include_payload
        let mut sub_a = make_sub_data("sub-A", "app/*");
        sub_a.deliver_token = token_hash;
        sub_a.include_payload = true;
        sub_a.deliver_uri = "user/inbox/A".to_string();
        engine.register(sub_a);

        // Sub B — default (no include_payload)
        let mut sub_b = make_sub_data("sub-B", "app/*");
        sub_b.deliver_token = token_hash;
        sub_b.include_payload = false;
        sub_b.deliver_uri = "user/inbox/B".to_string();
        engine.register(sub_b);

        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: changed_hash,
            previous_hash: None,
            new_hash: Some(changed_hash),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let works = drain_all(&engine);
        assert_eq!(works.len(), 2, "two deliveries expected");
        let mut seen_a_payload = false;
        let mut seen_b_no_payload = false;
        for work in works {
            if work.subscription_id == "sub-A" {
                assert!(
                    work.request.included.contains_key(&changed_hash),
                    "sub-A opted into include_payload — entity must be bundled"
                );
                seen_a_payload = true;
            } else if work.subscription_id == "sub-B" {
                assert!(
                    work.request.included.is_empty(),
                    "sub-B did not opt in — included must be empty"
                );
                seen_b_no_payload = true;
            }
        }
        assert!(
            seen_a_payload && seen_b_no_payload,
            "both subs should have fired"
        );
    }

    #[tokio::test]
    async fn test_sync_hook_include_payload_skips_on_delete() {
        // No new_hash on delete → no entity to bundle, even if opted in.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();

        let mut sub = make_sub_data("sub-del", "app/*");
        sub.deliver_token = token_hash;
        sub.include_payload = true;
        engine.register(sub);

        let prev_hash = Hash::compute("app/data", b"old");
        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: prev_hash, // fallback hash for delete = previous_hash
            previous_hash: Some(prev_hash),
            new_hash: None, // delete
            change_type: ChangeType::Deleted,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let works = drain_all(&engine);
        assert_eq!(works.len(), 1, "delete should still fire notification");
        assert!(works[0].request.included.is_empty(), "no entity on delete");
    }

    #[tokio::test]
    async fn test_sync_hook_queues_delivery() {
        // Verify that on_tree_change queues a delivery request for a matching
        // subscription.  We read from the delivery channel to confirm.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        // We need a deliver_token entity in the content store
        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();

        let mut sub = make_sub_data("sub-match", "app/*");
        sub.deliver_token = token_hash;
        engine.register(sub);

        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: Hash::compute("test", b"data"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"data")),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // The delivery work should be queued on this sub's shard.
        let works = drain_all(&engine);
        assert_eq!(works.len(), 1, "should have queued delivery work");
        assert_eq!(works[0].subscription_id, "sub-match");
        assert!(works[0].request.deliver_uri.contains("user/inbox"));
    }

    #[tokio::test]
    async fn test_sync_hook_cascade_suppression() {
        let engine = make_engine();
        engine.register(make_sub_data("sub-1", "app/*"));

        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: Hash::compute("test", b"data"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"data")),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext {
            cascade_depth: CASCADE_DEPTH_SUBSCRIPTION_SUPPRESS,
            ..Default::default()
        };
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // Should not have queued anything
        assert!(
            drain_all(&engine).is_empty(),
            "should not queue at cascade depth threshold"
        );
    }

    #[tokio::test]
    async fn test_sync_hook_self_guard() {
        let engine = make_engine();
        engine.register(make_sub_data("sub-1", "*"));

        // Event on a subscription path itself should be skipped
        let event = TreeChangeEvent {
            path: "/test_peer/system/subscription/sub-1".to_string(),
            hash: Hash::compute("test", b"data"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"data")),
            change_type: ChangeType::Created,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // Should not have queued anything
        assert!(
            drain_all(&engine).is_empty(),
            "should skip self-subscription paths"
        );
    }

    #[tokio::test]
    async fn test_sync_hook_event_filter() {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            "peer1".to_string(),
        ));

        // Register subscription that only wants "created" events
        let token_entity = Entity::new(
            "system/capability/token",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(Hash::zero().to_bytes().to_vec()),
                ),
                // A token decodes only with its required `created_at`.
                (
                    entity_ecf::text("created_at"),
                    entity_ecf::Value::Integer(0.into()),
                ),
            ])),
        )
        .unwrap();
        let token_hash = store.put(token_entity).unwrap();

        let sub = SubscriptionData {
            subscription_id: "sub-filter".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()], // only created
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: token_hash,
            created_at: 0,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(Disclosure::Hashes),
        };
        engine.register(sub);

        // Send an "updated" event — should not match the filter
        let event = TreeChangeEvent {
            path: "app/data".to_string(),
            hash: Hash::compute("test", b"data"),
            previous_hash: Some(Hash::compute("test", b"old")),
            new_hash: Some(Hash::compute("test", b"data")),
            change_type: ChangeType::Modified,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        assert!(
            drain_all(&engine).is_empty(),
            "updated event should not match created-only subscription"
        );
    }

    #[test]
    fn test_shard_for_is_stable() {
        // Same subscription_id MUST always hash to the same shard — that's
        // the within-sub FIFO guarantee (v3.15 §5.2). DefaultHasher is
        // seeded per-process but stable within one run; the contract here
        // is that repeated calls inside one Engine lifetime agree.
        for id in ["sub-A", "sub-B", "sub-C", "sub-1", "sub-2", "longer-id-x"] {
            let a = shard_for(id);
            let b = shard_for(id);
            assert_eq!(a, b, "shard_for({id}) must be stable");
            assert!(a < DELIVERY_SHARD_COUNT);
        }
    }

    #[test]
    fn test_delivery_sharding_distributes_across_workers() {
        // EXTENSION-SUBSCRIPTION v3.15 §5.2 — within-subscription ordering
        // MUST be preserved (FIFO); cross-subscription ordering is impl-
        // defined and we shard across DELIVERY_SHARD_COUNT workers. This
        // test verifies the distribution: a batch of subscription_ids with
        // distinct hashes lands on multiple shards (not all in shard 0).
        //
        // The probe doesn't run a real worker — it queues fake DeliveryWork
        // directly via the shard router and asserts at least two shards
        // received work. That refutes the "single-loop bottleneck" F1
        // shape: the channel is no longer a single queue.
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Engine::new(
            store,
            entity_store::Unhooked::over(index),
            "peer1".to_string(),
        );

        // Generate enough subscription_ids that at least two shards are hit
        // with overwhelming probability (uniform DefaultHasher over 4
        // shards — 32 ids gives P(all in one shard) ≈ 4 * (1/4)^32 ≈ 0).
        let ids: Vec<String> = (0..32).map(|i| format!("probe-sub-{i:03}")).collect();
        let mut per_shard_counts = vec![0usize; DELIVERY_SHARD_COUNT];
        for id in &ids {
            let s = shard_for(id);
            per_shard_counts[s] += 1;
            engine.delivery_txs[s]
                .send(DeliveryWork {
                    subscription_id: id.clone(),
                    request: DeliveryRequest {
                        request_id: format!("req-{id}"),
                        deliver_uri: "user/inbox".to_string(),
                        deliver_token: Entity::new("x", b"x".to_vec()).unwrap(),
                        params: Entity::new("y", b"y".to_vec()).unwrap(),
                        resource: None,
                        included: HashMap::new(),
                    },
                    chain_id: String::new(),
                    author: None,
                    caller_capability: None,
                    request_id: None,
                })
                .unwrap();
        }
        let used_shards = per_shard_counts.iter().filter(|c| **c > 0).count();
        assert!(
            used_shards >= 2,
            "expected work to distribute across >=2 shards; got per_shard_counts={per_shard_counts:?}"
        );

        // Drain each shard independently and verify within-shard FIFO: ids
        // arrive in the order they were sent to their own shard.
        let mut expected_per_shard: Vec<Vec<String>> = vec![Vec::new(); DELIVERY_SHARD_COUNT];
        for id in &ids {
            expected_per_shard[shard_for(id)].push(id.clone());
        }
        let rxs = engine.delivery_rxs.lock().unwrap().take().unwrap();
        for (shard, mut rx) in rxs.into_iter().enumerate() {
            let mut got = Vec::new();
            while let Ok(w) = rx.try_recv() {
                got.push(w.subscription_id);
            }
            assert_eq!(got, expected_per_shard[shard], "shard {shard} FIFO order");
        }
    }

    /// A peer id a real pipeline accepts as a path's first segment.
    const PEER: &str = "testPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    /// A peer's pipeline with the engine registered as its notifier, over
    /// `store`: the road a real write reaches the consumer by.
    fn notifier_over(
        store: Arc<dyn ContentStore>,
    ) -> (Arc<entity_store::NotifyingLocationIndex>, Arc<Engine>) {
        let index = Arc::new(entity_store::NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(Engine::new(store, index.clone(), PEER.to_string()));
        index.register_hook(engine.clone());
        (index, engine)
    }

    fn lost_markers(index: &dyn LocationIndex) -> Vec<String> {
        index
            .list(&format!("/{PEER}/system/runtime/chain-errors/lost/"))
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    fn errored(cascade: &entity_store::CascadeResult) -> Vec<(String, u32, String)> {
        cascade
            .consumers_errored
            .iter()
            .map(|h| (h.consumer_name.clone(), h.error_code, h.wire_code.clone()))
            .collect()
    }

    /// ⛔ **An awaited write whose matching subscription's deliver_token
    /// cannot be READ halts the notifier `(500, storage_error)`; the
    /// subscription is NOT ended and no `capability_denied` marker is
    /// bound** (step 4). Before: the failed read was the §4.7 capability
    /// rejection — a marker naming the token denied, and the subscription
    /// terminated and unbound over a token that is held. The control is the
    /// same subscription with its token NOT held: that is the rejection, and
    /// stays one.
    #[tokio::test]
    async fn an_unreadable_deliver_token_halts_the_notifier_and_ends_nothing() {
        use entity_store::WritePipeline;
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let (index, engine) = notifier_over(store.clone());
        let token = Entity::new("system/capability", vec![0xa0]).unwrap();
        let token_hash = store.put(token).unwrap();
        cold.make_unreadable(token_hash);
        let mut sub = make_sub_data("sub-held", &format!("/{PEER}/app/*"));
        sub.deliver_token = token_hash;
        engine.register(sub);
        let sub_path = format!("/{PEER}/system/subscription/sub-held");
        index.set(&sub_path, Hash::compute("t", b"the subscription"));

        let path = format!("/{PEER}/app/data");
        let cascade = index
            .set_async(&path, Hash::compute("t", b"x"), ExecutionContext::default())
            .await;
        assert!(
            cascade.binding_committed,
            "a halt never reverses the binding"
        );
        assert_eq!(
            errored(&cascade),
            vec![(NOTIFIER.to_string(), 500, "storage_error".to_string())],
            "an unreadable token must halt, not read as denied"
        );
        assert!(
            engine
                .subscriptions
                .read()
                .unwrap()
                .contains_key("sub-held"),
            "the subscription was ended over a token that is held"
        );
        assert!(index.get(&sub_path).is_some(), "it stays bound");
        assert_eq!(lost_markers(index.as_ref()), Vec::<String>::new());

        // Control: a token that is NOT held is the §4.7 rejection.
        let mut gone = make_sub_data("sub-gone", &format!("/{PEER}/other/*"));
        gone.deliver_token = Hash::compute("phantom", b"never stored");
        engine.register(gone);
        let cascade = index
            .set_async(
                &format!("/{PEER}/other/data"),
                Hash::compute("t", b"y"),
                ExecutionContext::default(),
            )
            .await;
        assert!(cascade.is_complete(), "control: {cascade:?}");
        assert!(!engine
            .subscriptions
            .read()
            .unwrap()
            .contains_key("sub-gone"));
        let markers = lost_markers(index.as_ref());
        assert_eq!(markers.len(), 1, "control: one marker, {markers:?}");
        assert!(
            markers[0].contains("/sub-gone/capability_denied/"),
            "{markers:?}"
        );
    }

    // ⛔ `the_awaited_load_refuses_over_an_unreadable_subscription` moved to
    // `reload_tests`: its control must be a record the load re-arms, which
    // takes a capability that verifies (A-67 §14.1).

    /// ⛔ **A deliver_token that is held and does not DECODE is the §4.7
    /// capability rejection, never a skipped check** (go `-20-c` §3 item 4).
    /// The expiry check sat under `if let Ok(cap)`, so an undecodable token
    /// was never judged and the notification went out under it. Control: a
    /// decodable, unexpired token is not rejected.
    #[tokio::test]
    async fn an_undecodable_deliver_token_is_rejected_not_skipped() {
        use entity_store::WritePipeline;
        for decodes in [true, false] {
            let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let (index, engine) = notifier_over(store.clone());
            let token = if decodes {
                CapabilityToken {
                    minted_under: None,
                    grants: vec![],
                    granter: entity_capability::Granter::Single(Hash::compute("t", b"g")),
                    grantee: Hash::compute("t", b"e"),
                    parent: None,
                    created_at: 0,
                    expires_at: None,
                    not_before: None,
                    delegation_caveats: None,
                    nonce: None,
                }
                .to_entity()
                .unwrap()
            } else {
                // A map with no `granter`: held, and not a token.
                Entity::new("system/capability/token", vec![0xa0]).unwrap()
            };
            let token_hash = store.put(token).unwrap();
            let mut sub = make_sub_data("sub-1", &format!("/{PEER}/app/*"));
            sub.deliver_token = token_hash;
            engine.register(sub);
            let cascade = index
                .set_async(
                    &format!("/{PEER}/app/data"),
                    Hash::compute("t", b"x"),
                    ExecutionContext::default(),
                )
                .await;
            assert!(cascade.binding_committed);
            let markers = lost_markers(index.as_ref());
            if decodes {
                assert!(markers.is_empty(), "control: {markers:?}");
            } else {
                assert_eq!(markers.len(), 1, "{markers:?}");
                assert!(
                    markers[0].contains("/sub-1/capability_denied/"),
                    "an undecodable token was skipped: {markers:?}"
                );
            }
        }
    }
}

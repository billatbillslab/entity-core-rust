//! system/subscription handler — subscribe + unsubscribe operations.
//!
//! The handler manages subscription lifecycle. The engine (engine.rs)
//! processes events and delivers notifications asynchronously.

pub(crate) mod chain_error;
pub mod engine;

use std::sync::Arc;

use async_trait::async_trait;
use entity_entity::Entity;
use entity_handler::{
    Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST, STATUS_FORBIDDEN,
    STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED, STATUS_OK, STATUS_REDIRECT,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, StoreError};

use crate::engine::{Engine, SubscriptionData, SubscriptionLimits};

/// The handler pattern `subscribe` is dispatched under — the frame the
/// dispatch gate checked `subscribe` in, which the load re-decision asks again.
pub(crate) const HANDLER_PATTERN: &str = "system/subscription";

/// This handler's declared `max_scope` (`EXTENSION-SUBSCRIPTION` §996): tree
/// `get`, the serve bound for `include_payload`'s read. One value for the
/// handler's declaration and for the load re-decision, which has no dispatch to
/// hand it a `ctx.serve_bound`.
pub(crate) fn subscription_max_scope() -> Vec<entity_capability::GrantEntry> {
    entity_capability::serve_bound_scope(&["system/tree"], &["get"])
}

/// The subscription handler: system/subscription with subscribe + unsubscribe.
pub struct SubscriptionHandler {
    engine: Arc<Engine>,
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn LocationIndex>,
    local_peer_id: String,
    qualified_pattern: String,
    /// Local L0 bootstrap identity entity's content hash — used by the
    /// GUIDE-CAPABILITIES §10 operator-class check (v1.2.1 Ruling 1) to
    /// gate subscriptions against sensitive prefix families
    /// (`system/capability/**`, `system/runtime/**`, `system/continuation/**`).
    identity_hash: Hash,
}

impl SubscriptionHandler {
    pub fn new(
        engine: Arc<Engine>,
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
        identity_hash: Hash,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/subscription", local_peer_id);
        Self {
            engine,
            content_store,
            location_index,
            local_peer_id,
            qualified_pattern,
            identity_hash,
        }
    }
}

/// The sensitive prefix families GUIDE-CAPABILITIES §10 / GUIDE-INSPECTABILITY
/// §3.4.1 v1.2.1 gate behind operator-class authority, as patterns over ANY
/// peer: each family's node and its subtree.
const SENSITIVE_FAMILIES: [&str; 6] = [
    "/*/system/capability",
    "/*/system/capability/*",
    "/*/system/runtime",
    "/*/system/runtime/*",
    "/*/system/continuation",
    "/*/system/continuation/*",
];

/// Whether a subscription on `pattern` could be delivered a path in one of the
/// sensitive families — **the overlap question, never segment equality**.
///
/// ⛔ **A pattern that COVERS a family is as sensitive as one under it.** The
/// copy this replaced compared segments, so it flagged `system/capability/x`
/// and passed `/{P}/*`, `/*/*`, `/*` and bare `*` — every one of which matches
/// `system/capability/grants/…` (core §5.4) and so delivered signature
/// material to a wide `subscribe` bearer, the very harvest §10 names
/// (`docs/agents/memory/PATHS-AND-VALIDATION.md`, -M). The pattern is
/// canonicalized against this peer (bare `*` is `/{P}/*`, core §5.4) and asked
/// [`entity_capability::patterns_overlap`] — core §5.2's function, whose wrong
/// answers fall on the `true` side (-M M2): a refusal, never a leak.
fn pattern_is_sensitive(pattern: &str, local_peer_id: &str) -> bool {
    let canonical = entity_capability::canonicalize(pattern, local_peer_id);
    SENSITIVE_FAMILIES
        .iter()
        .any(|family| entity_capability::patterns_overlap(&canonical, family))
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for SubscriptionHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "subscribe" => self.handle_subscribe(ctx).await,
            "unsubscribe" => self.handle_unsubscribe(ctx).await,
            _ => Ok(error_result(
                STATUS_NOT_SUPPORTED,
                "unsupported_operation",
                &format!("unknown: {}", ctx.operation),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "subscriptions"
    }

    fn operations(&self) -> &[&str] {
        &["subscribe", "unsubscribe"]
    }

    /// ⛔ **`receive` on any handler — DELIVERY, and this is go's third reader
    /// class** (`-10-12-a` §2.3: *"`system/subscription` | `receive` on any
    /// handler | **delivery presented the *inbox's* grant as its caller
    /// capability. That only worked because the inbox held the default. It now
    /// presents its own.**"*).
    ///
    /// ⚠ **That class is the one a unit suite cannot see, and it is worth
    /// stating in full.** The three readers of the deleted default were (a) the
    /// authority for a sub-dispatch, (b) the serve bound of a handler with no
    /// `max_scope`, and (c) **a handler presenting ANOTHER handler's grant as a
    /// caller capability**. (c) is invisible to every test of either handler
    /// alone: the delivering handler worked, the receiving handler worked, and
    /// what was crossing between them was a grant nobody declared. It only
    /// shows up when the borrowed grant stops being omnipotent.
    ///
    /// Delivery dispatches a `receive` at whichever handler the subscriber
    /// named, so `handlers` is `*` and the operation is the one thing it does.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::all(),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec![
                    "receive".into(),
                    "advance".into(),
                ]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ])
    }

    /// ⛔ **The serve bound for `subscribe`'s caller-named pattern** — frame
    /// `system/tree`, operation `get`, as `check_caller_path` is called with.
    ///
    /// Revision 14's S-15: this was the default self-grant.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(subscription_max_scope())
    }
}

// ---------------------------------------------------------------------------
// Subscribe
// ---------------------------------------------------------------------------

impl SubscriptionHandler {
    async fn handle_subscribe(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        tracing::debug!(request_id = %ctx.request_id, "subscription: subscribe");
        let sub_req = decode_subscribe_request(&ctx.params.data)?;

        // Validate deliver_token is present
        if sub_req.deliver_token == Hash::zero() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "missing_deliver_token",
                "deliver_token is required",
            ));
        }

        // Look up deliver_token in included entities
        let token_entity = match ctx.included.get(&sub_req.deliver_token) {
            Some(e) => e.clone(),
            None => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "missing_deliver_token",
                    "deliver_token entity not in included",
                ));
            }
        };

        // Default deliver_operation to "receive" per spec §3.1
        let deliver_op = if sub_req.deliver_operation.is_empty() {
            "receive"
        } else {
            &sub_req.deliver_operation
        };

        // Validate the token grants access to the delivery URI
        match entity_capability::CapabilityToken::from_entity(&token_entity) {
            Ok(cap) => {
                if !validate_delivery_token_scope(
                    &cap,
                    &sub_req.deliver_uri,
                    deliver_op,
                    &self.local_peer_id,
                ) {
                    return Ok(error_result(
                        STATUS_FORBIDDEN,
                        "deliver_token_insufficient",
                        "delivery token does not grant access to delivery URI",
                    ));
                }
            }
            Err(e) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_deliver_token",
                    &format!("could not decode delivery token: {}", e),
                ));
            }
        }

        // SB1 (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY): R1 chain-root check
        // via the unified primitive (V7 §5.5 check_creator_authority,
        // PROPOSAL-UNIFIED-CHAIN-WALK-PRIMITIVE).
        //
        // The deliver_token's authority chain must terminate at (or include) the
        // EXECUTE author's identity. Without this, a subscriber could reference
        // any deliver_token reachable in the content store and force deliveries
        // to that token's grantee — the "Finding 4" spam exploit.
        //
        // GR1 framing (EXTENSION-SUBSCRIPTION §3.1 GR1): this check is the
        // generalized rule for any handler that *stores or forwards* an accepted
        // deliver_token for later async delivery. Subscription is the canonical
        // store-then-deliver-later case. Future store-and-forward handlers must
        // run the same check at their input boundary.
        //
        // The chain returned by check_creator_authority is persisted below
        // alongside ctx.included entities (coherent-cap §2 chain-entity
        // persistence), so the subscription engine can resolve the deliver_token
        // chain when notification dispatch fires.
        let mut auth_chain: Vec<Entity> = Vec::new();
        // Production: `Some(...)` on both wire dispatch (verified envelope) and
        // local dispatch (peer identity, kernel passes shared.identity_hash).
        // `None` is reserved for direct-context tests / bootstrap fixtures that
        // bypass dispatch — those code paths are out of SB1's scope.
        if let Some(author) = ctx.author {
            // ⛔ A link this peer could not READ is `500`/`507`, never
            // `chain_unreachable` or *not in the chain* (`404`/`403`).
            let walked = entity_store::load_for_sync_walk(
                self.content_store.as_ref(),
                &ctx.included,
                |resolve| {
                    entity_protocol::check_creator_authority(
                        &sub_req.deliver_token,
                        &author,
                        &ctx.included,
                        |h: &Hash| resolve(h),
                    )
                },
            )
            .await;
            let walked = match walked {
                Ok(w) => w,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "subscription:subscribe: the deliver_token's chain",
                    ))
                }
            };
            let auth_result = match walked {
                Ok(r) => r,
                Err(_) => {
                    return Ok(error_result(
                        STATUS_NOT_FOUND,
                        "chain_unreachable",
                        "deliver_token authority chain has unreachable links",
                    ));
                }
            };
            if !auth_result.found {
                return Ok(error_result(
                    STATUS_FORBIDDEN,
                    "embedded_cap_unauthorized",
                    "subscriber identity not in deliver_token authority chain",
                ));
            }
            auth_chain = auth_result.chain;
        }

        // Default events if empty
        let events = if sub_req.events.is_empty() {
            vec!["created".into(), "updated".into(), "deleted".into()]
        } else {
            sub_req.events.clone()
        };

        // Extract pattern from resource target
        // §5.2's subject rule (0.8.2.20) — the effective set, not
        // `targets.first()`. Deliberately `single_effective_target` and NOT
        // `require_single_resource_path`: a subscription's subject IS a
        // pattern by design (§3 pattern subscriptions), so §3.3's
        // `malformed_resource` arm — "a resource-REQUIRING operation takes a
        // concrete path" — does not bind here. The arity arms do.
        // §3.3's two empties (0.8.2.24) do NOT split here, and the reason is the
        // rule's own scope: it separates them only for an operation that does
        // **not** require a resource. `subscribe` requires one — the pattern IS
        // the subject — so §3.3's untouched *"an empty effective list IS the
        // absent case"* sentence still governs and both empties answer
        // `path_required`. Written as two arms rather than a `_` so that the
        // next reader can see the distinction was considered and declined.
        let pattern = match entity_handler::single_effective_target(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/subscription:subscribe (the subscription pattern)",
        ) {
            Ok(entity_handler::ResourceSubject::One(p)) => p,
            Ok(entity_handler::ResourceSubject::SelfExcluded) => {
                return Ok(entity_handler::self_excluded_refusal(
                    "system/subscription:subscribe",
                ))
            }
            Ok(entity_handler::ResourceSubject::Absent) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "path_required",
                    "system/subscription:subscribe requires a resource target (the subscription pattern)",
                ));
            }
            Err(e) => return Ok(e),
        };

        // GUIDE-CAPABILITIES §10 (v1.2.1 Ruling 1) — operator-class gate for
        // sensitive prefix families. system/capability/**, system/runtime/**,
        // and system/continuation/** subscriptions require the caller's
        // capability chain to (a) root at the local peer's L0 bootstrap
        // identity AND (b) every link to explicitly enumerate the target
        // pattern (no wildcards). Defense-in-depth: the subscription engine
        // would otherwise let a wide cap-bearer (`*` scope) harvest signature
        // material, identity tokens, or chain-error markers from these
        // path families — the L3-app-attack named in
        // reviews/SECURITY-AUDIT-INSPECTABILITY-BASELINE §5.1.
        if pattern_is_sensitive(&pattern, &self.local_peer_id) {
            let cap_hash = match ctx.capability_hash {
                Some(h) => h,
                None => {
                    return Ok(error_result(
                        STATUS_FORBIDDEN,
                        "sensitive_path",
                        "subscriptions to system/capability/, system/runtime/, \
                         or system/continuation/ require operator-class authority",
                    ));
                }
            };
            // ⛔ A link this peer could not READ is `500`/`507`, never
            // `403 sensitive_path`.
            let carried_none = std::collections::HashMap::new();
            let operator_class = match entity_store::load_for_sync_walk(
                self.content_store.as_ref(),
                &carried_none,
                |resolve| {
                    entity_protocol::is_operator_class_for(
                        &cap_hash,
                        &pattern,
                        &self.identity_hash,
                        |h: &Hash| resolve(h),
                    )
                },
            )
            .await
            {
                Ok(o) => o,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "subscription:subscribe: the capability's chain",
                    ))
                }
            };
            if !operator_class {
                tracing::warn!(
                    request_id = %ctx.request_id,
                    pattern = %pattern,
                    "subscription refused — sensitive prefix requires operator-class authority"
                );
                return Ok(error_result(
                    STATUS_FORBIDDEN,
                    "sensitive_path",
                    "subscriptions to system/capability/, system/runtime/, \
                     or system/continuation/ require operator-class authority",
                ));
            }
        }

        // EXTENSION-SUBSCRIPTION §2.3 v3.13: include_payload read authorization.
        // Subscribing is a distinct capability from reading. If the caller asks
        // the server to bundle entity content into deliveries, the server MUST
        // verify the caller's cap covers tree:get on the resource — same authz
        // surface as a direct tree:get, just enforced server-side before push.
        // 403 payload_unauthorized when missing. Caller with subscribe-but-not-
        // get still receives lean hashes-only deliveries by omitting the flag.
        //
        // ⛔ **§6.3 names this check as a worked example of ROW 1, and says in
        // as many words that the caller's capability alone is half of it**
        // (`0.8.3.1`): *"`EXTENSION-SUBSCRIPTION` §2.3 already states this rule
        // in the imperative … It is quoted here for its FRAME, which is
        // correct. That read serves the caller's request, so its AUTHORITY is
        // §6.8 row 1 and its check is `check_caller_path` — the caller's
        // capability alone is half of it."* So the ceiling joins the principal
        // here, and the frame stays the literal `system/tree`.
        //
        // ⚠ **No row-2 fallback at this site, deliberately, and it is the one
        // place in this unit where that is the right answer.** Everywhere else
        // an absent principal means *the access serves nobody* and falls to the
        // handler's own grant. Here the thing being authorized is not a path
        // the handler decided to touch — it is a **request field the caller
        // set**, asking the server to bundle content it will push later. An
        // access with no principal cannot satisfy a precondition stated about
        // a principal, so it refuses, which is also exactly what the
        // `None => false` arm below did before the ceiling existed. Widening
        // it to row 2 would hand a deputy payload delivery its own grant never
        // authorized anyone to receive.
        //
        // The subject is a PATTERN, and §6.3's pattern-subject rule applies:
        // `grants_admit_path` routes a pattern through
        // `pattern_subject_survives_grant_excludes` with an empty caller
        // exclude, so a pattern cannot re-spell past a concrete grant exclude
        // it spans (0.8.2.22 — J3). That held under `check_permission` too;
        // what changes is the ceiling and the dropped `peers` dimension, which
        // §6.3 assigns to the dispatch boundary rather than to this check.
        //
        // ⛔ **And the same read is the disclosure verdict** (A-67 DRAFT 3
        // Amendment 2 §14.1, G-20d-3): a notification names a hash (and the
        // path) only to a subscriber whose capability covers tree `get` over
        // the pattern, *"checked at subscribe time as `include_payload`'s read
        // is"* — so it is asked ONCE, here, and both consumers read the one
        // answer. Without `get` the subscription is accepted at `event`:
        // `subscription_id` and `event`, nothing else.
        let may_get = ctx
            .check_caller_path("get", &pattern, "system/tree", &self.local_peer_id)
            .is_ok();
        let disclosure = engine::Disclosure::decide(may_get);
        if sub_req.include_payload && !may_get {
            return Ok(error_result(
                STATUS_FORBIDDEN,
                "payload_unauthorized",
                "include_payload requires tree:get on the subscribed resource",
            ));
        }

        let author = ctx.author.unwrap_or(Hash::zero());

        // ⛔ A-67 §14.1: the capability the subscriber presented is stored with
        // the record (`subscriber_capability`) and kept with its chain, so a
        // restart re-decides the record from it — and arms nothing without it.
        let subscriber = match self.subscriber_capability(ctx).await {
            Ok(s) => s,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "subscription:subscribe: the subscriber's capability",
                ))
            }
        };

        // Check for renewal: engine match OR orphaned tree entity
        let existing_id = match self
            .engine
            .find_renewal(author, &pattern, &sub_req.deliver_uri)
        {
            Some(id) => Some(id),
            // Fallback: scan tree for orphaned subscription entities
            // (engine may have terminated the subscription during delivery).
            // ⛔ One that could not be READ is `500`, never *no duplicate*.
            None => match self
                .find_tree_duplicate(&pattern, &sub_req.deliver_uri)
                .await
            {
                Ok(found) => found,
                Err(e) => {
                    return Ok(entity_handler::store_refusal_result(
                        &e,
                        "subscription:subscribe: the stored subscriptions",
                    ))
                }
            },
        };

        // S1: Capacity check — only for new subscriptions (renewals don't increase count)
        if existing_id.is_none() {
            if let Some(answer) = self.check_capacity(&pattern).await? {
                return Ok(answer);
            }
        }

        if let Some(existing_id) = existing_id {
            return self
                .handle_renewal(
                    &existing_id,
                    &pattern,
                    author,
                    &sub_req,
                    &events,
                    &token_entity,
                    &ctx.included,
                    subscriber,
                    disclosure,
                )
                .await;
        }

        // Generate subscription ID
        let now_ms = web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let subscription_id = format!("sub-{}", now_ms);

        // Build subscription data
        let sub_data = SubscriptionData {
            subscription_id: subscription_id.clone(),
            pattern: pattern.clone(),
            events: events.clone(),
            deliver_uri: sub_req.deliver_uri.clone(),
            deliver_operation: sub_req.deliver_operation.clone(),
            subscriber_identity: author,
            deliver_token: token_entity.content_hash,
            created_at: now_ms / 1_000_000, // convert to millis
            limits: sub_req.limits.clone(),
            include_payload: sub_req.include_payload,
            subscriber_capability: subscriber.as_ref().map(|(h, _)| *h),
            disclosure: Some(disclosure),
        };

        let sub_entity = encode_subscription_entity(&sub_data)?;
        let sub_path = format!(
            "/{}/system/subscription/{}",
            self.local_peer_id, subscription_id
        );

        // Store delivery token entity
        self.content_store
            .put(token_entity.clone())
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // ⛔ **Stored authority keeps its chain, through `keep`** (companion
        // DRAFT 8 item 20: *"SUBSCRIPTION §3.1 step 2b ('Persist deliver_token
        // + chain') stores the chain's signatures as well … The authority ends
        // when the subscription does"*). This put the chain AND every entity
        // `included` carried into the content store — not *held* (C item 3c),
        // reaching no pointer, and persisting whatever the caller chose to
        // carry. Now the token and its chain are retained under this
        // subscription's effect and each link's granter signature is kept,
        // with its identity, through `keep`; `unsubscribe` and
        // `terminate_subscription` release it.
        //
        // ⛔ **Retain, keep, bind, release** (companion DRAFT 9 item 6): the
        // chain is kept under this subscription's generation BEFORE the
        // subscription binds, so the first delivery the binding makes
        // possible finds it kept.
        let retentions = self.engine.retentions().clone();
        let generation = retentions.begin_bound(
            &sub_path,
            &engine::delivery_authority(&sub_entity).ok_or_else(|| {
                HandlerError::Internal("subscribe: the subscription names no authority".into())
            })?,
        );
        let mut chain = vec![token_entity.clone()];
        chain.extend(auth_chain);
        chain.extend(subscriber.into_iter().flat_map(|(_, kept)| kept));
        if let Some(refused) = self
            .bind_subscription(
                &chain,
                &ctx.included,
                generation,
                &sub_path,
                sub_entity,
                sub_data,
                "subscribe",
            )
            .await?
        {
            return Ok(refused);
        }

        tracing::debug!(
            subscription_id = %subscription_id,
            pattern = %pattern,
            deliver_uri = %sub_req.deliver_uri,
            events = ?events,
            "subscription: created"
        );

        // Build response
        let mut result_fields = vec![
            (
                entity_ecf::text("events"),
                entity_ecf::Value::Array(events.iter().map(entity_ecf::text).collect()),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text(&pattern)),
            (
                entity_ecf::text("subscription_id"),
                entity_ecf::text(&subscription_id),
            ),
        ];
        if let Some(ref limits) = sub_req.limits {
            let mut limit_fields = Vec::new();
            if let Some(max) = limits.max_events {
                limit_fields.push((
                    entity_ecf::text("max_events"),
                    entity_ecf::integer(max as i64),
                ));
            }
            if let Some(max) = limits.max_duration_ms {
                limit_fields.push((
                    entity_ecf::text("max_duration_ms"),
                    entity_ecf::integer(max as i64),
                ));
            }
            if let Some(rate) = limits.rate_limit {
                limit_fields.push((
                    entity_ecf::text("rate_limit"),
                    entity_ecf::integer(rate as i64),
                ));
            }
            result_fields.push((
                entity_ecf::text("limits"),
                entity_ecf::Value::Map(limit_fields),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(result_fields));
        let result = Entity::new("system/subscription/result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }

    /// ⛔ **The capability the subscriber presented, and what keeping it
    /// takes** (A-67 DRAFT 3 Amendment 2 §14.1: *"The stored member is named
    /// `subscriber_capability`"*): its content hash, and the entities a load
    /// re-decision needs held — the capability, its chain, and its leaf
    /// grantee's identity (§5.5 resolves every link's grantee; the other
    /// links' grantees are their children's granters, which `keep` stores).
    ///
    /// §6.8 row 1's principal, never the attribution field: on the inbound
    /// wire dispatch it is `ctx.capability_hash`, carried in `included`; on a
    /// local dispatch armed with a standing capability it is
    /// `ctx.principal_capability`, already verified by the dispatcher.
    ///
    /// `Ok(None)` when this `subscribe` serves no principal (a peer-root or
    /// own-behalf dispatch): the subscription is live, and is not re-armed
    /// after a restart — there is nothing to re-decide it from. `Err` when a
    /// link could not be READ.
    async fn subscriber_capability(
        &self,
        ctx: &HandlerContext,
    ) -> Result<Option<(Hash, Vec<Entity>)>, StoreError> {
        let cap_entity = match (ctx.capability_hash, ctx.principal_capability.as_ref()) {
            (Some(h), _) => match ctx.included.get(&h) {
                Some(e) => Some(e.clone()),
                None => self.content_store.load(&h).await?,
            },
            (None, Some(principal)) => principal.to_entity().ok(),
            (None, None) => None,
        };
        let Some(cap_entity) = cap_entity else {
            tracing::debug!(
                request_id = %ctx.request_id,
                "subscription: subscribe served no principal — the record names no \
                 subscriber_capability and is not re-armed after a restart (A-67 §14.1)"
            );
            return Ok(None);
        };
        let leaf = cap_entity.content_hash;
        let walked = entity_store::load_for_sync_walk(
            self.content_store.as_ref(),
            &ctx.included,
            |resolve| {
                entity_protocol::collect_authority_chain(&leaf, |h: &Hash| {
                    if *h == leaf {
                        Some(cap_entity.clone())
                    } else {
                        resolve(h)
                    }
                })
            },
        )
        .await?;
        let mut kept: Vec<Entity> = walked
            .map(|c| c.into_iter().map(|(e, _)| e).collect())
            .unwrap_or_else(|_| vec![cap_entity.clone()]);
        if let Ok(token) = entity_capability::CapabilityToken::from_entity(&cap_entity) {
            let grantee = match ctx.included.get(&token.grantee) {
                Some(e) => Some(e.clone()),
                None => self.content_store.load(&token.grantee).await?,
            };
            kept.extend(grantee);
        }
        Ok(Some((leaf, kept)))
    }

    /// Check subscriber capacity for the given prefix pattern.
    ///
    /// Reads `max_subscribers_per_prefix` from `/{peer_id}/system/config/subscription`.
    /// If the limit is set and the current count of subscriptions for the prefix
    /// meets or exceeds it, returns a 303 redirect response.
    ///
    /// ⛔ **A config or a subscription this peer could not READ answers `500
    /// storage_error` / `507`** (`Some` of the refusal) — never *no limit*, and
    /// never a count that leaves it out: either admits past the operator's cap.
    async fn check_capacity(&self, pattern: &str) -> Result<Option<HandlerResult>, HandlerError> {
        let refused = |e: StoreError| {
            Ok(Some(entity_handler::store_refusal_result(
                &e,
                "subscription:subscribe: the subscriber capacity",
            )))
        };
        let config_path = format!("/{}/system/config/subscription", self.local_peer_id);
        let config = match self.location_index.lookup(&config_path).await {
            Ok(Some(hash)) => self.content_store.load(&hash).await,
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        let max_subscribers = match config {
            Ok(Some(entity)) => decode_max_subscribers_per_prefix(&entity.data),
            Ok(None) => None,
            Err(e) => return refused(e),
        };

        let max = match max_subscribers {
            Some(max) => max,
            None => return Ok(None), // No limit configured
        };

        // Count existing subscriptions matching this prefix
        let count = match self.count_subscriptions_for_prefix(pattern).await {
            Ok(c) => c,
            Err(e) => return refused(e),
        };

        if count >= max {
            tracing::debug!(
                pattern = %pattern,
                count = count,
                max = max,
                "subscription capacity reached, returning redirect"
            );
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("capacity"),
                    entity_ecf::integer(max as i64),
                ),
                (entity_ecf::text("prefix"), entity_ecf::text(pattern)),
                (
                    entity_ecf::text("reason"),
                    entity_ecf::text("max_subscribers_per_prefix reached"),
                ),
            ]));
            let result = Entity::new("system/subscription/redirect", data)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            return Ok(Some(HandlerResult {
                status: STATUS_REDIRECT,
                result,
                included: std::collections::HashMap::new(),
            }));
        }

        Ok(None)
    }

    /// Count the number of active subscriptions for a given prefix pattern.
    ///
    /// Iterates stored subscription entities under the subscription tree prefix
    /// and counts those whose pattern matches the requested prefix.
    /// `Err` when a subscription could not be read.
    async fn count_subscriptions_for_prefix(&self, pattern: &str) -> Result<u64, StoreError> {
        let prefix = format!("/{}/system/subscription/", self.local_peer_id);
        let entries = entity_store::scan_all(self.location_index.as_ref(), &prefix).await?;
        let mut count = 0u64;
        for entry in &entries {
            if let Some(entity) = self.content_store.load(&entry.hash).await? {
                if entity.entity_type == "system/subscription" {
                    if let Some(sub_pattern) = extract_pattern_from_sub_entity(&entity) {
                        if sub_pattern == pattern {
                            count += 1;
                        }
                    }
                }
            }
        }
        Ok(count)
    }

    /// Scan tree for an orphaned subscription entity matching (pattern, deliver_uri).
    /// This catches cases where the engine terminated a subscription (e.g., during
    /// delivery) but the tree entity was not cleaned up.
    /// `Err` when a subscription could not be read.
    async fn find_tree_duplicate(
        &self,
        pattern: &str,
        deliver_uri: &str,
    ) -> Result<Option<String>, StoreError> {
        let prefix = format!("/{}/system/subscription/", self.local_peer_id);
        let entries = entity_store::scan_all(self.location_index.as_ref(), &prefix).await?;
        for entry in &entries {
            if let Some(entity) = self.content_store.load(&entry.hash).await? {
                if entity.entity_type == "system/subscription" {
                    let ep = extract_pattern_from_sub_entity(&entity);
                    let edu = extract_deliver_uri_from_entity(&entity);
                    if ep.as_deref() == Some(pattern) && edu.as_deref() == Some(deliver_uri) {
                        // Extract subscription ID from path
                        let Some(id) = entry.path.strip_prefix(&prefix) else {
                            return Ok(None);
                        };
                        return Ok(Some(id.to_string()));
                    }
                }
            }
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)] // renewal carries the full §4.2 subscription tuple
    async fn handle_renewal(
        &self,
        existing_id: &str,
        pattern: &str,
        author: Hash,
        sub_req: &SubscribeRequest,
        events: &[String],
        token_entity: &Entity,
        included: &std::collections::HashMap<Hash, Entity>,
        subscriber: Option<(Hash, Vec<Entity>)>,
        disclosure: engine::Disclosure,
    ) -> Result<HandlerResult, HandlerError> {
        // Remove from engine (may already be absent if terminated)
        self.engine.remove(existing_id);

        // ⛔ The old binding is REPLACED below, not removed first: a removal
        // ends the subscription's authority, and with it the retention of the
        // chain the renewal may still rely on (companion DRAFT 9 item 6 — the
        // release follows the replacing write, per target).
        let sub_path = format!(
            "/{}/system/subscription/{}",
            self.local_peer_id, existing_id
        );

        // Build updated subscription data (use caller's pattern/author directly)
        let sub_data = SubscriptionData {
            subscription_id: existing_id.to_string(),
            pattern: pattern.to_string(),
            events: events.to_vec(),
            deliver_uri: sub_req.deliver_uri.clone(),
            deliver_operation: sub_req.deliver_operation.clone(),
            subscriber_identity: author,
            deliver_token: token_entity.content_hash,
            created_at: web_time::SystemTime::now()
                .duration_since(web_time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            limits: sub_req.limits.clone(),
            include_payload: sub_req.include_payload,
            // The renewing request's capability: it may grant more or less than
            // the one the subscription was made under.
            subscriber_capability: subscriber.as_ref().map(|(h, _)| *h),
            // Decided afresh under the renewing capability, as the capability
            // itself is replaced — never carried over from the old record.
            disclosure: Some(disclosure),
        };

        let sub_entity = encode_subscription_entity(&sub_data)?;

        // The renewed token and its chain: retained under the renewal's
        // generation — the SAME one when the token is unchanged — with each
        // link's granter signature kept through `keep` (companion item 20),
        // BEFORE the renewed subscription binds (retain, keep, bind, release).
        // The binding's commit ends the replaced token's generation; a link
        // both chains hold stays held.
        let retentions = self.engine.retentions().clone();
        let generation = retentions.begin_bound(
            &sub_path,
            &engine::delivery_authority(&sub_entity).ok_or_else(|| {
                HandlerError::Internal("renew: the subscription names no authority".into())
            })?,
        );
        self.content_store
            .put(token_entity.clone())
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        // ⛔ A link this peer could not READ is `500`/`507`, never a chain cut
        // short at it (kept short, the renewed subscription's deliveries fail).
        let walked =
            entity_store::load_for_sync_walk(self.content_store.as_ref(), included, |resolve| {
                entity_protocol::collect_authority_chain(&token_entity.content_hash, |h: &Hash| {
                    resolve(h)
                })
            })
            .await;
        let walked = match walked {
            Ok(w) => w,
            Err(e) => {
                self.abandon(generation).await;
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "subscription:subscribe: the renewed deliver_token's chain",
                ));
            }
        };
        let mut renewed_chain: Vec<Entity> = walked
            .map(|c| c.into_iter().map(|(e, _)| e).collect())
            .unwrap_or_else(|_| vec![token_entity.clone()]);
        renewed_chain.extend(subscriber.into_iter().flat_map(|(_, kept)| kept));
        if let Some(refused) = self
            .bind_subscription(
                &renewed_chain,
                included,
                generation,
                &sub_path,
                sub_entity,
                sub_data,
                "renew",
            )
            .await?
        {
            return Ok(refused);
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("events"),
                entity_ecf::Value::Array(events.iter().map(entity_ecf::text).collect()),
            ),
            (entity_ecf::text("pattern"), entity_ecf::text(pattern)),
            (entity_ecf::text("renewed"), entity_ecf::bool_val(true)),
            (
                entity_ecf::text("subscription_id"),
                entity_ecf::text(existing_id),
            ),
        ]));
        let result = Entity::new("system/subscription/result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Binding a subscription: retain, keep, bind, release
// ---------------------------------------------------------------------------

impl SubscriptionHandler {
    /// ⛔ **Retain, keep, bind, release — through the awaited writes**, for
    /// `subscribe` and its renewal alike (companion DRAFT 9 item 6): keep the
    /// deliver_token's chain under `generation`, bind the subscription, settle
    /// the generation, register it in the engine.
    ///
    /// `Ok(Some(answer))` is a refusal to answer with: a keep the store could
    /// not do (`500`/`507`), a bind the pipeline refused before it bound (that
    /// refusal's own pair — never `200` for a subscription that is not
    /// there), or a settle whose read failed (`500`: the subscription IS
    /// bound and registered, and its retention stays held, the safe side of
    /// `settle_loaded`). A keep refusal of the caller's material (an
    /// unverifiable carried signature) leaves that link unkept, as before.
    #[allow(clippy::too_many_arguments)]
    async fn bind_subscription(
        &self,
        chain: &[Entity],
        included: &std::collections::HashMap<Hash, Entity>,
        generation: entity_store::BoundRetention<'_>,
        sub_path: &str,
        sub_entity: Entity,
        sub_data: SubscriptionData,
        op: &str,
    ) -> Result<Option<HandlerResult>, HandlerError> {
        let pipeline = self.engine.pipeline();
        let retentions = self.engine.retentions();
        match entity_handler::keep_chain_async(
            chain,
            included,
            generation.effect(),
            self.content_store.as_ref(),
            pipeline.as_ref(),
            retentions,
        )
        .await
        {
            Ok(()) => {}
            Err(entity_handler::KeepRefusal::Internal(e)) => {
                self.abandon(generation).await;
                return Err(HandlerError::Internal(format!(
                    "{op}: keep the deliver_token's chain: {e}"
                )));
            }
            Err(refusal @ entity_handler::KeepRefusal::Storage { .. }) => {
                self.abandon(generation).await;
                let (status, code) = refusal.status_code();
                return Ok(Some(HandlerResult::error(
                    status,
                    entity_handler::error_entity(
                        code,
                        &format!("subscription:{op}: keep the deliver_token's chain: {refusal:?}"),
                    ),
                )));
            }
            Err(_) => {}
        }
        let hash = match self.content_store.put(sub_entity) {
            Ok(h) => h,
            Err(e) => {
                self.abandon(generation).await;
                return Err(HandlerError::Internal(e.to_string()));
            }
        };
        let cascade = pipeline
            .set_async(sub_path, hash, entity_store::ExecutionContext::default())
            .await;
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, &format!("subscription:{op}"))
        {
            self.abandon(generation).await;
            return Ok(Some(refused));
        }
        let settled = generation
            .settle_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await;
        // The binding committed: the engine's routing index follows the tree.
        self.engine.register(sub_data);
        if let Err(e) = settled {
            return Ok(Some(entity_handler::store_refusal_result(
                &e,
                &format!("subscription:{op}: the bound subscription"),
            )));
        }
        Ok(None)
    }

    /// End `generation` without its binding. A read that fails leaves it held
    /// (`abandon_loaded`), logged: the caller is already refusing.
    async fn abandon(&self, generation: entity_store::BoundRetention<'_>) {
        if let Err(e) = generation
            .abandon_loaded(self.location_index.as_ref(), self.content_store.as_ref())
            .await
        {
            tracing::error!(error = %e, "subscription: an abandoned generation stays held");
        }
    }
}

// ---------------------------------------------------------------------------
// Unsubscribe
// ---------------------------------------------------------------------------

impl SubscriptionHandler {
    async fn handle_unsubscribe(
        &self,
        ctx: &HandlerContext,
    ) -> Result<HandlerResult, HandlerError> {
        let subscription_id = decode_unsubscribe_request(&ctx.params.data)?;
        tracing::debug!(
            request_id = %ctx.request_id,
            subscription_id = %subscription_id,
            "subscription: unsubscribe"
        );

        // Look up subscription
        let sub_path = format!(
            "/{}/system/subscription/{}",
            self.local_peer_id, subscription_id
        );
        let hash = match self.location_index.lookup(&sub_path).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "subscription_not_found",
                    &format!("subscription {} not found", subscription_id),
                ));
            }
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "subscription:unsubscribe: the subscription",
                ))
            }
        };

        // Verify ownership. ⛔ A subscription this peer could not READ is
        // `500`: skipping the check let ANY caller unsubscribe it.
        let stored = match self.content_store.load(&hash).await {
            Ok(stored) => stored,
            Err(e) => {
                return Ok(entity_handler::store_refusal_result(
                    &e,
                    "subscription:unsubscribe: the subscription",
                ))
            }
        };
        if let Some(entity) = stored {
            if let Some(owner) = extract_subscriber_from_entity(&entity) {
                if let Some(author) = ctx.author {
                    if owner != author {
                        return Ok(error_result(
                            STATUS_FORBIDDEN,
                            "not_subscription_owner",
                            "only the subscription owner can unsubscribe",
                        ));
                    }
                }
            }
        }

        // Remove from location index and engine. ⛔ An unbind the pipeline
        // refused before it unbound is that refusal's answer, never `removed:
        // true`: the subscription is still bound, so it stays registered and
        // its chain stays retained.
        let (_, cascade) = self
            .engine
            .pipeline()
            .remove_async(&sub_path, entity_store::ExecutionContext::default())
            .await;
        if let Some(refused) =
            entity_handler::write_refusal_result(&cascade, "subscription:unsubscribe")
        {
            return Ok(refused);
        }
        self.engine.remove(&subscription_id);
        // `unsubscribe` ends the subscription's authority: release its chain's
        // retention (companion item 20), after the unbinding. A link another
        // effect retains stays.
        self.engine.retentions().release_bound_at(&sub_path);

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("removed"),
            entity_ecf::bool_val(true),
        )]));
        let result = Entity::new("system/subscription/cancel-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

struct SubscribeRequest {
    events: Vec<String>,
    deliver_uri: String,
    deliver_operation: String,
    deliver_token: Hash,
    limits: Option<SubscriptionLimits>,
    /// PROPOSAL-CONVERGENT-MIRRORING §2: opt-in subscriber flag asking the
    /// server to bundle the changed entity into the delivery envelope's
    /// `included` map. Default false.
    include_payload: bool,
}

// ---------------------------------------------------------------------------
// Decode helpers
// ---------------------------------------------------------------------------

fn decode_subscribe_request(params_data: &[u8]) -> Result<SubscribeRequest, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(params_data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode params: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut events = Vec::new();
    let mut deliver_uri = String::new();
    let mut deliver_operation = String::new();
    let mut deliver_token = Hash::zero();
    let mut limits = None;
    let mut include_payload = false;

    for (pk, pv) in map {
        match pk.as_text() {
            Some("include_payload") => {
                if let ciborium::Value::Bool(b) = pv {
                    include_payload = *b;
                }
            }
            Some("events") => {
                if let Some(arr) = pv.as_array() {
                    events = arr
                        .iter()
                        .filter_map(|e| e.as_text().map(|s| s.to_string()))
                        .collect();
                }
            }
            Some("deliver_to") => {
                if let Some(dt_map) = pv.as_map() {
                    for (dk, dv) in dt_map {
                        match dk.as_text() {
                            Some("uri") => {
                                deliver_uri = dv.as_text().unwrap_or("").to_string();
                            }
                            Some("operation") => {
                                deliver_operation = dv.as_text().unwrap_or("").to_string();
                            }
                            _ => {}
                        }
                    }
                }
            }
            Some("deliver_token") => {
                if let ciborium::Value::Bytes(b) = pv {
                    deliver_token = Hash::from_bytes(b).unwrap_or(Hash::zero());
                }
            }
            Some("limits") => {
                limits = decode_limits(pv);
            }
            _ => {}
        }
    }

    Ok(SubscribeRequest {
        events,
        deliver_uri,
        deliver_operation,
        deliver_token,
        limits,
        include_payload,
    })
}

fn decode_unsubscribe_request(params_data: &[u8]) -> Result<String, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(params_data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode params: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    for (pk, pv) in map {
        if pk.as_text() == Some("subscription_id") {
            return pv
                .as_text()
                .map(|s| s.to_string())
                .ok_or_else(|| HandlerError::InvalidParams("subscription_id not a string".into()));
        }
    }
    Err(HandlerError::InvalidParams(
        "missing subscription_id".into(),
    ))
}

/// Decode `max_subscribers_per_prefix` from a `system/config/subscription` entity's data.
fn decode_max_subscribers_per_prefix(data: &[u8]) -> Option<u64> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("max_subscribers_per_prefix") {
            return v.as_integer().map(|i| i128::from(i) as u64);
        }
    }
    None
}

fn decode_limits(v: &ciborium::Value) -> Option<SubscriptionLimits> {
    let map = v.as_map()?;
    let mut max_events = None;
    let mut max_duration_ms = None;
    let mut rate_limit = None;

    for (k, v) in map {
        match k.as_text() {
            Some("max_events") => max_events = v.as_integer().map(|i| i128::from(i) as u64),
            Some("max_duration_ms") => {
                max_duration_ms = v.as_integer().map(|i| i128::from(i) as u64)
            }
            Some("rate_limit") => rate_limit = v.as_integer().map(|i| i128::from(i) as u64),
            _ => {}
        }
    }
    Some(SubscriptionLimits {
        max_events,
        max_duration_ms,
        rate_limit,
    })
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Check if any include pattern covers the value.
/// Matches Go's scopeIncludes: wildcard, exact, and subtree (base + children).
fn scope_includes(include: &[String], value: &str) -> bool {
    for pattern in include {
        if pattern == "*" || pattern == value {
            return true;
        }
        // Subtree: "system/inbox/*" matches "system/inbox" and "system/inbox/anything"
        if pattern.ends_with('*') && pattern.len() > 1 {
            let prefix = &pattern[..pattern.len() - 1]; // e.g. "system/inbox/"
            let base = prefix.strip_suffix('/').unwrap_or(prefix);
            if value == base || value.starts_with(prefix) {
                return true;
            }
        }
    }
    false
}

/// The subscribe-time PRE-check that a deliver token can reach the delivery
/// URI. Not the authorization: the delivering engine's own dispatch checks the
/// token again at each delivery.
///
/// ⚠ **A `/*/`-leading `resources` include is read as §5.4's peer wildcard**
/// (-M sweep, go `-20-c` §3 item 3, G-20c-4). [`scope_includes`] compares it
/// as characters, so a token over `/*/system/inbox/*` covered no inbox and a
/// legitimate subscription was refused `403 deliver_token_insufficient` — the
/// fail-closed side of the same missing arm. The URI is canonicalized in THIS
/// peer's frame (a bare `deliver_to.uri` names a local inbox); the pattern's
/// peer segment is `*`, so the token's granter frame cannot change the answer.
/// `handlers` and `operations` keep [`scope_includes`]: `operations` is an
/// id-scope with no `/*/` reading (§5.2).
fn validate_delivery_token_scope(
    cap: &entity_capability::CapabilityToken,
    deliver_uri: &str,
    deliver_operation: &str,
    local_peer_id: &str,
) -> bool {
    let canonical_uri = entity_capability::canonicalize(deliver_uri, local_peer_id);
    let resource_covered = |include: &[String]| {
        scope_includes(include, deliver_uri)
            || include.iter().any(|inc| {
                inc.starts_with("/*/") && entity_capability::matches_pattern(&canonical_uri, inc)
            })
    };
    // Token must grant access to system/inbox handler + the delivery URI + the operation
    for grant in &cap.grants {
        if !scope_includes(&grant.handlers.include, "system/inbox") {
            continue;
        }
        if !resource_covered(&grant.resources.include) {
            continue;
        }
        if !scope_includes(&grant.operations.include, deliver_operation) {
            continue;
        }
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Encode helpers
// ---------------------------------------------------------------------------

/// Encode a `SubscriptionData` as a `system/subscription` entity.
/// Inverse of `decode_subscription_entity`. Exposed publicly so tests
/// and fixtures can plant subscription entities directly without going
/// through the full `subscribe` op ceremony.
pub fn encode_subscription_entity(sub: &SubscriptionData) -> Result<Entity, HandlerError> {
    let mut fields = vec![
        (
            entity_ecf::text("created_at"),
            entity_ecf::integer(sub.created_at as i64),
        ),
        (
            entity_ecf::text("deliver_operation"),
            entity_ecf::text(&sub.deliver_operation),
        ),
        (
            entity_ecf::text("deliver_token"),
            entity_ecf::Value::Bytes(sub.deliver_token.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("deliver_uri"),
            entity_ecf::text(&sub.deliver_uri),
        ),
        (
            entity_ecf::text("events"),
            entity_ecf::Value::Array(sub.events.iter().map(entity_ecf::text).collect()),
        ),
        (entity_ecf::text("pattern"), entity_ecf::text(&sub.pattern)),
        (
            entity_ecf::text("subscriber_identity"),
            entity_ecf::Value::Bytes(sub.subscriber_identity.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("subscription_id"),
            entity_ecf::text(&sub.subscription_id),
        ),
    ];

    if let Some(ref limits) = sub.limits {
        let mut limit_fields = Vec::new();
        if let Some(max) = limits.max_events {
            limit_fields.push((
                entity_ecf::text("max_events"),
                entity_ecf::integer(max as i64),
            ));
        }
        if let Some(max) = limits.max_duration_ms {
            limit_fields.push((
                entity_ecf::text("max_duration_ms"),
                entity_ecf::integer(max as i64),
            ));
        }
        if let Some(rate) = limits.rate_limit {
            limit_fields.push((
                entity_ecf::text("rate_limit"),
                entity_ecf::integer(rate as i64),
            ));
        }
        fields.push((
            entity_ecf::text("limits"),
            entity_ecf::Value::Map(limit_fields),
        ));
    }

    // include_payload: emit only when true (default false is absent — matches
    // the "optional field SHOULD be absent" convention from V7).
    if sub.include_payload {
        fields.push((
            entity_ecf::text("include_payload"),
            entity_ecf::bool_val(true),
        ));
    }
    // A-67 §14.1's `subscriber_capability`: absent when `None`, never a zero
    // hash (one value, one encoding).
    if let Some(cap) = sub.subscriber_capability {
        fields.push((
            entity_ecf::text("subscriber_capability"),
            entity_ecf::Value::Bytes(cap.to_bytes().to_vec()),
        ));
    }
    // A-67 §14.1's stored verdict `disclosure`: written whenever there is one
    // (every `subscribe` decides one), absent when `None` — never an empty
    // string.
    if let Some(d) = sub.disclosure {
        fields.push((entity_ecf::text("disclosure"), entity_ecf::text(d.as_str())));
    }

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/subscription", data).map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Decode a `system/subscription` entity back into `SubscriptionData`.
/// Inverse of `encode_subscription_entity`. Returns `None` if the entity
/// is not a `system/subscription` or any required field is missing.
///
/// Used by `Engine::load()` to rebuild the routing index from the tree
/// after restart.
pub(crate) fn decode_subscription_entity(entity: &Entity) -> Option<SubscriptionData> {
    if entity.entity_type != "system/subscription" {
        return None;
    }
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;

    let mut subscription_id: Option<String> = None;
    let mut pattern: Option<String> = None;
    let mut events: Vec<String> = Vec::new();
    let mut deliver_uri: Option<String> = None;
    let mut deliver_operation: Option<String> = None;
    let mut subscriber_identity: Option<Hash> = None;
    let mut deliver_token: Option<Hash> = None;
    let mut created_at: Option<u64> = None;
    let mut limits: Option<SubscriptionLimits> = None;
    let mut include_payload = false;
    let mut subscriber_capability: Option<Hash> = None;
    let mut disclosure: Option<engine::Disclosure> = None;

    for (k, v) in map {
        match k.as_text() {
            // An unrecognised spelling (go's withdrawn `paths`) is no verdict:
            // `None`, which the load refuses to arm.
            Some("disclosure") => {
                disclosure = v.as_text().and_then(engine::Disclosure::from_wire);
            }
            Some("include_payload") => {
                if let ciborium::Value::Bool(b) = v {
                    include_payload = *b;
                }
            }
            Some("subscriber_capability") => {
                if let Some(b) = v.as_bytes() {
                    subscriber_capability = Hash::from_bytes(b).ok();
                }
            }
            Some("subscription_id") => {
                subscription_id = v.as_text().map(String::from);
            }
            Some("pattern") => {
                pattern = v.as_text().map(String::from);
            }
            Some("events") => {
                if let Some(arr) = v.as_array() {
                    events = arr
                        .iter()
                        .filter_map(|e| e.as_text().map(String::from))
                        .collect();
                }
            }
            Some("deliver_uri") => {
                deliver_uri = v.as_text().map(String::from);
            }
            Some("deliver_operation") => {
                deliver_operation = v.as_text().map(String::from);
            }
            Some("subscriber_identity") => {
                if let Some(b) = v.as_bytes() {
                    subscriber_identity = Hash::from_bytes(b).ok();
                }
            }
            Some("deliver_token") => {
                if let Some(b) = v.as_bytes() {
                    deliver_token = Hash::from_bytes(b).ok();
                }
            }
            Some("created_at") => {
                created_at = v.as_integer().map(|i| i128::from(i) as u64);
            }
            Some("limits") => {
                limits = decode_limits(v);
            }
            _ => {}
        }
    }

    Some(SubscriptionData {
        subscription_id: subscription_id?,
        pattern: pattern?,
        events,
        deliver_uri: deliver_uri?,
        deliver_operation: deliver_operation?,
        subscriber_identity: subscriber_identity?,
        deliver_token: deliver_token?,
        created_at: created_at?,
        limits,
        include_payload,
        subscriber_capability,
        disclosure,
    })
}

fn extract_pattern_from_sub_entity(entity: &Entity) -> Option<String> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("pattern") {
            return v.as_text().map(|s| s.to_string());
        }
    }
    None
}

fn extract_deliver_uri_from_entity(entity: &Entity) -> Option<String> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("deliver_uri") {
            return v.as_text().map(|s| s.to_string());
        }
    }
    None
}

fn extract_subscriber_from_entity(entity: &Entity) -> Option<Hash> {
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("subscriber_identity") {
            if let ciborium::Value::Bytes(b) = v {
                return Hash::from_bytes(b).ok();
            }
        }
    }
    None
}

fn error_result(status: u32, code: &str, message: &str) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    // Canonical error type per ENTITY-NATIVE-TYPE-SYSTEM — matches Go's
    // TypeError so cross-impl SDKs read {code,message} from the entity
    // instead of falling back to status-default codes.
    let result = Entity::new("system/protocol/error", data).unwrap();
    HandlerResult {
        status,
        result,
        included: std::collections::HashMap::new(),
    }
}

// Declared here, not at the top: the `*_sites` scanners stop at a file's first
// `#[cfg(test)]`, so a test module declared above production code blinds every gate to it.
#[cfg(test)]
#[path = "tests/reload.rs"]
mod reload_tests;

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    /// ⚠ **MUST decode as a peer-id** — 0.8.2.29 / 0.8.3.20 canonicalize both
    /// operands of the `peers` match (§3.6 rule 4) and an unresolvable value
    /// DENIES, so `"test_peer"` now fails the dimension and took the
    /// `include_payload` read-auth row with it.
    /// `PeerId::from_public_key(&[0x11; 32])`.
    fn test_peer_id() -> String {
        "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe".to_string()
    }

    /// Arm a fixture the way `connection.rs` arms an inbound wire EXECUTE:
    /// §6.8 row 1's principal is the caller's **verified** capability, and the
    /// ceiling is the handler's own-grant default. Set together, because a
    /// fixture that sets `caller_capability` alone is arming the ATTRIBUTION
    /// field and measuring the wrong row.
    fn arm_as_wire_caller(ctx: &mut HandlerContext, cap: entity_capability::CapabilityToken) {
        // PR-8: the principal's `resources` patterns canonicalize against ITS
        // OWN granter, resolved from the envelope, and `check_caller_path`
        // fails closed when it cannot resolve one. On the wire §5.2 has
        // already resolved the same granter out of `envelope.included`; a
        // fixture whose granter is an arbitrary hash is a context production
        // cannot produce, so the granter here is a real `system/peer` entity
        // and it goes in `included`.
        //
        // ⚠ **This requirement is NEW at this site and it is a tightening.**
        // The check was `check_permission`, which takes one peer id and
        // therefore evaluated the grant's patterns in the LOCAL frame — the
        // V1' shape, where a foreign-granted bare `*` reaches our namespace.
        //
        // The granter is the LOCAL peer, because `make_caller_token` grants
        // `resources: ["*"]` — a peer-relative pattern, which canonicalizes
        // into its GRANTER's namespace. A foreign granter would put the grant
        // at `/{them}/*` and refuse every local path, which is the frame
        // working, not the fixture failing.
        let granter_entity =
            entity_crypto::peer_entity_from_components(&[0x11u8; 32]).expect("peer entity");
        let granter_hash = granter_entity.content_hash;
        ctx.included.insert(granter_hash, granter_entity);
        let mut cap = cap;
        cap.granter = entity_capability::Granter::Single(granter_hash);

        let own = entity_capability::CapabilityToken {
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
        };
        ctx.peer_root = false;
        ctx.is_external = true;
        ctx.principal_capability = Some(cap.clone());
        ctx.caller_capability = Some(cap);
        ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(None, &own));
        ctx.handler_grant = Some(own);
    }

    fn make_handler() -> (SubscriptionHandler, Arc<Engine>) {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            test_peer_id(),
        ));
        let handler =
            SubscriptionHandler::new(engine.clone(), store, index, test_peer_id(), Hash::zero());
        (handler, engine)
    }

    #[test]
    fn test_pattern() {
        let (handler, _) = make_handler();
        // Derived from the fixture rather than spelled out, so changing the
        // peer id cannot leave a stale literal behind — which is what this
        // row caught when the fixture had to become a decodable peer-id.
        assert_eq!(
            handler.pattern(),
            format!("/{}/system/subscription", test_peer_id())
        );
        assert_eq!(handler.name(), "subscriptions");
        assert_eq!(handler.operations(), &["subscribe", "unsubscribe"]);
    }

    #[tokio::test]
    async fn test_unknown_operation() {
        let (handler, _) = make_handler();
        let params = make_params("primitive/null", entity_ecf::Value::Null);
        let execute = make_execute();
        let ctx = HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute,
            params,
            pattern: "/test_peer/system/subscription".to_string(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "unknown".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_SUPPORTED);
        // §3.3's 501 row (0.8.2.7): the unit of conformance is the code SLOT,
        // so the pair is pinned, not just the status. Asserting the status
        // alone is what let five synonyms share this slot.
        assert!(
            result
                .result
                .data
                .windows(21)
                .any(|w| w == b"unsupported_operation"),
            "the 501 slot carries exactly one spelling"
        );
    }

    fn make_params(type_name: &str, data: entity_ecf::Value) -> Entity {
        Entity::new(type_name, entity_ecf::to_ecf(&data)).unwrap()
    }

    fn make_execute() -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("request_id"),
            entity_ecf::text("r1"),
        )]));
        Entity::new(entity_types::TYPE_EXECUTE, data).unwrap()
    }

    #[tokio::test]
    async fn test_unsubscribe_not_found() {
        let (handler, _) = make_handler();
        let params = make_params(
            "system/subscription/cancel-params",
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("subscription_id"),
                entity_ecf::text("sub-nonexistent"),
            )]),
        );
        let execute = make_execute();
        let ctx = HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute,
            params,
            pattern: "/test_peer/system/subscription".to_string(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "unsubscribe".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
    }

    #[test]
    fn test_validate_delivery_token_scope() {
        use entity_capability::*;

        // Exact match on all 3 dimensions
        let cap = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/inbox".into()]),
                resources: PathScope::new(vec!["user/inbox".into()]),
                operations: IdScope::new(vec!["receive".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        assert!(validate_delivery_token_scope(
            &cap,
            "user/inbox",
            "receive",
            &test_peer_id()
        ));
        assert!(!validate_delivery_token_scope(
            &cap,
            "other/inbox",
            "receive",
            &test_peer_id(),
        ));
        // Wrong operation must fail
        assert!(!validate_delivery_token_scope(
            &cap,
            "user/inbox",
            "write",
            &test_peer_id()
        ));

        // Wildcard grants pass all dimensions
        let wildcard_cap = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["*".into()]),
                resources: PathScope::new(vec!["*".into()]),
                operations: IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        assert!(validate_delivery_token_scope(
            &wildcard_cap,
            "any/uri",
            "any_op",
            &test_peer_id(),
        ));

        // Subtree: "system/inbox/*" matches base "system/inbox"
        let subtree_cap = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/inbox/*".into()]),
                resources: PathScope::new(vec!["user/inbox/*".into()]),
                operations: IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        assert!(validate_delivery_token_scope(
            &subtree_cap,
            "user/inbox",
            "receive",
            &test_peer_id(),
        ));
        assert!(validate_delivery_token_scope(
            &subtree_cap,
            "user/inbox/sub",
            "receive",
            &test_peer_id(),
        ));
        assert!(!validate_delivery_token_scope(
            &subtree_cap,
            "other/path",
            "receive",
            &test_peer_id(),
        ));
    }

    /// -M sweep (G-20c-4): a deliver token over `/*/system/inbox/*` covers
    /// every peer's inbox under §5.4, and the pre-check compared `/*/` as a
    /// character, refusing a legitimate subscription. The boundary is §5.4's
    /// too: a sibling name and a different subtree stay uncovered.
    #[test]
    fn a_peer_wildcard_deliver_token_covers_the_inbox_it_names() {
        use entity_capability::*;
        let cap = CapabilityToken {
            minted_under: None,
            grants: vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/inbox".into()]),
                resources: PathScope::new(vec!["/*/system/inbox/*".into()]),
                operations: IdScope::new(vec!["receive".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(Hash::zero()),
            grantee: Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let pid = test_peer_id();
        let other = "2K65KvwBGvMDsRmByBz5Y8RGaTGptacSR5ourZKjqrcAyf";
        let rows: Vec<(String, bool)> = vec![
            ("system/inbox/x".into(), true),
            (format!("/{pid}/system/inbox/x"), true),
            (format!("entity://{other}/system/inbox/x"), true),
            ("system/inboxes/x".into(), false),
            ("user/inbox/x".into(), false),
        ];
        for (uri, want) in rows {
            assert_eq!(
                validate_delivery_token_scope(&cap, &uri, "receive", &pid),
                want,
                "deliver_to.uri {uri}"
            );
        }
    }

    #[test]
    fn test_scope_includes() {
        // Wildcard
        assert!(scope_includes(&["*".into()], "anything"));
        // Exact match
        assert!(scope_includes(&["system/inbox".into()], "system/inbox"));
        assert!(!scope_includes(&["system/inbox".into()], "system/other"));
        // Subtree: base path matches
        assert!(scope_includes(&["system/inbox/*".into()], "system/inbox"));
        // Subtree: child path matches
        assert!(scope_includes(
            &["system/inbox/*".into()],
            "system/inbox/child"
        ));
        // Subtree: unrelated path doesn't match
        assert!(!scope_includes(&["system/inbox/*".into()], "system/other"));
        // Empty include list
        assert!(!scope_includes(&[], "anything"));
    }

    #[test]
    fn test_encode_subscription_entity() {
        let sub = SubscriptionData {
            subscription_id: "sub-1".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let entity = encode_subscription_entity(&sub).unwrap();
        assert_eq!(entity.entity_type, "system/subscription");
    }

    #[test]
    fn test_encode_decode_subscription_with_include_payload() {
        let sub = SubscriptionData {
            subscription_id: "sub-ip".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into(), "updated".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: true,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let entity = encode_subscription_entity(&sub).unwrap();
        let decoded = decode_subscription_entity(&entity).expect("decode");
        assert!(decoded.include_payload, "include_payload should round-trip");
    }

    #[test]
    fn test_encode_decode_subscription_default_no_include_payload() {
        let sub = SubscriptionData {
            subscription_id: "sub-noip".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let entity = encode_subscription_entity(&sub).unwrap();
        // include_payload absent (default false): the field key MUST NOT appear
        // in the encoded ECF bytes — V7 optional-field convention.
        let s = String::from_utf8_lossy(&entity.data);
        assert!(
            !s.contains("include_payload"),
            "include_payload should not be emitted when false"
        );
        let decoded = decode_subscription_entity(&entity).expect("decode");
        assert!(!decoded.include_payload);
    }

    #[test]
    fn test_decode_subscribe_with_limits() {
        // Build params exactly as Go would: {deliver_to, deliver_token, events, limits}
        let token_hash = Hash::compute("test", b"token");
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (
                        entity_ecf::text("uri"),
                        entity_ecf::text("system/inbox/test"),
                    ),
                ]),
            ),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(token_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("events"),
                entity_ecf::Value::Array(vec![
                    entity_ecf::text("created"),
                    entity_ecf::text("updated"),
                ]),
            ),
            (
                entity_ecf::text("limits"),
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("max_events"),
                    entity_ecf::integer(2),
                )]),
            ),
        ]));

        let req = decode_subscribe_request(&params_data).unwrap();
        assert_eq!(req.deliver_uri, "system/inbox/test");
        assert_eq!(req.deliver_operation, "receive");
        assert_eq!(req.deliver_token, token_hash);
        assert_eq!(req.events, vec!["created", "updated"]);
        assert!(req.limits.is_some(), "limits should be decoded");
        let limits = req.limits.unwrap();
        assert_eq!(limits.max_events, Some(2), "max_events should be 2");
        assert_eq!(limits.max_duration_ms, None);
        assert_eq!(limits.rate_limit, None);
    }

    #[test]
    fn test_decode_subscribe_with_limits_ciborium() {
        // Test with ciborium encoding (non-ECF, Go's struct ordering)
        let token_hash = Hash::compute("test", b"token");
        let mut params_data = Vec::new();
        let cib_map = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("events".into()),
                ciborium::Value::Array(vec![
                    ciborium::Value::Text("created".into()),
                    ciborium::Value::Text("updated".into()),
                    ciborium::Value::Text("deleted".into()),
                ]),
            ),
            (
                ciborium::Value::Text("deliver_to".into()),
                ciborium::Value::Map(vec![
                    (
                        ciborium::Value::Text("uri".into()),
                        ciborium::Value::Text("system/inbox/test-maxevents".into()),
                    ),
                    (
                        ciborium::Value::Text("operation".into()),
                        ciborium::Value::Text("receive".into()),
                    ),
                ]),
            ),
            (
                ciborium::Value::Text("deliver_token".into()),
                ciborium::Value::Bytes(token_hash.to_bytes().to_vec()),
            ),
            (
                ciborium::Value::Text("limits".into()),
                ciborium::Value::Map(vec![(
                    ciborium::Value::Text("max_events".into()),
                    ciborium::Value::Integer(2.into()),
                )]),
            ),
        ]);
        ciborium::into_writer(&cib_map, &mut params_data).unwrap();

        let req = decode_subscribe_request(&params_data).unwrap();
        assert_eq!(req.deliver_uri, "system/inbox/test-maxevents");
        assert!(
            req.limits.is_some(),
            "limits should be decoded from ciborium"
        );
        let limits = req.limits.unwrap();
        assert_eq!(limits.max_events, Some(2), "max_events should be 2");
    }

    #[tokio::test]
    async fn test_check_capacity_no_config() {
        let (handler, _) = make_handler();
        // No config entity stored — should return None (no limit)
        let result = handler.check_capacity("app/*").await.unwrap();
        assert!(result.is_none(), "no config means no capacity limit");
    }

    #[tokio::test]
    async fn test_check_capacity_under_limit() {
        let (handler, _) = make_handler();

        // Store config with max_subscribers_per_prefix = 2
        let config_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("max_subscribers_per_prefix"),
            entity_ecf::integer(2),
        )]));
        let config_entity =
            Entity::new(entity_types::TYPE_SUBSCRIPTION_CONFIG, config_data).unwrap();
        let hash = handler.content_store.put(config_entity).unwrap();
        let config_path = format!("/{}/system/config/subscription", test_peer_id());
        handler.location_index.set(&config_path, hash);

        // No subscriptions yet — should be under limit
        let result = handler.check_capacity("app/*").await.unwrap();
        assert!(
            result.is_none(),
            "should be under limit with 0 subscriptions"
        );
    }

    #[tokio::test]
    async fn test_check_capacity_at_limit() {
        let (handler, _) = make_handler();

        // Store config with max_subscribers_per_prefix = 1
        let config_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("max_subscribers_per_prefix"),
            entity_ecf::integer(1),
        )]));
        let config_entity =
            Entity::new(entity_types::TYPE_SUBSCRIPTION_CONFIG, config_data).unwrap();
        let hash = handler.content_store.put(config_entity).unwrap();
        let config_path = format!("/{}/system/config/subscription", test_peer_id());
        handler.location_index.set(&config_path, hash);

        // Store one subscription entity for the same pattern
        let sub_data = SubscriptionData {
            subscription_id: "sub-1".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let sub_entity = encode_subscription_entity(&sub_data).unwrap();
        let sub_hash = handler.content_store.put(sub_entity).unwrap();
        let sub_path = format!("/{}/system/subscription/sub-1", test_peer_id());
        handler.location_index.set(&sub_path, sub_hash);

        // Now capacity check for "app/*" should return a redirect
        let result = handler.check_capacity("app/*").await.unwrap();
        assert!(result.is_some(), "should be at capacity");
        let redirect = result.unwrap();
        assert_eq!(redirect.status, STATUS_REDIRECT);
        assert_eq!(redirect.result.entity_type, "system/subscription/redirect");
    }

    #[tokio::test]
    async fn test_check_capacity_different_prefix() {
        let (handler, _) = make_handler();

        // Store config with max_subscribers_per_prefix = 1
        let config_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("max_subscribers_per_prefix"),
            entity_ecf::integer(1),
        )]));
        let config_entity =
            Entity::new(entity_types::TYPE_SUBSCRIPTION_CONFIG, config_data).unwrap();
        let hash = handler.content_store.put(config_entity).unwrap();
        let config_path = format!("/{}/system/config/subscription", test_peer_id());
        handler.location_index.set(&config_path, hash);

        // Store one subscription entity for "app/*"
        let sub_data = SubscriptionData {
            subscription_id: "sub-1".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: Hash::zero(),
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let sub_entity = encode_subscription_entity(&sub_data).unwrap();
        let sub_hash = handler.content_store.put(sub_entity).unwrap();
        let sub_path = format!("/{}/system/subscription/sub-1", test_peer_id());
        handler.location_index.set(&sub_path, sub_hash);

        // Different prefix "other/*" — should NOT be at capacity
        let result = handler.check_capacity("other/*").await.unwrap();
        assert!(
            result.is_none(),
            "different prefix should not be at capacity"
        );
    }

    #[test]
    fn test_decode_max_subscribers_per_prefix() {
        // With value
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("max_subscribers_per_prefix"),
            entity_ecf::integer(10),
        )]));
        assert_eq!(decode_max_subscribers_per_prefix(&data), Some(10));

        // Without field
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![]));
        assert_eq!(decode_max_subscribers_per_prefix(&data), None);

        // Null value
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("max_subscribers_per_prefix"),
            entity_ecf::Value::Null,
        )]));
        assert_eq!(decode_max_subscribers_per_prefix(&data), None);
    }

    #[tokio::test]
    async fn test_count_subscriptions_for_prefix() {
        let (handler, _) = make_handler();

        // Store two subscriptions for "app/*" and one for "other/*"
        for (id, pattern) in [("sub-1", "app/*"), ("sub-2", "app/*"), ("sub-3", "other/*")] {
            let sub_data = SubscriptionData {
                subscription_id: id.to_string(),
                pattern: pattern.to_string(),
                events: vec!["created".into()],
                deliver_uri: "user/inbox".to_string(),
                deliver_operation: "receive".to_string(),
                subscriber_identity: Hash::zero(),
                deliver_token: Hash::zero(),
                created_at: 12345,
                limits: None,
                include_payload: false,
                subscriber_capability: None,
                disclosure: Some(crate::engine::Disclosure::Hashes),
            };
            let sub_entity = encode_subscription_entity(&sub_data).unwrap();
            let sub_hash = handler.content_store.put(sub_entity).unwrap();
            let sub_path = format!("/{}/system/subscription/{}", test_peer_id(), id);
            handler.location_index.set(&sub_path, sub_hash);
        }

        assert_eq!(
            handler
                .count_subscriptions_for_prefix("app/*")
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            handler
                .count_subscriptions_for_prefix("other/*")
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            handler
                .count_subscriptions_for_prefix("missing/*")
                .await
                .unwrap(),
            0
        );
    }

    // -------------------------------------------------------------------
    // SB1 — R1 chain-root check on deliver_token
    // (PROPOSAL-COHERENT-CAPABILITY-AUTHORITY, EXTENSION-SUBSCRIPTION §3.1)
    // -------------------------------------------------------------------

    /// Build a wildcard delivery token with the given granter, grantee, and parent.
    /// Wildcard scope passes the existing scope check so SB1 is exercised in isolation.
    fn make_delivery_token(granter: Hash, grantee: Hash, parent: Option<Hash>) -> Entity {
        let mut fields = vec![
            (entity_ecf::text("created_at"), entity_ecf::integer(0)),
            (
                entity_ecf::text("grantee"),
                entity_ecf::Value::Bytes(grantee.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("granter"),
                entity_ecf::Value::Bytes(granter.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("grants"),
                entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                    (
                        entity_ecf::text("handlers"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("operations"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                        )]),
                    ),
                    (
                        entity_ecf::text("resources"),
                        entity_ecf::Value::Map(vec![(
                            entity_ecf::text("include"),
                            entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                        )]),
                    ),
                ])]),
            ),
        ];
        if let Some(p) = parent {
            fields.push((
                entity_ecf::text("parent"),
                entity_ecf::Value::Bytes(p.to_bytes().to_vec()),
            ));
        }
        Entity::new(
            entity_types::TYPE_CAP_TOKEN,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    fn make_subscribe_params(deliver_uri: &str, deliver_token: Hash) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (entity_ecf::text("uri"), entity_ecf::text(deliver_uri)),
                ]),
            ),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(deliver_token.to_bytes().to_vec()),
            ),
        ]));
        Entity::new("system/subscription/params", data).unwrap()
    }

    fn make_subscribe_ctx(
        author: Hash,
        deliver_token: Hash,
        deliver_uri: &str,
        included: std::collections::HashMap<Hash, Entity>,
    ) -> HandlerContext {
        HandlerContext {
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params: make_subscribe_params(deliver_uri, deliver_token),
            pattern: "/test_peer/system/subscription".to_string(),
            suffix: String::new(),
            resource_target: Some(entity_capability::ResourceTarget {
                targets: vec!["app/*".to_string()],
                exclude: vec![],
            }),
            author: Some(author),
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "subscribe".to_string(),
            execute_fn: None,
            included,
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        }
    }

    /// A deliver token granted by a real key, distinguished by `tag`, and its
    /// granter signature.
    fn signed_delivery_token(
        kp: &entity_crypto::Keypair,
        granter: &Entity,
        grantee: Hash,
        tag: u64,
    ) -> (Entity, Entity) {
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["*".into()]),
                resources: entity_capability::PathScope::new(vec!["*".into()]),
                operations: entity_capability::IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(granter.content_hash),
            grantee,
            parent: None,
            created_at: tag,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let sig = entity_types::SignatureData {
            target: token.content_hash,
            signer: granter.content_hash,
            signature: kp.sign(&token.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        (token, sig)
    }

    /// ⛔ **A renewal REPLACES the subscription's authority, and the release
    /// follows it, per target** (companion DRAFT 9 item 6: *"Without this,
    /// every SUBSCRIPTION renewal adds a chain and none is released"*). A
    /// renewal under a new token releases the old one; a renewal under the
    /// SAME token is a rebinding that keeps its chain; `unsubscribe` ends it.
    #[tokio::test]
    async fn a_renewal_releases_the_replaced_token_and_unsubscribe_releases_the_rest() {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let retentions = Arc::new(entity_store::Retentions::new());
        let engine = Arc::new(
            Engine::new(
                store.clone(),
                entity_store::Unhooked::over(index.clone()),
                test_peer_id(),
            )
            .with_retentions(retentions.clone()),
        );
        let handler = SubscriptionHandler::new(
            engine.clone(),
            store.clone(),
            index.clone(),
            test_peer_id(),
            Hash::zero(),
        );
        let kp = entity_crypto::Keypair::from_seed([0x31; 32]);
        let granter = kp.peer_entity().unwrap();
        // The subscriber is the deliver token's granter (§3.1a in-chain check).
        let author = granter.content_hash;
        let keeper = entity_store::Unhooked::over(index.clone());
        let keep = |sig: &Entity| {
            let sig = sig.clone();
            let (granter, store, keeper, retentions) = (&granter, &store, &keeper, &retentions);
            async move {
                entity_handler::keep_with_identity_async(
                    &sig,
                    granter,
                    store.as_ref(),
                    keeper.as_ref(),
                    retentions,
                )
                .await
            }
        };
        let subscribe = |token: &Entity, sig: &Entity| {
            let included: std::collections::HashMap<Hash, Entity> = [
                (token.content_hash, token.clone()),
                (sig.content_hash, sig.clone()),
                (granter.content_hash, granter.clone()),
            ]
            .into();
            let mut ctx = make_subscribe_ctx(author, token.content_hash, "user/inbox", included);
            arm_as_wire_caller(
                &mut ctx,
                make_caller_token(
                    author,
                    author,
                    &["subscribe", "unsubscribe"],
                    &["system/subscription"],
                ),
            );
            ctx
        };

        let (t1, s1) = signed_delivery_token(&kp, &granter, author, 1);
        let r = handler.handle(&subscribe(&t1, &s1)).await.unwrap();
        assert_eq!(
            r.status,
            STATUS_OK,
            "subscribe: {:?}",
            ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice())
        );
        assert!(
            keep(&s1).await.is_ok(),
            "the subscription retains its token"
        );

        let (t2, s2) = signed_delivery_token(&kp, &granter, author, 2);
        let r = handler.handle(&subscribe(&t2, &s2)).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "renew under a new token");
        assert_eq!(
            keep(&s1).await.unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "the replaced token's retention outlived the renewal that replaced it"
        );
        assert!(keep(&s2).await.is_ok(), "the renewed token is held");

        let r = handler.handle(&subscribe(&t2, &s2)).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "renew under the same token");
        assert!(
            keep(&s2).await.is_ok(),
            "a renewal that keeps its token released it"
        );

        let id = index
            .list(&format!("/{}/system/subscription/", test_peer_id()))
            .into_iter()
            .next()
            .expect("one subscription")
            .path
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        let mut un = subscribe(&t2, &s2);
        un.operation = "unsubscribe".into();
        un.params = Entity::new(
            "system/subscription/unsubscribe-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("subscription_id"),
                entity_ecf::text(&id),
            )])),
        )
        .unwrap();
        let r = handler.handle(&un).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "the unsubscribe answers 200");
        assert_eq!(
            keep(&s2).await.unwrap_err(),
            entity_handler::KeepRefusal::TargetNotHeld,
            "unsubscribe ends the retention"
        );
    }

    #[test]
    fn b2_pattern_is_sensitive_recognizes_three_families() {
        // GUIDE-CAPABILITIES §10 + GUIDE-INSPECTABILITY §3.4.1 v1.2.1
        // sensitive prefix families.
        let s = |p: &str| pattern_is_sensitive(p, "test-peer");
        assert!(s("system/capability/grants/x"));
        assert!(s("system/capability/"));
        assert!(s("system/capability"));
        assert!(s("system/runtime/chain-errors/x"));
        assert!(s("system/continuation/foo"));
        assert!(s("/peer-abc/system/capability/grants"));
        assert!(s("/peer-abc/system/runtime/tap/x"));
        // Non-sensitive
        assert!(!s("app/data"));
        assert!(!s("app/*"));
        assert!(!s("/*/app/*"));
        assert!(!s("system/tree/snapshots"));
        assert!(!s("system/subscription/x"));
        assert!(!s("/peer-abc/app/feed"));
    }

    /// ⛔ **A pattern that COVERS a sensitive family is sensitive** — the
    /// overlap question (core §5.2 `patterns_overlap`, -M), not segment
    /// equality. Each of these matches `/{P}/system/capability/grants/…`
    /// under core §5.4, and the segment comparison passed every one.
    #[test]
    fn a_pattern_that_covers_a_sensitive_family_is_sensitive() {
        for p in [
            "*",
            "/*",
            "/*/*",
            "/test-peer/*",
            "/test-peer/system/*",
            "system/*",
            "/*/system/*",
            "/*/system/capability/*",
            "/*/system/runtime/tap/*",
        ] {
            assert!(
                pattern_is_sensitive(p, "test-peer"),
                "{p} overlaps a sensitive family and must be gated"
            );
        }
    }

    #[tokio::test]
    async fn b2_refuses_sensitive_pattern_without_operator_class() {
        // GUIDE-CAPABILITIES §10 v1.2.1: subscriptions to sensitive prefix
        // families MUST refuse callers that are not operator-class for the
        // target. Here: no capability_hash on the ctx → fail closed with
        // STATUS_FORBIDDEN + code "sensitive_path".
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-A");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();
        let mut ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec!["system/capability/grants/*".to_string()],
            exclude: vec![],
        });

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_FORBIDDEN,
            "sensitive prefix without operator-class must return 403"
        );
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("sensitive_path"));
    }

    #[tokio::test]
    async fn test_sb1_self_issued_token_succeeds() {
        // Subscriber issues their own token (granter == author) → InChain → 200.
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-A");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();

        let ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "self-issued token should subscribe successfully"
        );
    }

    #[tokio::test]
    async fn test_sb1_foreign_token_rejected() {
        // Adversary references a token rooted at admin (granter == admin, author == adversary)
        // → NotInChain → 403 embedded_cap_unauthorized. Closes Finding 4.
        let (handler, _) = make_handler();
        let admin = Hash::compute("test", b"admin-identity");
        let adversary = Hash::compute("test", b"adversary-identity");
        let admin_token = make_delivery_token(admin, admin, None);
        let token_hash = admin_token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, admin_token.clone())].into();

        let ctx = make_subscribe_ctx(adversary, token_hash, "admin/inbox", included);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_FORBIDDEN);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("embedded_cap_unauthorized"));
    }

    #[tokio::test]
    async fn test_sb1_chain_unreachable_404() {
        // Token references a parent that is not in included or store → Unreachable → 404.
        let (handler, _) = make_handler();
        let granter = Hash::compute("test", b"granter-G");
        let grantee = Hash::compute("test", b"grantee-A");
        let phantom = Hash::compute("test", b"phantom-parent");
        let token = make_delivery_token(granter, grantee, Some(phantom));
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();
        // Author is grantee — not == granter, so the walk descends to the phantom parent.
        let ctx = make_subscribe_ctx(grantee, token_hash, "user/inbox", included);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("chain_unreachable"));
    }

    /// Build a token whose grant scopes can be customized for the read-auth tests.
    /// Different from `make_delivery_token` (which is wildcarded) so we can express
    /// "subscribe but not get" vs "subscribe AND get" against `system/tree`.
    fn make_caller_token(
        granter: Hash,
        grantee: Hash,
        ops: &[&str],
        handlers: &[&str],
    ) -> entity_capability::CapabilityToken {
        let to_arr = |xs: &[&str]| xs.iter().map(|s| entity_ecf::text(*s)).collect::<Vec<_>>();
        let token_entity = Entity::new(
            entity_types::TYPE_CAP_TOKEN,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("created_at"), entity_ecf::integer(0)),
                (
                    entity_ecf::text("grantee"),
                    entity_ecf::Value::Bytes(grantee.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("granter"),
                    entity_ecf::Value::Bytes(granter.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("grants"),
                    entity_ecf::Value::Array(vec![entity_ecf::Value::Map(vec![
                        (
                            entity_ecf::text("handlers"),
                            entity_ecf::Value::Map(vec![(
                                entity_ecf::text("include"),
                                entity_ecf::Value::Array(to_arr(handlers)),
                            )]),
                        ),
                        (
                            entity_ecf::text("operations"),
                            entity_ecf::Value::Map(vec![(
                                entity_ecf::text("include"),
                                entity_ecf::Value::Array(to_arr(ops)),
                            )]),
                        ),
                        (
                            entity_ecf::text("resources"),
                            entity_ecf::Value::Map(vec![(
                                entity_ecf::text("include"),
                                entity_ecf::Value::Array(vec![entity_ecf::text("*")]),
                            )]),
                        ),
                    ])]),
                ),
            ])),
        )
        .unwrap();
        entity_capability::CapabilityToken::from_entity(&token_entity).unwrap()
    }

    fn make_subscribe_params_with_payload(
        deliver_uri: &str,
        deliver_token: Hash,
        include_payload: bool,
    ) -> Entity {
        let mut fields = vec![
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (entity_ecf::text("uri"), entity_ecf::text(deliver_uri)),
                ]),
            ),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(deliver_token.to_bytes().to_vec()),
            ),
        ];
        if include_payload {
            fields.push((
                entity_ecf::text("include_payload"),
                entity_ecf::bool_val(true),
            ));
        }
        Entity::new(
            "system/subscription/params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_include_payload_without_get_grant_rejects_403() {
        // v3.13: subscribe-but-not-get + include_payload=true → 403 payload_unauthorized.
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-readauth");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();

        // Caller has subscribe on system/subscription but NOT get on system/tree.
        let caller_cap =
            make_caller_token(author, author, &["subscribe"], &["system/subscription"]);

        let mut ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        arm_as_wire_caller(&mut ctx, caller_cap);
        ctx.params = make_subscribe_params_with_payload("user/inbox", token_hash, true);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_FORBIDDEN);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let code = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(code, Some("payload_unauthorized"));
    }

    #[tokio::test]
    async fn test_include_payload_with_get_grant_succeeds() {
        // v3.13: subscribe+get + include_payload=true → 200, persists include_payload.
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-getok");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();

        // Caller has both subscribe and get across handlers.
        let caller_cap = make_caller_token(
            author,
            author,
            &["subscribe", "get"],
            &["system/subscription", "system/tree"],
        );

        let mut ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        arm_as_wire_caller(&mut ctx, caller_cap);
        ctx.params = make_subscribe_params_with_payload("user/inbox", token_hash, true);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn test_include_payload_false_does_not_require_get_grant() {
        // v3.13: subscribe-but-not-get + include_payload=false → 200.
        // Read-auth gate fires only when payload bundling is requested.
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-nopay");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();

        let caller_cap =
            make_caller_token(author, author, &["subscribe"], &["system/subscription"]);

        let mut ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        arm_as_wire_caller(&mut ctx, caller_cap);
        // include_payload omitted (== false): no read-auth required.
        ctx.params = make_subscribe_params_with_payload("user/inbox", token_hash, false);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn test_include_payload_no_caller_cap_rejects_403() {
        // No caller_capability + include_payload=true → 403 (fail-closed).
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-nocap");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();

        let mut ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        // caller_capability left None.
        ctx.params = make_subscribe_params_with_payload("user/inbox", token_hash, true);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_FORBIDDEN);
    }

    /// Core -M DRAFT 2 row **M-e** (and M-e reversed), at the site that
    /// answers: SUBSCRIPTION §2.3's `include_payload` read check, a §6.3
    /// pattern subject. The caller holds `subscribe` over `/*/*` and tree `get`
    /// over `/*/*` minus an exclude; a subscription with `include_payload` on
    /// the excluded subtree is refused AT SUBSCRIBE, so nothing is delivered
    /// (SUBSCRIPTION §4's bundling does not re-check). Asserts the PAIR, and a
    /// control under the same grant answers 200 so the refusal is the exclude.
    ///
    /// M-e reversed is read here because this seat's subscription matcher IS
    /// §5.4's (G-20c-1), so a `/*/secret/*` subscription would deliver (-M §7).
    async fn m_e_subscribe(exclude: &str, pattern: &str) -> (u32, Option<String>) {
        let (handler, _) = make_handler();
        let author = Hash::compute("test", b"author-m-e");
        let token = make_delivery_token(author, author, None);
        let token_hash = token.content_hash;
        let included: std::collections::HashMap<Hash, Entity> =
            [(token_hash, token.clone())].into();
        let grant = |handler: &str, op: &str, exclude: Vec<String>| entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec![handler.into()]),
            resources: entity_capability::PathScope::with_exclude(vec!["/*/*".into()], exclude),
            operations: entity_capability::IdScope::new(vec![op.into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let caller_cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![
                grant("system/subscription", "subscribe", vec![]),
                grant("system/tree", "get", vec![exclude.to_string()]),
            ],
            granter: entity_capability::Granter::Single(author),
            grantee: author,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let mut ctx = make_subscribe_ctx(author, token_hash, "user/inbox", included);
        arm_as_wire_caller(&mut ctx, caller_cap);
        ctx.params = make_subscribe_params_with_payload("user/inbox", token_hash, true);
        ctx.resource_target = Some(entity_capability::ResourceTarget {
            targets: vec![pattern.to_string()],
            exclude: vec![],
        });
        let result = handler.handle(&ctx).await.unwrap();
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = val.as_map().and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(str::to_string))
        });
        (result.status, code)
    }

    #[tokio::test]
    async fn m_e_include_payload_on_a_peer_wildcard_excluded_subtree_is_refused_at_subscribe() {
        let p = test_peer_id();
        let excluded = format!("/{p}/secret/*");
        let refused = (STATUS_FORBIDDEN, Some("payload_unauthorized".to_string()));
        // Control: the same grant admits a subtree the exclude does not reach.
        assert_eq!(
            m_e_subscribe("/*/secret/*", &format!("/{p}/public/*"))
                .await
                .0,
            STATUS_OK,
            "M-e control: the peer-wildcard grant covers /{{P}}/public/*"
        );
        assert_eq!(
            m_e_subscribe("/*/secret/*", &excluded).await,
            refused,
            "M-e: exclude /*/secret/*, include_payload on /{{P}}/secret/*"
        );
        assert_eq!(
            m_e_subscribe(&excluded, "/*/secret/*").await,
            refused,
            "M-e reversed: exclude /{{P}}/secret/*, include_payload on /*/secret/*"
        );
    }

    #[tokio::test]
    async fn test_sb1_intermediate_grant_succeeds() {
        // root: granter=A, grantee=B; child: granter=B, grantee=C, parent=root.
        // Author = B → matches at child level → InChain → 200.
        let (handler, _) = make_handler();
        let a = Hash::compute("test", b"identity-A");
        let b = Hash::compute("test", b"identity-B");
        let c = Hash::compute("test", b"identity-C");
        let root = make_delivery_token(a, b, None);
        let child = make_delivery_token(b, c, Some(root.content_hash));
        let token_hash = child.content_hash;
        let included: std::collections::HashMap<Hash, Entity> = [
            (root.content_hash, root.clone()),
            (token_hash, child.clone()),
        ]
        .into();
        let ctx = make_subscribe_ctx(b, token_hash, "user/inbox", included);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    /// ⛔ **A subscription that is held and cannot be read is `500`, never an
    /// unchecked unsubscribe** (PLAN-2026-11-18-a step 3). Owned by A, asked to
    /// cancel by B: readable, `403 not_subscription_owner` (the control). Read
    /// with `get`, the unreadable body skipped the ownership check and B
    /// removed A's subscription with `200`. Now `(500, storage_error)`, and it
    /// stays bound.
    #[tokio::test]
    async fn unsubscribe_over_an_unreadable_subscription_is_a_storage_error_not_an_unchecked_cancel(
    ) {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let store: Arc<dyn ContentStore> = cold.clone();
        let index: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let engine = Arc::new(Engine::new(
            store.clone(),
            entity_store::Unhooked::over(index.clone()),
            test_peer_id(),
        ));
        let handler = SubscriptionHandler::new(
            engine,
            store.clone(),
            index.clone(),
            test_peer_id(),
            Hash::zero(),
        );
        let owner = Hash::compute("system/peer", b"owner-a");
        let other = Hash::compute("system/peer", b"caller-b");
        let sub = SubscriptionData {
            subscription_id: "sub-a".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: owner,
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let sub_hash = store
            .put(encode_subscription_entity(&sub).unwrap())
            .unwrap();
        let sub_path = format!("/{}/system/subscription/sub-a", test_peer_id());
        index.set(&sub_path, sub_hash);
        let cancel = || HandlerContext {
            handler_grant: None,
            caller_capability: None,
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params: make_params(
                "system/subscription/cancel-params",
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("subscription_id"),
                    entity_ecf::text("sub-a"),
                )]),
            ),
            pattern: "/test_peer/system/subscription".to_string(),
            suffix: String::new(),
            resource_target: None,
            author: Some(other),
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "unsubscribe".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let code = |r: &HandlerResult| {
            (
                r.status,
                entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
            )
        };
        let r = handler.handle(&cancel()).await.unwrap();
        assert_eq!(
            code(&r),
            (403, Some("not_subscription_owner".to_string())),
            "control: another caller may not cancel A's subscription"
        );
        cold.make_unreadable(sub_hash);
        let r = handler.handle(&cancel()).await.unwrap();
        assert_eq!(
            code(&r),
            (500, Some("storage_error".to_string())),
            "an unreadable subscription skipped the ownership check"
        );
        assert_eq!(index.get(&sub_path), Some(sub_hash), "it stays bound");
    }

    /// ⛔ **An unsubscribe whose unbind the pipeline refuses answers that
    /// refusal's pair, never `200 removed`** (step 4). Before: the synchronous
    /// `remove` on the peer's pipeline was refused in silence and the handler
    /// answered `removed: true` for a subscription still bound, and dropped it
    /// from the engine. A local peer id the pipeline cannot accept as a path's
    /// first segment refuses every write `(400, invalid_path)`, so the
    /// subscription is seeded under the pipeline, in the index it wraps.
    #[tokio::test]
    async fn an_unsubscribe_whose_unbind_is_refused_answers_the_refusal_not_removed() {
        let peer = "peerx";
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let engine = Arc::new(Engine::new(
            store.clone(),
            pipeline.clone(),
            peer.to_string(),
        ));
        let handler = SubscriptionHandler::new(
            engine.clone(),
            store.clone(),
            pipeline.clone(),
            peer.to_string(),
            Hash::zero(),
        );
        let owner = Hash::compute("system/peer", b"owner-a");
        let sub = SubscriptionData {
            subscription_id: "sub-a".to_string(),
            pattern: "app/*".to_string(),
            events: vec!["created".into()],
            deliver_uri: "user/inbox".to_string(),
            deliver_operation: "receive".to_string(),
            subscriber_identity: owner,
            deliver_token: Hash::zero(),
            created_at: 12345,
            limits: None,
            include_payload: false,
            subscriber_capability: None,
            disclosure: Some(crate::engine::Disclosure::Hashes),
        };
        let sub_hash = store
            .put(encode_subscription_entity(&sub).unwrap())
            .unwrap();
        let sub_path = format!("/{peer}/system/subscription/sub-a");
        inner.set(&sub_path, sub_hash);
        engine.register(sub);
        let cancel = HandlerContext {
            handler_grant: None,
            caller_capability: None,
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute: make_execute(),
            params: make_params(
                "system/subscription/cancel-params",
                entity_ecf::Value::Map(vec![(
                    entity_ecf::text("subscription_id"),
                    entity_ecf::text("sub-a"),
                )]),
            ),
            pattern: format!("/{peer}/system/subscription"),
            suffix: String::new(),
            resource_target: None,
            author: Some(owner),
            session_peer_id: None,
            request_id: "r1".to_string(),
            operation: "unsubscribe".to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
            matching_grant: None,
            capability_hash: None,
            handler_grant_hash: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        };
        let r = handler.handle(&cancel).await.unwrap();
        let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
        assert_eq!(
            (r.status, code.as_deref()),
            (400, Some("invalid_path")),
            "a refused unbind was answered as removed"
        );
        assert_eq!(inner.get(&sub_path), Some(sub_hash), "it stays bound");
        assert!(
            engine.find_renewal(owner, "app/*", "user/inbox").is_some(),
            "a subscription still bound was dropped from the engine"
        );
    }
}

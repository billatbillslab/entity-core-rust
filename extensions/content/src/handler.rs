//! `system/content` handler — `get` (§6.2) + `ingest` (§6.3).
//!
//! Both ops require a `resource` field on the inbound EXECUTE per v3.5's
//! normative tightening (behavior change from v3.4). Without one, the
//! handler returns `STATUS_BAD_REQUEST` (400) with error type
//! `path_required` — matching the surface shape every other v7+ handler
//! uses for the same condition (attestation/identity/quorum precedent).
//!
//! - `get` walks `params.hashes`, looks each up in the content store,
//!   includes the resolved entities in the response envelope's
//!   `included` map, and returns `{found, missing}`.
//! - `ingest` accepts exactly one of `{envelope, entity}` in `params`.
//!   Envelope mode stores `envelope.root` + every `(hash, entity)` from
//!   `included`, validating each `content_hash(entity) == hash`. Result
//!   carries the original `envelope.root` inlined (§11.1 MUST) plus
//!   `root_hash` and `ingested_count`. Entity mode stores the single
//!   `entity` and returns its hash.
//!
//! The handler is type-agnostic — `get` returns any entity type (blob,
//! chunk, capability token, type def, …); §6 explicitly states it's not a
//! blob-only handler.
//!
//! ⛔ **But `get` serves only what the NAMESPACE binds, and only to a
//! principal that may `get` the leaf** (core `-L` L1–L3; A-67 DRAFT 3's
//! CONTENT §6.2 row; `-L` Amendment 5 item 3). Holding a hash is not a read
//! grant: the store holds entities for every principal at once. See
//! `SystemContentHandler::admit_leaf`.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{
    included_entry_cost, Handler, HandlerContext, HandlerError, HandlerResult, Placement,
    STATUS_BAD_REQUEST, STATUS_NOT_SUPPORTED,
};
use entity_hash::Hash;
use entity_store::{ContentStore, EmitContext, Header, WritePipeline};

use crate::miss_hook::{MissOutcome, MissResolver};

/// Default frame budget for `get` responses, in bytes. Equals the
/// wire default (`DEFAULT_MAX_FRAME_SIZE` = 16 MiB) minus a fixed
/// headroom for the surrounding EXECUTE_RESPONSE envelope framing.
/// Override via [`SystemContentHandler::with_frame_budget`] when the
/// transport's configured budget differs (validate-peer
/// `frame-limit-respected` check; deployments tuning frame size).
///
/// Note on "configured budget at response-construction time" (CONTENT
/// v3.6 §6.2 / §4.2 Amendment 1): this handler holds one configured
/// budget per peer rather than reading per-connection state, which is
/// the simplest faithful reading of "configured, not hardcoded". When
/// per-connection budget plumbing lands, this field becomes the
/// fallback default.
pub const DEFAULT_GET_FRAME_BUDGET: u64 = entity_handler::DEFAULT_RESPONSE_FRAME_BUDGET;

/// The optional `system/content` handler (§6).
pub struct SystemContentHandler {
    qualified_pattern: String,
    /// Needed by the §3.3/§5.2 subject derivation — `effective_targets`
    /// canonicalizes against the local peer.
    local_peer_id: String,
    content_store: Arc<dyn ContentStore>,
    /// The pipeline for writing the §6.4.2 Hash Tree Presence
    /// binding at ingest time. Optional **only** so call sites that
    /// pre-date the binding (tests, embedded uses) don't break — in
    /// production every peer instantiates with `Some(index)` so
    /// ingest writes the spec MUST.
    ///
    /// **CONTENT §6.4.2 MUST** (cohort-wide gap closed by arch
    /// ruling 1b5c125 §2.3): on every successful ingest
    /// into a namespace, write
    /// `LocationIndex[<namespace_uri>/{hex(H)}] = H` so that
    /// downstream `system/tree:get` and the http-poll NamespaceScope
    /// predicate find the content. Three impls (Go/Rust/Python)
    /// shipped without this; serving-mode E.4 surfaced the gap.
    ///
    /// Written through the awaited write pipeline ([`Self::with_pipeline`]):
    /// a binding that does not land answers its refusal's pair.
    pipeline: Option<Arc<dyn WritePipeline>>,
    /// Configured frame budget for `get` responses. Receiver-side MUST
    /// per CONTENT v3.6 §6.2 / §4.2 Amendment 1 — included entities
    /// accumulated until the next addition would overflow the budget;
    /// remaining requested hashes move to `missing` per the spec contract
    /// even if locally present. Requester retries with the missing tail.
    get_frame_budget: u64,
    /// Optional substitute-source miss hook (CONTENT v3.7 amendment 4 —
    /// `PROPOSAL-CONTENT-SUBSTITUTE-SOURCES.md` §6). When `Some`, every
    /// local-store miss is offered to the hook before contributing to
    /// the response's `missing` list. When `None`, behavior is identical
    /// to v3.6 (terminal miss).
    miss_resolver: Option<Arc<dyn MissResolver>>,
}

impl SystemContentHandler {
    /// Construct the handler. Binds at `/{peer_id}/system/content`; the
    /// dispatcher's longest-prefix walk-back (V7 §6.6) routes every
    /// `system/content/{namespace}` URI here so namespace scoping
    /// (§6.4) can be enforced at the handler.
    ///
    /// Without [`Self::with_pipeline`], ingest does NOT write
    /// the §6.4.2 binding — old call sites preserve their behavior.
    /// Production peers SHOULD pass a pipeline; the spec MUST
    /// fires only when one is wired.
    pub fn new(local_peer_id: &str, content_store: Arc<dyn ContentStore>) -> Self {
        Self {
            qualified_pattern: format!("/{}/system/content", local_peer_id),
            local_peer_id: local_peer_id.to_string(),
            content_store,
            pipeline: None,
            get_frame_budget: DEFAULT_GET_FRAME_BUDGET,
            miss_resolver: None,
        }
    }

    /// Wire the pipeline used to write the CONTENT §6.4.2 Hash Tree Presence
    /// binding on every successful ingest (arch ruling 1b5c125 §2.3).
    ///
    /// ⭐ Write the §6.4.2 binding through the awaited write pipeline
    /// (PLAN-2026-11-18-a step 4): an ingest whose binding does not land
    /// answers the refusal's own pair (`500 storage_error`, ...), never an
    /// `ingest-result` for content `system/tree:get` cannot find.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.pipeline = Some(pipeline);
        self
    }

    /// Override the configured `get`-response frame budget. Used by the
    /// `frame-limit-respected` validate-peer check (CONTENT v3.6 §6.2
    /// Amendment 1) and by deployments tuning the transport. Per-request
    /// per-connection plumbing is a future refinement; for now the value
    /// is a per-peer configuration knob.
    pub fn with_frame_budget(mut self, budget: u64) -> Self {
        self.get_frame_budget = budget;
        self
    }

    /// Install a substitute-source [`MissResolver`] (CONTENT v3.7
    /// amendment 4). When set, `handle_get` offers every local-store
    /// miss to the resolver before contributing the hash to the
    /// response's `missing` list. Default (`None`) preserves v3.6
    /// behavior.
    pub fn with_miss_resolver(mut self, resolver: Arc<dyn MissResolver>) -> Self {
        self.miss_resolver = Some(resolver);
        self
    }

    async fn handle_get(&self, ctx: &HandlerContext) -> HandlerResult {
        // §6.2 path_required + §3.3's other two arms + §5.2's subject rule
        // (0.8.2.20). The presence gate this replaces had no arity check at
        // all, so `targets:[A,B]` silently used the first and a lone pattern
        // target was accepted as a namespace.
        //
        // The selected path is the namespace: `get`'s ANCHOR (core `-L`
        // Amendment 1), and every requested hash is admitted against it.
        let namespace_uri = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/content:get (the namespace path)",
        ) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let params: Value = match ciborium::from_reader(ctx.params.data.as_slice()) {
            Ok(v) => v,
            Err(e) => return bad_request("invalid_params", &format!("cbor: {}", e)),
        };
        let hashes_v = match params.get("hashes").and_then(|v| v.as_array().cloned()) {
            Some(a) => a,
            None => return bad_request("invalid_params", "hashes required"),
        };

        // **Ruling 4** (storage-substitute cross-impl rulings):
        // `source_peer_id` (the claimed source for the substitute-consult
        // chain) is LOCAL dispatcher context, NOT a wire field on
        // `system/content:get-request`. The consumer's own dispatch path
        // already knows whose content it's fetching (it's walking that
        // peer's tree). Keeping the field off the wire honors the
        // Sketch-B discipline (don't grow core CONTENT's get-request
        // contract for an extension's needs).
        //
        // v1.0 holds the slot open via the resolver trait's
        // `claimed_source_peer_id: Option<&Hash>` argument and passes
        // `None` from this site — so CONTENT-level get-requests do NOT
        // trigger substitute consult by themselves. Real chain firing
        // happens via direct calls to `ChainConsultHook::consult` from
        // callers who DO have local source context (SDK closure-fetch
        // walking a known publisher's tree; future Phase-2 dispatcher
        // tree-fetch). Plumbing a local context channel here lands when
        // that driver materializes.
        let claimed_source: Option<Hash> = None;

        // Pass 1: what this peer serves, and what each costs. A body is not
        // read here — a held one is costed by its header, which matters when
        // reading it is a disk read (a large body kept cold,
        // DESIGN-2026-11-15-b).
        let mut asked: Vec<(Hash, Served)> = Vec::with_capacity(hashes_v.len());
        for entry in &hashes_v {
            let h = match decode_hash_record(entry) {
                Ok(h) => h,
                Err(e) => return bad_request("invalid_params", &e),
            };

            // ⛔ **Admission BEFORE the store and before the miss-hook** (core
            // `-L` L1–L3, Amendment 4; arch `ROUTING-2026-11-21-l` §1). A
            // refused leaf answers exactly as a hash not held — `missing`,
            // nothing included — at THIS step, so it never reaches the
            // substitute chain: a refused request causes no outbound work.
            // An unbound hash never reads the store (holding admits nothing),
            // and so is answered as an unheld one is, miss-hook included.
            let bound = match self.admit_leaf(ctx, &namespace_uri, &h).await {
                Ok(Admission::Refused) => {
                    asked.push((h, Served::Not));
                    continue;
                }
                Ok(Admission::Unbound) => false,
                Ok(Admission::Bound) => true,
                Err(refused) => return refused,
            };
            let header = if bound {
                self.content_store.header(&h)
            } else {
                None
            };
            let served = match header {
                Some(header) => Served::Held(included_entry_cost(&header)),
                // CONTENT v3.7 miss-hook (per
                // `PROPOSAL-CONTENT-SUBSTITUTE-SOURCES.md` §6). Offer the miss
                // to the optional resolver; when installed it walks the
                // substitute-source chain.
                None => match self
                    .try_substitute_resolve(&h, claimed_source.as_ref(), ctx)
                    .await
                {
                    Some(entity) => Served::Resolved {
                        held_now: self.content_store.has(&h),
                        entity,
                    },
                    None => Served::Not,
                },
            };
            asked.push((h, served));
        }

        // ⛔ Pass 2, the frame budget (the `deferred` proposal DRAFT 2, D-1,
        // D-2, D-5; CONTENT §6.2). Every requested hash lands in exactly one of
        // `found`, `missing` or `deferred`: what this peer holds and did not
        // fit is `deferred`, an entity no response on this connection can
        // carry is `missing` + `too_large`, and a hash not served is `missing`
        // at every budget. The placement is `response_budget::plan`'s, never
        // restated here.
        let costs: Vec<Option<u64>> = asked.iter().map(|(_, s)| s.cost()).collect();
        let placed = entity_handler::response_budget::plan(self.get_frame_budget, &costs);

        let mut found: Vec<Hash> = Vec::new();
        let mut missing: Vec<Hash> = Vec::new();
        let mut deferred: Vec<Hash> = Vec::new();
        let mut too_large: Vec<Hash> = Vec::new();
        let mut included: HashMap<Hash, Entity> = HashMap::new();
        for ((h, served), placement) in asked.into_iter().zip(placed) {
            // ⛔ `deferred` and `too_large` name what this peer HOLDS (D-1,
            // D-5): a resolved entity the store did not keep is not served on
            // a re-ask, so when it is not included it is `missing`.
            let held = !matches!(
                served,
                Served::Resolved {
                    held_now: false,
                    ..
                }
            );
            match placement {
                None => missing.push(h),
                Some(Placement::Defer) if held => deferred.push(h),
                Some(Placement::TooLarge) if held => {
                    missing.push(h);
                    too_large.push(h);
                }
                Some(Placement::Defer | Placement::TooLarge) => missing.push(h),
                Some(Placement::Include) => {
                    let entity = match served {
                        Served::Resolved { entity, .. } => Some(entity),
                        Served::Held(_) => {
                            // Decided (K-41): held and unreadable goes to
                            // `missing`, and the miss-hook runs — EXTENSION-
                            // CONTENT §6.2: a receiver reads `missing` as *retry
                            // later*, and a fetch of the true bytes is how a
                            // quarantine is repaired.
                            match entity_store::error_as_absent(
                                self.content_store.load(&h).await,
                                &h,
                            ) {
                                Some(entity) => Some(entity),
                                None => {
                                    self.try_substitute_resolve(&h, claimed_source.as_ref(), ctx)
                                        .await
                                }
                            }
                        }
                        Served::Not => None,
                    };
                    match entity {
                        Some(entity) => {
                            included.insert(h, entity);
                            found.push(h);
                        }
                        None => missing.push(h),
                    }
                }
            }
        }

        let result_data = encode_content_response(&found, &missing, &deferred, &too_large);
        let result = match Entity::new("system/content/content-response", result_data) {
            Ok(e) => e,
            Err(e) => return bad_request("encode_failed", &e.to_string()),
        };
        HandlerResult::ok_with_included(result, included)
    }

    /// [`admit_content_leaf`] for this handler's own `get`: the ceiling is the
    /// dispatcher's `ctx.serve_bound`, which here IS `system/content`'s.
    async fn admit_leaf(
        &self,
        ctx: &HandlerContext,
        namespace_uri: &str,
        h: &Hash,
    ) -> Result<Admission, HandlerResult> {
        admit_content_leaf(
            ctx,
            self.pipeline
                .as_deref()
                .map(|p| p as &dyn entity_store::LocationIndex),
            &self.local_peer_id,
            namespace_uri,
            h,
            ctx.serve_bound.as_ref(),
        )
        .await
    }

    /// Offer a local-store miss to the substitute-source hook.
    ///
    /// Returns `Some(entity)` when the chain resolved a verified entity;
    /// `None` when no resolver is installed, when the necessary
    /// preconditions for consulting the chain aren't met (missing
    /// `execute_fn`, no claimed source, no cap), or when the chain itself
    /// failed to produce a hit. In every non-`Some` case the caller
    /// pushes the hash to `missing` per the existing batch contract.
    ///
    /// **Cap check is owned by the substrate.** Per
    /// the named-capability-mapping ruling, the consult cap
    /// maps to `(system/substitute/sources, consult, resource)` and is
    /// enforced by `ChainConsultHook` via `entity_capability::
    /// check_permission`. CONTENT just plumbs through the caller's
    /// capability + resource target.
    async fn try_substitute_resolve(
        &self,
        hash: &Hash,
        claimed_source: Option<&Hash>,
        ctx: &HandlerContext,
    ) -> Option<Entity> {
        let resolver = self.miss_resolver.as_ref()?;
        let execute_fn = ctx.execute_fn.as_ref()?;
        match resolver
            .resolve_miss(
                hash,
                claimed_source,
                ctx.caller_capability.as_ref(),
                ctx.resource_target.as_ref(),
                execute_fn,
            )
            .await
        {
            MissOutcome::Resolved(entity) => Some(entity),
            MissOutcome::NotResolved => None,
        }
    }

    async fn handle_ingest(&self, ctx: &HandlerContext) -> HandlerResult {
        // ⛔ **NOT §6.8 row 1, and deliberately left alone when the `0.8.3.1`
        // ceiling landed.** The namespace selected here is an **entitlement**
        // subject — *may this caller ingest into this namespace at all* — and
        // the real caller-serving write is the downstream `system/tree:put`,
        // which runs its own row-1 check with the tree handler's serve bound.
        // Stacking a second ceiling here would bound the namespace gate by
        // *this* handler's declared reach, which is not what §6.8 selects it
        // against.
        //
        // One of the three shapes `entity-core-go`'s gate re-classification
        // found (`ROUTING-2026-10-01-i` §2); the other two in this tree are
        // `extensions/registry`'s `pin-bindings` gate and
        // `core/peer/src/http_live/scope.rs`. **A shared helper cannot decide
        // the row; the call site must.**
        //
        // §6.3 path_required + §3.3's other two arms + §5.2's subject rule
        // (0.8.2.20) — see `handle_get`. The selected path is the namespace the
        // §6.4.2 bindings are written under, resolved once here and used below.
        let namespace_uri = match entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &self.local_peer_id,
            "system/content:ingest (the namespace path)",
        ) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let mut params: Value = match ciborium::from_reader(ctx.params.data.as_slice()) {
            Ok(v) => v,
            Err(e) => return bad_request("invalid_params", &format!("cbor: {}", e)),
        };
        // Taken, never cloned: the envelope carries every chunk of a file, and a
        // clone was one more whole copy of it at the peak (`B-153` P3).
        let envelope = take_field(&mut params, "envelope");
        let entity_v = take_field(&mut params, "entity");
        let env_present = !matches!(envelope, None | Some(Value::Null));
        let ent_present = !matches!(entity_v, None | Some(Value::Null));
        match (env_present, ent_present) {
            (true, true) => {
                return bad_request("ambiguous_input", "specify envelope or entity, not both")
            }
            (false, false) => return bad_request("missing_input", "specify envelope or entity"),
            _ => {}
        }

        // Build the namespace URI used for §6.4.2 binding writes.
        //
        // **Source: `resource_target.targets[0]`, not `pattern + suffix`.**
        //
        // The cap-system already guards that the resource names the
        // intended content namespace (validated against the caller's
        // grant). It is also the canonical authority for the ingest
        // location across cohort impls (Go's `ext/content/handler.go`
        // and Python's reference both take the namespace from the
        // resource). The dispatcher's `pattern + suffix` works when
        // the EXECUTE URI carries the namespace segment explicitly
        // (e.g., `system/content/public:ingest`), but probe-ingest
        // and other cohort harnesses use the bare URI
        // `system/content:ingest` + `resource_target` to name the
        // namespace — leaving suffix empty and binding under the
        // wrong path. Resource-driven is the wire-correct read.
        //
        // The namespace is `effective_targets(...)[0]`, resolved at the top of
        // this function by `require_single_resource_path` — never
        // `targets.first()`, which is the target the authorizer may have
        // skipped (§5.2's subject rule).

        if env_present {
            self.ingest_envelope(envelope.unwrap(), &namespace_uri)
                .await
        } else {
            self.ingest_entity(entity_v.unwrap(), &namespace_uri).await
        }
    }

    /// Write the CONTENT §6.4.2 Hash Tree Presence binding for `h`
    /// under `namespace_uri`. Arch ruling 1b5c125 §2.3 — the spec MUST
    /// that closes the cohort-wide gap. No-op when no pipeline
    /// has been wired (legacy call sites).
    ///
    /// **Hex format: the full `[format varint || digest]` payload per
    /// ruling §5 B** — V7 §1.2/§3.5 defines a hash on the wire that way,
    /// and the binding leaf MUST use the same encoding so cross-impl URL
    /// paths / leaf keys / ETags all reconcile. Earlier digest-only
    /// leaves were Rust + Go's regression; Python had it right from the
    /// start. The requirement is *include the format code*, not a
    /// character count: §8.4.6 rules `system/content/{ns}/{hex(H)}`
    /// **hold-and-fetch** — H is used verbatim at whatever width its own
    /// format implies (66 hex chars under `0x00`, 98 under `0x01`), and
    /// SPECIFICATION-FORMAT §8.4.5 bars pinning either. `hex_encode_hash`
    /// encodes the whole wire form, so this leaf is already width-free.
    ///
    /// `Some(refusal)` when the binding did not land (a halt answers as
    /// before).
    async fn write_namespace_binding(
        &self,
        namespace_uri: &str,
        h: &Hash,
    ) -> Option<HandlerResult> {
        let path = namespace_leaf(namespace_uri, h);
        if let Some(ref pipeline) = self.pipeline {
            let cascade = pipeline.set_async(&path, *h, EmitContext::default()).await;
            return entity_handler::write_refusal_result(
                &cascade,
                "content ingest: the §6.4.2 binding",
            );
        }
        None
    }

    async fn ingest_envelope(&self, mut envelope: Value, namespace_uri: &str) -> HandlerResult {
        // The envelope value here is the in-params envelope shape: a map
        // with optional `root` (inline core/entity map) and optional
        // `included` (map of {content_hash → entity}). We store root +
        // every included entry, validating each included entity's hash
        // matches its key.
        let mut count: u64 = 0;
        let root_v = take_field(&mut envelope, "root");
        let root_entity_opt = match root_v {
            None | Some(Value::Null) => None,
            Some(v) => match decode_core_entity(v) {
                Ok(e) => Some(e),
                Err(msg) => return bad_request("invalid_envelope", &msg),
            },
        };

        let root_hash = if let Some(ref root) = root_entity_opt {
            let h = match self.content_store.put(root.clone()) {
                Ok(h) => h,
                Err(e) => return bad_request("store_failed", &e.to_string()),
            };
            // §6.4.2 — Hash Tree Presence binding (arch ruling §2.3).
            if let Some(refused) = self.write_namespace_binding(namespace_uri, &h).await {
                return refused;
            }
            count += 1;
            h
        } else {
            // No root in envelope → result.root_hash is the zero hash.
            // Spec doesn't define this corner explicitly; mirror Go's
            // posture (return the zero hash, count from included).
            Hash::zero()
        };

        if let Some(Value::Map(included_map)) = take_field(&mut envelope, "included") {
            // Consumed as it is stored, so each chunk's bytes are held once.
            for (key, ent_v) in included_map {
                let key_hash = match decode_hash_record(&key) {
                    Ok(h) => h,
                    Err(msg) => {
                        return bad_request("invalid_envelope", &format!("included key: {}", msg))
                    }
                };
                let entity = match decode_core_entity(ent_v) {
                    Ok(e) => e,
                    Err(msg) => {
                        return bad_request(
                            "invalid_envelope",
                            &format!("included entity: {}", msg),
                        )
                    }
                };
                let actual = entity.content_hash;
                if actual != key_hash {
                    return bad_request("hash_mismatch", "included entity hash does not match key");
                }
                if let Err(e) = self.content_store.put(entity) {
                    return bad_request("store_failed", &e.to_string());
                }
                // §6.4.2 — Hash Tree Presence binding for each included.
                if let Some(refused) = self.write_namespace_binding(namespace_uri, &key_hash).await
                {
                    return refused;
                }
                count += 1;
            }
        }

        let result_data = encode_ingest_result(root_entity_opt.as_ref(), &root_hash, count);
        let result = match Entity::new("system/content/ingest-result", result_data) {
            Ok(e) => e,
            Err(e) => return bad_request("encode_failed", &e.to_string()),
        };
        HandlerResult::ok(result)
    }

    async fn ingest_entity(&self, entity_v: Value, namespace_uri: &str) -> HandlerResult {
        // `invalid_entity` has zero occurrences in the spec corpus and
        // EXTENSION-CONTENT defines no error-code table for `ingest` (its one
        // named 400 is §6.2/§6.3's `path_required`). Per ENTITY-CORE-PROTOCOL
        // §3.3 (0.8.2.9) an undefined spelling falls back to the status default,
        // and the absence of a table is not an unfilled slot. Same token, same
        // ruling as the tree `put` decode row — this site is in that sweep even
        // though it is a different handler in a different extension.
        let entity = match decode_core_entity(entity_v) {
            Ok(e) => e,
            Err(msg) => return bad_request("invalid_request", &msg),
        };
        let entity_hash = entity.content_hash;
        if let Err(e) = self.content_store.put(entity) {
            return bad_request("store_failed", &e.to_string());
        }
        // §6.4.2 — Hash Tree Presence binding (arch ruling §2.3).
        if let Some(refused) = self
            .write_namespace_binding(namespace_uri, &entity_hash)
            .await
        {
            return refused;
        }
        // Entity mode: result.root is absent (no wrapper to pass through).
        let result_data = encode_ingest_result(None, &entity_hash, 1);
        let result = match Entity::new("system/content/ingest-result", result_data) {
            Ok(e) => e,
            Err(e) => return bad_request("encode_failed", &e.to_string()),
        };
        HandlerResult::ok(result)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for SystemContentHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "get" => Ok(self.handle_get(ctx).await),
            "ingest" => Ok(self.handle_ingest(ctx).await),
            other => Ok(unsupported_operation(&format!(
                "system/content does not support {}",
                other
            ))),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "content"
    }

    fn operations(&self) -> &[&str] {
        &["get", "ingest"]
    }

    /// ⛔ **Substitute `try` on any handler — the miss hook** (go's
    /// `-10-12-a` §2.3 table: *"`system/content` | substitute `try` on any
    /// handler | the miss hook"*), plus the tree reach `ingest` needs.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::all(),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["try".into()]),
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

    /// The ceiling for the caller-named content paths `get`/`ingest` serve.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(content_max_scope())
    }
}

/// `system/content`'s declared `max_scope`: one value, read by
/// [`Handler::max_scope`] and by [`content_serve_bound`].
fn content_max_scope() -> Vec<entity_capability::GrantEntry> {
    entity_capability::serve_bound_scope(
        &["system/content", "system/tree"],
        &["get", "put", "ingest"],
    )
}

/// `system/content`'s serve bound — the ceiling a content `get` is read under
/// (§6.3 `serve_bound`: the declared `max_scope`). For a handler OTHER than
/// `system/content` that asks *"could this principal already `get` this
/// content leaf?"* (core `-L` Amendment 5 item 3): pass it to
/// [`admit_content_leaf`], never the asking handler's own `ctx.serve_bound`.
pub fn content_serve_bound() -> entity_capability::ServeBound {
    entity_capability::ServeBound::declared(content_max_scope())
}

/// ⛔ **Is `h` admitted under the content namespace `namespace_uri`?** (core
/// `-L` L1–L3; A-67 DRAFT 3 §3's CONTENT §6.2 row; `-L` Amendment 5 item 3;
/// A-67 §15.5.) **The one statement of the rule**: CONTENT's own `get` and
/// every other handler that resolves a content hash its caller names
/// (`local/files` content-mode `write`) call this, never a copy of it.
///
/// 1. **Row 1 — a principal is present** (and this is not a peer-root
///    dispatch): `get` of the leaf `{namespace}/{hex(H)}` must pass
///    `check_caller_path` **in `system/content`'s frame** — the principal's
///    capability AND `ceiling`, which is `system/content`'s serve bound
///    (`max_scope`): `ctx.serve_bound` inside CONTENT, [`content_serve_bound`]
///    from anywhere else. A tree-frame reading would erase CONTENT §6.4.3's
///    probe-by-hash row (Amendment 5 item 3). Refused →
///    [`Admission::Refused`], decided from the grant alone, **before**
///    anything is read, so neither the answer nor the outbound work depends on
///    what this peer holds or binds (A-67 §15.6, the check order).
/// 2. **The namespace binds it**: `{namespace}/{hex(H)} → H`, written by
///    `ingest` (§6.4.2). Anything else is [`Admission::Unbound`] — the
///    namespace does not contain it, however the store came to hold it (L3).
///    `index: None` binds nothing.
///
/// ⚠ **No principal is §6.8 row 2** (a deputy's own work, already bounded
/// by §5.2 at its sub-dispatch seam), which `-L` does not judge — *"a peer's
/// own act … is not judged by it"* — and a peer-root dispatch takes no
/// Level-2 check (§6.8 row 3). Both still need the binding: that is the
/// namespace-scoped topology (§6.4.1–§6.4.2), not the caller rule.
///
/// ⛔ **A binding that cannot be read is not an absent one** (A-17f-3):
/// `Err` answers the refusal's own pair (`500 storage_error`).
pub async fn admit_content_leaf(
    ctx: &HandlerContext,
    index: Option<&dyn entity_store::LocationIndex>,
    local_peer_id: &str,
    namespace_uri: &str,
    h: &Hash,
    ceiling: Option<&entity_capability::ServeBound>,
) -> Result<Admission, HandlerResult> {
    let leaf = namespace_leaf(namespace_uri, h);
    let refused = if !ctx.peer_root && ctx.principal_capability.is_some() {
        ctx.check_caller_path_under("get", &leaf, CONTENT_FRAME, local_peer_id, ceiling)
            .err()
    } else {
        None
    };
    admit_leaf(refused, &ctx.request_id, index, &leaf, h).await
}

/// [`admit_content_leaf`] for the writer of a tree binding, judged after the
/// request (binding-admission Amendment 4 §16.1: the LOCAL-FILES reverse
/// write). §6.8 row 3, the peer's own write, takes no check; any other writer
/// is judged by its principal.
///
/// ⛔ **A writer serving no principal admits nothing bound** — fail closed.
/// §16.4 judges such a write under the executing handler's own grant; that is
/// not built, and refusing is the narrower side of it.
pub async fn admit_content_leaf_for_writer(
    writer: &entity_handler::WriterSnapshot,
    index: Option<&dyn entity_store::LocationIndex>,
    local_peer_id: &str,
    namespace_uri: &str,
    h: &Hash,
    ceiling: Option<&entity_capability::ServeBound>,
) -> Result<Admission, HandlerResult> {
    let leaf = namespace_leaf(namespace_uri, h);
    let refused = if writer.peer_root() {
        None
    } else {
        writer
            .check_caller_path_under("get", &leaf, CONTENT_FRAME, local_peer_id, ceiling)
            .err()
    };
    admit_leaf(refused, "reverse-write", index, &leaf, h).await
}

/// The one body of both admissions, once row 1 has answered.
async fn admit_leaf(
    refused: Option<entity_handler::Row1Refusal>,
    request_id: &str,
    index: Option<&dyn entity_store::LocationIndex>,
    leaf: &str,
    h: &Hash,
) -> Result<Admission, HandlerResult> {
    if let Some(refusal) = refused {
        // The operator may know why; the caller is answered as for a
        // hash not held.
        tracing::debug!(
            request_id = %request_id,
            leaf = %leaf,
            refusal = ?refusal,
            "content get: a leaf the principal may not get is answered as not held (-L L2)"
        );
        return Ok(Admission::Refused);
    }
    let Some(index) = index else {
        // No index wired: no namespace binds anything here.
        return Ok(Admission::Unbound);
    };
    match index.lookup(leaf).await {
        Ok(Some(bound)) if bound == *h => Ok(Admission::Bound),
        Ok(_) => Ok(Admission::Unbound),
        Err(e) => Err(entity_handler::store_refusal_result(
            &e,
            "content get: the namespace binding could not be read",
        )),
    }
}

/// The frame `get`'s per-leaf check is read in (core §6.3's frame rule:
/// *"`EXTENSION-CONTENT`'s `get` passes `system/content`"*).
const CONTENT_FRAME: &str = "system/content";

/// What [`admit_content_leaf`] decided for one hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The principal may not `get` the leaf: answered as not held, and the
    /// miss-hook is NOT offered it (core `-L` Amendment 4).
    Refused,
    /// The namespace does not bind it: the store is not read for it.
    Unbound,
    /// Bound at `{namespace}/{hex(H)}` → H, and (row 1) gettable there.
    Bound,
}

/// ⭐ **The one spelling of the §6.4.2 leaf** — `{namespace}/{hex(H)}`, the
/// full wire hash — for both the binding `ingest` writes and the leaf `get`
/// admits against. Two spellings would let `get` miss every honest ingest.
fn namespace_leaf(namespace_uri: &str, h: &Hash) -> String {
    format!("{}/{}", namespace_uri, hex_encode_hash(h))
}

// ---------------------------------------------------------------------------
// Encoders
// ---------------------------------------------------------------------------

/// What `get`'s first pass found for one requested hash.
enum Served {
    /// Not served for this request: not admitted, not held, not resolved.
    Not,
    /// Held here; its cost from the header, the body not yet read.
    Held(u64),
    /// Resolved by the substitute chain; `held_now` if the store kept it.
    Resolved { entity: Entity, held_now: bool },
}

impl Served {
    fn cost(&self) -> Option<u64> {
        match self {
            Served::Not => None,
            Served::Held(cost) => Some(*cost),
            Served::Resolved { entity, .. } => Some(included_entry_cost(&Header::of(entity))),
        }
    }
}

/// `deferred` and `too_large` are optional, and absent when empty (one value,
/// one encoding); `found` and `missing` are required and always written.
fn encode_content_response(
    found: &[Hash],
    missing: &[Hash],
    deferred: &[Hash],
    too_large: &[Hash],
) -> Vec<u8> {
    let list = |l: &[Hash]| Value::Array(l.iter().map(hash_to_bstr).collect());
    let mut fields = vec![
        (entity_ecf::text("found"), list(found)),
        (entity_ecf::text("missing"), list(missing)),
    ];
    if !deferred.is_empty() {
        fields.push((entity_ecf::text("deferred"), list(deferred)));
    }
    if !too_large.is_empty() {
        fields.push((entity_ecf::text("too_large"), list(too_large)));
    }
    entity_ecf::to_ecf(&Value::Map(fields))
}

fn encode_ingest_result(root: Option<&Entity>, root_hash: &Hash, count: u64) -> Vec<u8> {
    let mut entries: Vec<(Value, Value)> = Vec::with_capacity(3);
    if let Some(r) = root {
        // Inline as a core/entity map: {type, data, content_hash}.
        // The data field carries the raw CBOR bytes the entity's data
        // already holds, so we decode them back into a Value for the
        // inline shape (the result is itself ECF-encoded below).
        let data_v: Value = ciborium::from_reader(r.data.as_slice()).unwrap_or(Value::Map(vec![]));
        let h = r.content_hash;
        let inline = Value::Map(vec![
            (entity_ecf::text("type"), entity_ecf::text(&r.entity_type)),
            (entity_ecf::text("data"), data_v),
            (entity_ecf::text("content_hash"), hash_to_bstr(&h)),
        ]);
        entries.push((entity_ecf::text("root"), inline));
    }
    entries.push((entity_ecf::text("root_hash"), hash_to_bstr(root_hash)));
    entries.push((
        entity_ecf::text("ingested_count"),
        Value::Integer(count.into()),
    ));
    entity_ecf::to_ecf(&Value::Map(entries))
}

/// Render a `Hash` as the canonical 33-byte CBOR bstr (algorithm ||
/// digest) per ENTITY-NATIVE-TYPE-SYSTEM §4.5. `system/hash` extends
/// `primitive/bytes` — single fields, array elements, and `included`
/// map keys all use this form.
fn hash_to_bstr(h: &Hash) -> Value {
    Value::Bytes(h.to_bytes())
}

// ---------------------------------------------------------------------------
// Decoders
// ---------------------------------------------------------------------------

fn decode_hash_record(value: &Value) -> Result<Hash, String> {
    let bytes = value
        .as_bytes()
        .ok_or_else(|| "hash entry not a bstr".to_string())?;
    Hash::from_bytes(bytes).map_err(|e| e.to_string())
}

/// Remove and return the first value under text key `key` of a map (`None`
/// when `value` is not a map or has no such key).
fn take_field(value: &mut Value, key: &str) -> Option<Value> {
    let Value::Map(m) = value else { return None };
    let at = m.iter().position(|(k, _)| k.as_text() == Some(key))?;
    Some(m.remove(at).1)
}

/// Decode an inline `core/entity` value (`{type, data, content_hash?}`)
/// back into a typed `Entity`. We re-encode `data` to CBOR bytes to
/// preserve byte fidelity for hashing.
fn decode_core_entity(value: Value) -> Result<Entity, String> {
    let Value::Map(m) = value else {
        return Err("entity not a map".to_string());
    };
    let mut etype: Option<String> = None;
    let mut edata: Option<Value> = None;
    for (k, v) in m {
        match k.as_text() {
            Some("type") => etype = v.as_text().map(String::from),
            // Moved, not cloned: a chunk's `data` is its bytes.
            Some("data") => edata = Some(v),
            _ => {}
        }
    }
    let etype = etype.ok_or_else(|| "entity missing type".to_string())?;
    let edata = edata.unwrap_or(Value::Map(vec![]));
    let data_bytes = entity_ecf::to_ecf(&edata);
    Entity::new(&etype, data_bytes).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Result helpers
// ---------------------------------------------------------------------------

/// §3.3's 501 row (0.8.2.7): a handler IS registered at the path and does not
/// implement the named operation. The default `code` is mandatory for the
/// generic case and the unit of conformance is the code SLOT, so this is the
/// one spelling — `unknown_operation`, `not_implemented`, `not_supported`,
/// `unsupported_mode` and `not_available` are all named non-conformant at §9.1.
fn unsupported_operation(message: &str) -> HandlerResult {
    let data = entity_ecf::to_ecf(&Value::Map(vec![
        (
            entity_ecf::text("code"),
            entity_ecf::text("unsupported_operation"),
        ),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    let err = Entity::new("system/protocol/error", data).expect("error entity");
    HandlerResult::error(STATUS_NOT_SUPPORTED, err)
}

fn bad_request(code: &str, message: &str) -> HandlerResult {
    // `system/protocol/error` data uses `{code, message}` per
    // V7 §3.5 — Go's `ErrorData.Code` and Python's equivalent both
    // read the `code` field. The Rust attestation/identity handlers
    // use the same shape.
    let data = entity_ecf::to_ecf(&Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    let err = Entity::new("system/protocol/error", data).expect("error entity");
    HandlerResult::error(STATUS_BAD_REQUEST, err)
}

/// Lowercase hex encoder for the **full 33-byte wire hash** —
/// `algorithm_byte || digest`. Per ruling §5 B the
/// §6.4.2 binding leaf MUST use the same 66-hex form as the
/// http-poll URL and ETag so cross-impl URLs and lookups reconcile.
fn hex_encode_hash(h: &Hash) -> String {
    let wire = h.to_bytes();
    let mut s = String::with_capacity(wire.len() * 2);
    for b in &wire {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
